# Security boundaries

Each item of the plan's security acceptance checklist, mapped to the code that
enforces it, the tests that prove it, and where that proof runs. The
mechanisms are explained in [security-model.md](security-model.md); assets,
trust boundaries and residual risks are in [threat-model.md](threat-model.md).
Whether each CI job has actually run and passed is tracked in
[verification.md](verification.md); this page says only where a proof is
meant to run. Recorded on 2026-10-17.

"CI" means [ci.yml](../.github/workflows/ci.yml) on `ubuntu-latest` and
`windows-latest` unless a platform is named. "CI (Windows)" means a test that
only runs on `windows-latest`, with the Microsoft Software Key Storage Provider
because hosted runners have no TPM. "Fuzz" means
[fuzz.yml](../.github/workflows/fuzz.yml); "MSI" means the `msi` jobs that run
[msi-lifecycle.ps1](../.github/scripts/msi-lifecycle.ps1). "Manual" means a
documented procedure that has not been executed, or a gap with no procedure.

## Checklist

| # | Checklist item | Enforced in | Proved by | Where the proof runs |
| --- | --- | --- | --- | --- |
| 1 | Only well-formed local `CONNECT` is accepted, and session listeners are loopback-only. The one non-loopback listener, the transparent listener on Windows, listens only while the elevated helper runs. Remote hosts are kept out by the helper, which drops every inbound packet to that port; its firewall rule, which allows inbound TCP to that port for `gateinto.exe` only, does not protect the listener and exists so that the reflected packets are not blocked. As defence in depth, the listener accepts only connections attributed to a process of the user in exactly one of the agent's live transparent session jobs. | `src/http.rs` (`parse_connect_request`); `src/proxy/mod.rs` (`Proxy::bind` refuses every non-loopback address, `HeadError::local_status`); `src/config.rs` (no file key allows a non-loopback listen); there is no option that allows one. Transparent listener: `src/transparent/listener.rs` and `src/transparent/listener/windows.rs` (IPv4 `0.0.0.0` with `SO_EXCLUSIVEADDRUSE` on a port from 49152 to 65535); `src/agent/engine.rs` (listens only after the helper's `ready`); `src/agent.rs` (`Agent::watch_engine` and `close_stopped`: when the helper stops, the agent stops its generation, drops the listener's shutdown sender, which ends the listener's serve loop, and closes the transparent sessions); `src/divert.rs` (`filter`); `src/divert/engine.rs` (`Engine::process` drops every inbound packet); `src/divert/firewall.rs` (the rule allows inbound TCP only to the listener port for the helper's image); `src/transparent/serve.rs` (`reflectable` resets loopback and this host's peers before an attribution permit); `src/proxy/os_user.rs` (`original`, `one_session`, `confirmed`) and `src/proxy/os_user/windows.rs` (`Attribution`). | `src/http.rs` unit tests (`rejects_malformed_request_lines`, `other_methods_are_not_allowed`, `enforces_header_size_limit`, `enforces_header_size_limit_on_the_request_line`, `rejects_invalid_authorities`); `tests/proxy.rs` (`rejects_other_methods_with_405`, `rejects_malformed_requests_with_400`, `rejects_oversized_request_heads_with_431`, `a_request_head_at_the_limit_is_tunneled_and_one_byte_more_is_431`, `refuses_any_non_loopback_listen_address`); `tests/sessions.rs` (`a_session_refuses_a_non_loopback_listen_address`); `src/config.rs` (`non_loopback_listen_cannot_be_allowed_from_the_file`); fuzz target `connect-head`. Transparent listener: `src/transparent/listener/windows.rs` (`a_reserved_port_is_in_the_dynamic_range_and_held_exclusively`, `a_reserved_port_accepts_connections_only_once_it_listens`); `src/agent/tests/transparent.rs` (`a_helper_that_stops_closes_its_transparent_sessions_and_listener_and_no_other`, on Unix only, against a fake engine); `src/divert.rs` (`the_filter_captures_the_tagged_packets_and_the_listener_traffic`); `src/divert/engine.rs` (`inbound_packets_are_dropped_whatever_they_are`); `src/divert/firewall.rs` (`the_rule_allows_inbound_tcp_to_the_listener_port_for_the_helper_image_only`); `src/divert/helper.rs` (`a_run_follows_the_fixed_order_and_cleans_up_in_reverse`); `src/transparent/serve.rs` (`the_listener_resets_a_loopback_peer_without_attributing_it`, `peers_that_can_never_be_reflected_take_no_permit_and_reach_no_attribution`); `src/proxy/os_user.rs` (`a_client_that_dialed_the_listener_itself_is_refused`, `the_listener_row_counts_only_while_it_is_established_or_in_close_wait`, `a_match_counts_only_when_a_second_reading_agrees_on_the_owner_and_destination`); `src/proxy/os_user/windows.rs` (`a_client_in_a_job_of_no_live_session_is_refused`, `a_connection_of_the_agent_process_itself_is_refused`, `a_process_outside_the_job_that_dials_the_listener_from_a_client_port_is_refused`); fuzz target `divert-engine`. `tests/transparent_windows.rs` runs the helper with a WinDivert handle on an elevated runner (`untagged_and_direct_connections_are_not_routed`, `a_tagged_connection_from_outside_every_session_is_closed`, `killing_the_engine_closes_its_session_and_the_next_session_starts_a_new_one`); no test dials the listener from a remote host. | CI; CI (Windows) for the listener socket and the Windows attribution; CI (Linux) for the agent closing the listener and the transparent sessions when the helper stops; Fuzz; CI (Windows, the elevated `transparent-windows` job) for the helper with WinDivert; Manual for the helper unelevated and for remote hosts |
| 2 | Upstream TLS verifies the host name and certificate, and no URI or debug flag can turn that off. | `src/proxy/mod.rs` (`Endpoint`, rustls with a `RootCertStore` and `ServerName`); `src/tls.rs`; `src/uri.rs` accepts only bounded launch fields including per-session `route`, never TLS settings. There is no option that installs a custom verifier. | `tests/proxy.rs` (`upstream_certificate_from_untrusted_ca_is_rejected`, `upstream_certificate_for_another_name_is_rejected`); `tests/tls_modes.rs` (`every_mode_rejects_an_untrusted_upstream_certificate`, `every_mode_rejects_an_upstream_certificate_for_another_name`); `tests/check_upstream.rs` (`untrusted_or_misnamed_upstream_certificates_fail_in_every_mode`); `src/uri.rs` (`unknown_duplicate_empty_and_malformed_fields_are_rejected`, `injection_attempts_are_rejected`); fuzz target `launch-uri`. | CI; Fuzz |
| 3 | The CNG device key is not exportable and is never silently rotated or replaced by a software key after a failure. | `src/identity/device_key.rs` (lookup and fallback rules); `src/identity/windows_cng.rs` (keys are created with an export policy of 0). | `src/identity/device_key.rs` (`existing_key_is_reused_even_when_tpm_is_unavailable`, `tpm_not_ready_during_lookup_is_an_error_even_with_a_software_key`, `tpm_open_failure_other_than_not_found_is_an_error_and_creates_nothing`, `keys_in_both_providers_stop_init_without_picking_one`, `disabled_fallback_is_an_error`); `tests/device_key_windows.rs` (`created_software_key_is_not_exportable`, `initialized_key_is_not_exportable_on_any_backend`, `software_init_creates_once_and_then_reuses`). | CI (unit tests); CI (Windows) for the CNG tests; Manual for a TPM key ([tpm-verification.md](tpm-verification.md), steps 1 to 8) |
| 4 | Short-lived certificates use that same device key, and each certificate is uniquely identifiable. | `src/identity/certificates.rs` (issuing for the device key's SPKI with a fresh serial); `src/identity/client_cert.rs` (a certificate file or store certificate must match the device SPKI). | `src/identity/certificates.rs` (`certificates_from_one_key_share_the_spki_and_differ_otherwise`, `a_key_that_does_not_match_the_public_key_is_refused`, `a_reissue_has_its_own_certificate_for_the_same_key`); `src/identity/client_cert.rs` (`identity_from_a_file_for_another_key_is_refused_before_signing`, `store_selection_requires_the_device_spki`); `tests/mtls.rs` (`agent_presents_the_certificate_bound_to_the_device_key`, `certificate_for_another_key_is_refused_before_connecting`); `tests/mtls_windows.rs` (`self_signed_certificates_are_signed_by_the_cng_device_key`). | CI; CI (Windows) for CNG signing; Manual for a TPM key ([tpm-verification.md](tpm-verification.md), steps 9 to 15) |
| 5 | Sessions never share certificates, listeners, Basic credentials or TLS connections. | `src/sessions.rs` (one listener, TLS configuration, resolver, session credentials and `Verifier` per session); `src/proxy/mod.rs` (`Proxy::bind` generates them); `src/identity/client_cert.rs` (a self-signed identity per session). | `tests/sessions.rs` (`sessions_on_one_gateway_present_their_own_self_signed_certificates`, `sessions_on_two_gateways_reach_only_their_own_upstream`); `tests/session_credentials.rs` (`sessions_issue_distinct_credentials_that_work_only_on_their_own_proxy`); `src/proxy/session_credentials.rs` (`credentials_of_another_session_are_rejected`, `the_realm_names_gateinto_and_differs_per_session`); `src/identity/client_cert.rs` (`a_session_gets_its_own_self_signed_certificate_but_shares_a_fixed_one`). | CI |
| 6 | Local proxy credentials are unguessable per-session secrets: an unknown credential never binds, authentication runs before DNS, routing, any connection or signing, failures are rate limited, and closing a session revokes its credentials. | `src/proxy/session_credentials.rs` (CSPRNG generation by rejection sampling, HMAC-SHA-256 constant-time check, failure limit); `src/proxy/mod.rs` (`authenticate` right after the head is parsed); `src/sessions.rs` (`close`); `src/uri.rs`, `src/ipc.rs` (`basic_tofu` fails closed naming `session_credentials`). | `src/proxy/session_credentials.rs` (`the_alphabet_is_lowercase_without_ambiguous_symbols`, `random_bytes_map_uniformly_onto_the_alphabet`, `generated_credentials_are_grouped_and_fresh`, `only_the_issued_credentials_are_accepted`, `an_unknown_first_credential_binds_nothing`, `malformed_basic_credentials_are_rejected`, `failures_beyond_the_limit_are_rate_limited_until_the_window_ends`, `rate_limiting_does_not_accept_the_issued_credentials_after_a_flood`); `tests/session_credentials.rs` (`an_unknown_credential_is_challenged_and_never_binds`, `authentication_comes_before_dns_routing_and_the_gateway`, `malformed_credentials_are_bad_requests`, `credentials_in_a_head_one_byte_past_the_limit_are_431`, `repeated_failures_are_rate_limited_even_for_the_issued_credentials`, `closing_a_session_revokes_its_credentials_and_ends_its_tunnels`); `tests/launch.rs` (`session_close_revokes_the_credentials_and_ends_the_tunnels`); `tests/agent.rs` (`the_credentials_of_a_session_can_be_shown_again_until_it_closes`); `src/uri.rs`, `src/ipc.rs` (`the_removed_basic_tofu_auth_fails_closed_naming_its_replacement`); fuzz target `session-credentials` (only the issued credentials tunnel, nothing else ever does). | CI; Fuzz; Manual for Chrome and Edge ([browser-verification.md](browser-verification.md)) |
| 7 | Proxy Basic passwords, the device private key and secret-like URI values are never logged. | `src/http.rs` (`ConnectRequest` `Debug` redacts the credential); `src/proxy/session_credentials.rs` (`SessionCredentials` `Debug` redacts both fields, the verifier keeps an HMAC tag); `src/ipc.rs` (credentials only in a successful `launch` or `credentials` answer, `without_credentials` for printed output); `src/prompt.rs` (the only place they are shown); `src/proxy/mod.rs` (fixed rejection responses); `src/uri.rs` (errors do not echo the URI; the grammar has no field for a secret); `src/lifecycle.rs` (`status` lists host, port, route and source only). | `tests/session_credentials_logs.rs` (`logs_never_contain_the_credentials`); `src/proxy/session_credentials.rs` (`debug_output_redacts_the_credentials`); `src/ipc.rs` (`credential_lines_are_stripped_from_what_is_shown`); `tests/launch.rs` (`open_shows_the_credentials_in_a_prompt_and_session_credentials_shows_them_again`, `without_a_desktop_or_terminal_the_credentials_are_not_shown_but_named`, `session_close_revokes_the_credentials_and_ends_the_tunnels` for the IPC error); `tests/config_cli.rs` (`session_browser_issues_session_credentials_on_an_ephemeral_loopback_port`); `src/http.rs` (`debug_output_redacts_the_proxy_authorization`); `tests/proxy.rs` (`an_established_tunnel_target_is_logged_only_at_debug`); `tests/refused_tunnel_log.rs` (`a_refused_tunnel_is_logged_with_its_target_and_without_credentials`); `src/uri.rs` (`errors_do_not_echo_the_uri`); `src/lifecycle.rs` (`gateways_are_listed_with_host_port_route_and_source_only`); `tests/launch.rs` (`status_reports_gateways_and_agent_sessions_without_secrets_or_changes`); fuzz targets `connect-head` (`Debug` output independent of the credential) and `session-credentials` (every rejection is fixed by its status and the session realm). The private key cannot be logged because it is never exported (item 3). | CI; Fuzz |
| 8 | Without a real IAM identity, Gateinto never claims to be logged in, authorized or attested. | `src/identity/client_cert.rs` and `src/identity/device_key.rs` (wording of warnings and trust notes); `src/check.rs` reports only TLS facts and the `CONNECT` status line. | `src/identity/client_cert.rs` (`unauthenticated_warning_says_the_device_is_not_authenticated`); `src/identity/device_key.rs` (`trust_notes_describe_the_protection`). No test scans every message for such claims. | CI for those messages; Manual review for the rest of the output and the docs |
| 9 | Closing a session or its browser releases connections, the listener, credentials and the temporary profile. | `src/sessions.rs` (`close`); `src/agent.rs`; `src/browser.rs` (marked profile directories, removal without following links). | `tests/sessions.rs` (`closing_a_session_refuses_its_port_while_the_other_keeps_working`, `closing_a_session_aborts_its_established_tunnels`, `closing_every_session_refuses_every_port`); `tests/agent.rs` (`closing_a_session_stops_its_browser_and_removes_its_profile`, `stopping_the_agent_closes_every_session_and_removes_every_profile`, `a_browser_that_cannot_start_leaves_no_session_or_profile_behind`); `tests/launch.rs` (`sigint_and_sigterm_stop_the_agent_after_closing_its_sessions`); `tests/session_credentials.rs` (`closing_a_session_revokes_its_credentials_and_ends_its_tunnels`); `tests/launch.rs` (`session_close_revokes_the_credentials_and_ends_the_tunnels`). All with a fake browser. | CI; Manual for real Chrome and Edge, which may keep running after their windows close ([browser-verification.md](browser-verification.md#launch-uri-and-agent)) |
| 10 | TLS session resumption cannot mix client certificate sessions; it is off in this version. | `src/tls.rs` (`Resumption::disabled()`, early data off). | `tests/session_resumption.rs` (`upstream_handshakes_are_never_resumed`). | CI |
| 11 | `hybrid_required` never falls back to classical key exchange. | `src/tls.rs` (group list per mode, post-handshake check); `src/proxy/mod.rs` (a refused negotiation answers `502`). | `tests/tls_modes.rs` (`hybrid_required_refuses_a_classical_upstream_with_502`); `tests/check_upstream.rs` (`command_fails_when_hybrid_is_required_but_unavailable`); `src/tls.rs` (`negotiation_must_be_tls13_with_an_offered_group`, `hybrid_required_violation_names_the_groups`); `src/proxy/mod.rs` (`refused_negotiation_answers_bad_gateway`). | CI |
| 12 | Software KSP and mock upstream results in CI are never presented as TPM or production gateway verification. | Documentation: the status values in [verification.md](verification.md) and the [compatibility matrix](compatibility.md#compatibility-matrix); the `quickstart` CI job prints a notice when a runner unexpectedly has a TPM. | `tests/device_key_windows.rs` (`key_init_reports_the_software_fallback`) checks that the backend is reported; the labelling itself is a documentation rule. | Manual review of the docs |
| 13 | The installer and device key initialization are separate, and no key is created for the wrong Windows user or `SYSTEM`. | `packaging/wix/gateinto.wxs` (`Scope="perUser"`, no custom action creates a key); `src/lifecycle.rs` (`setup` refuses service accounts by SID and notes elevation). | MSI: no key exists right after a silent install, and the first `setup` creates one; `src/lifecycle.rs` (`service_accounts_are_recognised_by_sid`, `setup_refuses_service_accounts_and_notes_elevation`). | MSI (Windows Server runners, Software KSP); CI for the unit tests; Manual for an elevated or `SYSTEM` install attempt and for client Windows 10 and 11 |
| 14 | A normal uninstall keeps the device key and gateway configuration; a full purge needs explicit confirmation and removes only Gateinto's resources. | `packaging/wix/gateinto.wxs` (uninstall stops the agent; removes `gateinto.exe`, `gateinto-gui.exe`, the Start Menu shortcut, the `gateinto://` handler, the `PATH` entry and the installer's `Gateinto` Run value, and leaves that value's `StartupApproved` entry untouched; on a full uninstall, not an upgrade, it runs `gateinto-gui.exe --uninstall`; the config template is `Permanent` and the device key is not touched); `gui/src/uninstall.rs`, `gui/src/win/run.rs` (`--uninstall` closes running GUIs and removes the GUI's own `Gateinto App` Run value, and then its `StartupApproved` entry, only when that value starts this installed `gateinto-gui.exe`); `src/lifecycle.rs` and `src/identity/device_key.rs` (`reset --purge-device-identity` with an SPKI prefix). | MSI: after uninstall the key and SPKI are unchanged, the edited config file is kept, `gateinto-gui.exe` and the shortcut are gone, the `Gateinto App` Run and `StartupApproved` values of the installed GUI are removed while those of another copy, the `Gateinto` `StartupApproved` entry and an unrelated Run value are kept, and `reset` refuses a wrong prefix and a missing confirmation; `gui/src/uninstall.rs` (`the_value_the_sign_in_switch_writes_is_removed`, `a_value_for_another_program_or_copy_is_kept`, `the_sign_in_value_is_removed_on_a_full_uninstall_but_kept_on_an_upgrade`); `tests/lifecycle.rs` (`reset_with_a_wrong_prefix_deletes_nothing_and_leaves_the_agent_running`, `reset_touches_only_the_named_key`, `reset_keeps_the_key_when_the_agent_cannot_be_stopped`); `tests/cli.rs` (`reset_without_a_terminal_needs_confirm_spki_and_touches_nothing`, `reset_refuses_to_delete_a_file_that_is_not_a_gateinto_config`); `src/identity/device_key.rs` (`purge_with_another_fingerprint_deletes_nothing`); `tests/device_key_windows.rs` (`purge_deletes_only_the_confirmed_software_key`). | MSI; CI; CI (Windows) |
| 15 | A reinstall reuses the existing key and SPKI and never deletes ordinary Chrome or Edge profiles or other software's keys. | `src/lifecycle.rs` (`setup` reuses an existing key); `src/browser.rs` (only marked Gateinto profiles are removed, without following links). | MSI: `setup` after a reinstall reports `device-key: reused` with the same SPKI; `tests/lifecycle.rs` (`setup_after_a_default_uninstall_and_reinstall_reuses_the_key`); `src/browser.rs` (`sweeping_removes_only_marked_gateinto_profiles`, `a_profile_whose_marker_is_gone_is_not_removed`, `removal_does_not_follow_symbolic_links`); `tests/device_key_windows.rs` (`purge_deletes_only_the_confirmed_software_key`). | MSI; CI; Manual for a TPM key and real browser profiles |

## Accepted limitations

These are limits of the design, not open defects:

- Other local programs running with the same OS privileges as the user can
  use the local proxy. See
  [security-model.md](security-model.md#what-it-does-not-protect).
- Session credentials keep out local programs that do not know them, not
  programs running as the same user, which can ask the agent for them; and
  nothing technical stops a user from typing them into a website dialog that
  imitates the proxy sign-in. See
  [security-model.md](security-model.md#local-proxy-authentication-session_credentials).
- Gateinto does not force system-wide traffic through the proxy; only clients
  configured to use it are proxied. A transparent session adds only the
  IPv4 TCP connections of the processes in its own job, and is not an
  enforcement boundary either. See
  [threat-model.md](threat-model.md#non-goals) and
  [security-model.md](security-model.md#routing-scope).
- The elevated `divert` helper of transparent sessions is not a boundary
  against the user: the agent starts it after a UAC prompt, and UAC is not
  a security boundary against code of the same administrator. Its only
  input from the unelevated side is its validated command line and, on the
  pipe, a one-byte startup acknowledgement; any later byte only ends it. It
  reads no configuration and holds no credentials, and the agent reads only
  `ready`, `stopping`, a fixed `error` line and integer counter lines from
  it. See [threat-model.md](threat-model.md#trust-boundaries).
- The helper loads WinDivert, a kernel driver signed by its third-party
  publisher, not by Gateinto; a vulnerability in it is a kernel
  vulnerability. The helper checks the pinned digests through handles it
  holds across the load and refuses another driver version, but the
  digests do not prove which driver binary runs when another product's
  WinDivert driver is already loaded. See
  [threat-model.md](threat-model.md#residual-risks).
- The `gateinto.exe` that the helper runs elevated is not code-signed and,
  in the per-user installation, sits in
  `%LOCALAPPDATA%\Programs\Gateinto`, which the user can write. Code of
  the user can replace it, or plant a DLL beside it, and wait for the next
  UAC prompt; Windows loading the WinDivert files by pathname adds no new
  risk beside that. See [threat-model.md](threat-model.md#residual-risks).
- Gateinto does not authorize access to services on the remote Edge's behalf;
  authorization stays with the upstream. See
  [threat-model.md](threat-model.md#non-goals).
- The GUI starts a process only on an explicit Start agent click: it runs
  `gateinto.exe` from its own directory with `agent --detach`, by absolute
  path, without a shell or `--config`, and never shows the child's output.
  It trusts whatever `gateinto.exe` is in that directory. This is
  unit-tested but has not been tried on a real Windows desktop. See
  [architecture.md](architecture.md).
- The GUI reads config from only two places: the default config file, or the
  absolute path that the running agent answers to the read-only `config`
  request on the per-user IPC endpoint. It trusts that agent as it trusts its
  session list; a program that can serve that endpoint as the user can point
  the GUI at another file the user can read. The answer carries only the
  path, never session credentials or the file's contents. The GUI asks
  within its existing 2-second poll and never writes the file. This is
  unit-tested but has not been tried on a real Windows desktop. See
  [architecture.md](architecture.md).
- The GUI only reads the installer's `Gateinto` value in
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and the `Gateinto`
  value in
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`,
  to show whether the agent starts at sign-in as a fixed On, Off or Unknown
  text. It never writes, creates or deletes either value, never shows their
  contents and never starts the agent because of them. The only Run value the GUI writes is its
  own `Gateinto App`, through the app's sign-in switch. This is unit-tested
  but has not been tried on a real Windows desktop. See
  [architecture.md](architecture.md).
- `gateinto-gui.exe --uninstall`, run by a full uninstall as the user,
  deletes only `Gateinto App` in the user's Run key and its StartupApproved
  entry, and only when the value is a plain string that runs exactly the
  running `gateinto-gui.exe`; `--quit`, run when an upgrade removes the old
  version, deletes nothing. Both close only windows of the GUI's own classes
  whose process has the same user and the same image, by a private exit
  message that clears secrets like any other exit, and never end a process
  by force. Any program running as the user on the same desktop can post
  that message and close the GUI; such a program can already end the GUI
  process. The decision is unit-tested; the Windows calls run only in the
  MSI lifecycle CI job.
- The GUI deletes a file only when the user confirms Remove for a gateway
  added on this device, and then only that gateway's file in `gateways/`,
  with the same checks as `gateinto gateway forget`. It never writes the
  config file and does not touch the device key, its identity or open
  sessions; sessions already open through the gateway stay open until they
  are closed. Refusals show fixed messages without paths, and no credential
  is shown or logged. The demo deletes nothing. This is unit-tested but has
  not been tried on a real Windows desktop. See
  [architecture.md](architecture.md).

## Routing selection

Mixed routing is the default for browser sessions; `gateway` ("All" in the
GUI) is the strict option. A gateway's saved default route is `mixed` unless
the local configuration file or its linked gateway file says `gateway`; a
missing `route` means `mixed`, also in files written before the key existed.
A gateway approved from a link is saved with the route the link named, or
`mixed` when it named none, and the confirmation names that route and warns
about mixed mode. A gateway added in the GUI's Add dialog is saved with the
route chosen there: Mixed is preselected and shows that warning, All is the
strict option. A URI can choose a route for only its new browser session,
which wins over the saved default. A URI can tighten the route of a known
gateway without a prompt, but never loosen it silently: `route=mixed` for a
gateway saved as `gateway` goes through the confirm-token flow with a prompt
saying that the link switches this gateway from All to Mixed for this
session, with the mixed-mode warning (`src/link.rs` `Loosening`, the CLI
prompt in `src/prompt.rs`, the GUI link-approval dialog). The client denies
unless the agent's echo names the link's gateway and both routes, the agent
re-resolves on approval and refuses if anything changed, and refusal,
timeout or any failure opens no session and never falls back to All. The
saved route never changes. In the GUI's link-approval dialog only a mouse
click on Allow, after a 1-second arming delay that restarts when the dialog
is activated, focused, moved or resized, approves; Enter, Space and Escape
always Deny, so a keystroke meant for another window cannot approve a link.
Keyboard-only and screen-reader users cannot approve links there (not yet
verified on Windows). Neither route is an enforced gateway policy. Direct connections expose source IP and
local DNS and bypass gateway authorization; IP matching is a heuristic.
See [session routing](protocol/launch-uri.md#session-routing).

`src/proxy/routing.rs` bounds DNS and direct TCP within half the opening
deadline, uses resolved addresses without another target lookup, and skips
local DNS entirely in gateway mode. Its unit tests inject DNS errors, empty
answers, overlapping/mapped addresses and a stalled resolver. Loopback
`tests/mixed_routing.rs` covers direct relay, inner TLS, early data,
half-close, fallback statuses, authentication, no replay and shutdown.
`tests/launch.rs` covers the URI-to-binary-to-agent pipeline and concurrent
session isolation; `tests/agent.rs` covers retention through approval and
saving the link's route; `tests/h2_connect.rs` covers mixed gateway routes sharing
HTTP/2. These tests run in CI; real browser routing remains Manual in
[browser-verification.md](browser-verification.md#mixed-routing-launch-links).
