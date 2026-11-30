# Compatibility

Detailed evidence. For a one-table summary of what is verified, see
[verification.md](verification.md).

Findings from the project skeleton spike, recorded on 2026-10-16 with Rust 1.97.0
on Linux x86_64. Windows behavior is only type-checked locally; runtime results
on Windows come from CI.

## Compatibility matrix

Each cell names what verified it. "CI (label)" names the GitHub-hosted runner
label; "not run yet" means the job exists but has not produced a result.
Hosted runners have no TPM, so every CI key is a Microsoft Software Key
Storage Provider key. Recorded on 2026-10-17; cells that cite `f4661ea` were
recorded on 2026-10-30, from CI run 41111115882 on that commit.

| Windows | Build | Unit and integration tests | MSI lifecycle | TPM | Real browser |
| --- | --- | --- | --- | --- | --- |
| Windows 10 22H2 client | manual: not yet | manual: not yet | manual: not yet | manual: not yet ([tpm-verification.md](tpm-verification.md)) | manual: not yet ([browser-verification.md](browser-verification.md)) |
| Windows 11 client | manual: not yet | manual: not yet | manual: not yet | manual: not yet ([tpm-verification.md](tpm-verification.md)) | manual: not yet ([browser-verification.md](browser-verification.md)) |
| Windows Server 2022 | CI (windows-2022, `compat.yml`): not run yet | CI (windows-2022, `compat.yml`): not run yet | CI (windows-2022, `compat.yml`): not run yet | none: no TPM on hosted runners | not verified |
| Windows Server 2025 | CI (windows-latest, `ci.yml`); CI (windows-2025, `compat.yml`): not run yet | CI (windows-latest, `ci.yml`); CI (windows-2025, `compat.yml`): not run yet | CI (windows-latest, `ci.yml` `msi` job): passed on f4661ea with the current lifecycle checks; CI (windows-2025, `compat.yml`): not run yet | none: no TPM on hosted runners | not verified |
| 32-bit Windows 10 | CI (windows-latest, `ci.yml` `windows-i686`, 64-bit host): passed on f4661ea | CI under WOW64 on 64-bit Windows Server only: `ci.yml` `windows-i686` passed on f4661ea, `compat.yml` `i686` not run yet; on 32-bit Windows 10: manual: not yet | CI under WOW64 (windows-latest, `ci.yml` `msi` x86 run): passed on f4661ea; on 32-bit Windows 10: manual: not yet | manual: not yet | manual: not yet |
| Windows 7 SP1 | see [windows7-feasibility.md](windows7-feasibility.md); `gateinto-gui.exe`: static import audit only ([GUI static import audit](windows7-feasibility.md#gui-static-import-audit)), never run | manual: not yet | not verified | not verified | not verified |

Windows Server is not client Windows. Windows Server 2022 shares the servicing
base of Windows 10 21H2, and Windows Server 2025 that of Windows 11 24H2; this
is context only. A result on a Server runner does not verify Windows 10 22H2 or
Windows 11 client editions, which differ in editions, installed components,
default policies and browser availability.

`windows-latest` currently resolves to the same Windows Server 2025 image as
`windows-2025`, so `ci.yml` already covers it on every push.
[.github/workflows/compat.yml](../.github/workflows/compat.yml) runs on
`windows-2022` and `windows-2025` weekly and by `workflow_dispatch`, not on
pushes, so
Windows Server 2025 stays pinned when `windows-latest` moves on. Its jobs are
independent: the x64 tests with the static C runtime check, the i686 tests
under WOW64 with the same check, and a release build installed as an MSI by
[.github/scripts/msi-lifecycle.ps1](../.github/scripts/msi-lifecycle.ps1), the
script the `ci.yml` `msi` job also runs.

## Crates

| Crate | Version | Role | Notes |
| --- | --- | --- | --- |
| `rustls` | 0.23.46 | TLS 1.3 client | Latest stable. `0.24.0-dev.*` exists but is a pre-release and is not used. Features: `aws_lc_rs`, `std`. `tls12` is off, so only TLS 1.3 is available. |
| `aws-lc-rs` | 1.18.2 | Crypto provider | Pulled in by `rustls/aws_lc_rs`. Also a direct dependency for SHA-256 fingerprints and the device key self-test signature check; this resolves to the same package, so `Cargo.lock` gains no new crate. |
| `aws-lc-sys` | 0.46.0 | AWS-LC build | Transitive. |
| `rustls-cng` | 0.7.1 | CNG key handle, certificate store | Requires `rustls ^0.23` and `windows-sys ^0.61`. Used with `default-features = false` so it does not enable `rustls/tls12`. `NCryptKey::sign` (`NCryptSignHash`) signs digests. `CertStore::open(CurrentUser, "My")` and `find_all` enumerate `CurrentUser\My`. Its `CngSigningKey` is not used, because it hashes with `BCryptHash` (Windows 10 or later, a static import). Gateinto's own `p256_signer::P256SigningKey` signs TLS 1.3 client authentication and certificates instead: it hashes with aws-lc-rs and DER-encodes the raw signature. That key does not implement `SigningKey::public_key`, so rustls' `CertifiedKey::keys_match` cannot be used; Gateinto compares the certificate's SPKI with the device key's itself. |
| `windows-sys` | 0.61.2 | NCrypt, TBS, registry, token and process FFI | Same major as `rustls-cng`, so key handles are the same type. Features `Win32_System_Registry` (URI handler registration and Chrome and Edge `App Paths`), `Win32_Security_Authorization` (the user's SID as a string, the agent pipe's security descriptor with its owner and DACL, and the client's check of the pipe owner with `GetSecurityInfo`) and `Win32_System_Threading` (the current process token that gives the user's SID, detached agent process flags) were added for the launch URI. `Win32_Storage_FileSystem` also provides `READ_CONTROL` and `SECURITY_IDENTIFICATION` for the agent's probe of an existing pipe. `Win32_System_LibraryLoader` loads `Tbsi_GetDeviceInfo` at runtime; `Win32_System_TpmBaseServices` is kept only for `TPM_DEVICE_INFO`. `Win32_UI_WindowsAndMessaging` (`MessageBoxW`) and `Win32_System_StationsAndDesktops` (`GetProcessWindowStation`, `GetUserObjectInformationW`) show the confirmation for a gateway from a link; all three exist on Windows 7 and are in the import allow-list. `Win32_System_Console` adds `GetConsoleProcessList` to distinguish a temporary launch console from a shared terminal for error notifications; that API exists on Windows XP and later and is in the Windows 7 import allow-list. The transparent session helper (`src/divert/windows.rs`) adds `Win32_System_IO` (`OVERLAPPED`, `GetOverlappedResult` and `CancelIoEx` for the overlapped liveness pipe), `Win32_System_Pipes` (`GetNamedPipeServerProcessId`) and `Win32_System_SystemInformation` (`GetSystemDirectoryW`, the absolute path of `netsh.exe`); its new static imports `CreateEventW`, `CreateMutexW`, `GetNamedPipeServerProcessId` (Windows Vista and later) and `WaitForMultipleObjects` are in the Windows 7 import allow-list. The agent side of the helper (`src/transparent/helper/windows.rs`) adds `Win32_UI_Shell` (`ShellExecuteExW`, `SHELLEXECUTEINFOW` and the `SEE_MASK_*` flags) and uses `GetNamedPipeClientProcessId` from `Win32_System_Pipes` and `GetProcessId` from `Win32_System_Threading`; its new static imports `shell32.dll ShellExecuteExW`, `GetNamedPipeClientProcessId` (Windows Vista and later) and `GetProcessId` (Windows XP SP1 and later) are in the Windows 7 import allow-list. The availability check (`src/transparent/availability/windows.rs`) looks `RtlGetVersion` and `IsWow64Process2` (Windows 10 1511 and later) up at runtime, so neither is a static import. As a Windows dev-dependency for `tests/transparent_windows.rs` only, it adds `Win32_Security` (`GetTokenInformation` with `TokenElevation`, to require an elevated test process) and `Win32_System_Diagnostics_ToolHelp` (`CreateToolhelp32Snapshot`, `Process32FirstW` and `Process32NextW`, to find the helper process). Features do not change `Cargo.lock`. |
| `tokio` | 1.54.1 | Async runtime | Features: `rt-multi-thread`, `net`, `io-util`, `macros`, `time`, `sync`, `process` (starting and watching the browser), `signal` (Ctrl+C and SIGTERM). Named pipes come from `net` on Windows. `signal` adds `signal-hook-registry` 1.4.8 and `errno` 0.3.14 to `Cargo.lock`, built on Unix only. |
| `tokio-rustls` | 0.26.6 | Async TLS | Requires `rustls ^0.23.27`, compatible with 0.23.46. Its default features enable `rustls/tls12`, so it is used with `default-features = false, features = ["aws_lc_rs"]`. |
| `h2` | 0.4.20 | HTTP/2 CONNECT, HPACK and flow control | MIT; declared Rust 1.63. Stable release; uses the existing Tokio runtime and rustls TLS stream. Push disabled; one initialization PING/PONG barrier, no recurring PING keepalive. |
| `http` | 1.5.0 | HTTP/2 request and response types | MIT OR Apache-2.0; declared Rust 1.57. |
| `bytes` | 1.12.1 | Bounded HTTP/2 DATA buffers | MIT; declared Rust 1.57. Already present through Tokio; now also direct. |
| `webpki-roots` | 1.0.10 | Default upstream roots | Mozilla root program as static data. License CDLA-Permissive-2.0. Replaced entirely by `--ca-file`. |
| `tracing` | 0.1.44 | Logging | |
| `tracing-subscriber` | 0.3.23 | Log output | `default-features = false, features = ["fmt", "std", "env-filter"]`. |
| `rcgen` | 0.14.10 | Test certificates | Dev-dependency, `default-features = false, features = ["aws_lc_rs", "pem"]`. Requires Rust 1.88, which sets the crate's `rust-version`. |
| `clap` | 4.6.7 | CLI | `derive` feature. |
| `serde` | 1.0.229 | Configuration file | `derive` feature. Latest stable; `rust-version` 1.56. Also pulls `serde_core` and `serde_derive` 1.0.229. |
| `toml` | 1.1.8+spec-1.1.0 | Configuration file | `default-features = false, features = ["std", "serde", "parse"]` (no writer). Latest stable; `rust-version` 1.85. Pulls `toml_parser` 1.1.5, `toml_datetime` 1.1.2, `serde_spanned` 1.1.2 and `winnow` 1.0.4. `Cargo.lock` also lists `toml_writer`, `indexmap`, `hashbrown` and `equivalent` as entries of disabled optional features; they are not built (`cargo tree -p toml -e normal`). |

The HTTP/2 dependencies add nine lockfile packages: `h2` 0.4.20, `http` 1.5.0,
`atomic-waker` 1.1.2, `fnv` 1.0.7, `futures-core` and `futures-sink` 0.3.34,
`itoa` 1.0.18, `slab` 0.4.12 and `tokio-util` 0.7.20. They use MIT or
MIT/Apache-2.0 licenses and their declared MSRVs are at most 1.85 (`fnv` has
no declared MSRV). Existing `indexmap` 2.14.2 and `hashbrown` 0.17.1 become
active dependencies through `h2`; both declare Rust 1.85 and MIT/Apache-2.0
licenses. Existing lockfile versions are retained. The project remains on
Rust 1.88. HTTP/2 protocol and lifecycle decisions are in
[protocol/http-connect.md](protocol/http-connect.md); a real gateway remains
unverified.

All of `rustls`, `rustls-cng` and `tokio-rustls` resolve to a single `rustls`
0.23.46 in the dependency graph, and `rustls/tls12` is not enabled on any
target.

`webpki-roots` was chosen over `rustls-native-certs` for the default roots: it
is pure data, behaves the same on every platform and in CI, and adds no
platform certificate store code. The cost is that roots added to the Windows
store (for example an enterprise CA) are not trusted; such deployments pass
`--ca-file`.

## Verified

Locally on Linux:

| Claim | How |
| --- | --- |
| Crate versions above are the latest stable releases on crates.io. | `cargo search <crate>`, `cargo info <crate>`, crates.io API `/api/v1/crates/<crate>/versions`. |
| `rustls-cng` 0.7.1 depends on `rustls ^0.23`; `tokio-rustls` 0.26.6 depends on `rustls ^0.23.27`. | crates.io API `/api/v1/crates/<crate>/<version>/dependencies`. |
| `rustls`, `rustls-cng` and `tokio-rustls` resolve to one `rustls`. | Scratch crate with all three plus `rcgen` and `aws-lc-rs`, then `cargo tree -i rustls --target all -e normal`. |
| `rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768` exists. | Used by `src/tls.rs`; compiles. |
| `ClientConnection::negotiated_key_exchange_group()` returns the negotiated group. | `tests/key_exchange.rs`. |
| A client limited to `[X25519MLKEM768, X25519]` negotiates `X25519MLKEM768` over TLS 1.3, falls back to `X25519`, and fails with `NoKxGroupsInCommon` against a `secp256r1`-only server. | `cargo test --test key_exchange`. |
| Without `prefer-post-quantum`, the rustls `aws_lc_rs` default provider puts `X25519` before `X25519MLKEM768`, so the explicit group list is required. | Temporarily replacing the list with `default_provider().kx_groups` made two `key_exchange` tests fail. |
| `rustls/tls12` is off with `tokio-rustls` added, and one `rustls` is used. | `cargo tree -e features -i rustls --target all` lists no `tls12`; `cargo tree -i rustls --target all -e normal`. |
| The crate builds and all tests pass with Rust 1.88.0, the declared `rust-version`. `rcgen` and `time` declare 1.88. | `cargo +1.88 test --all-targets --all-features --locked`; `cargo metadata` `rust_version` fields. |
| The double `CONNECT` data path, status mapping, limits, half-close and early data behave as documented in the README. | `tests/proxy.rs` against an in-process TLS 1.3 upstream proxy fixture, loopback only. |
| Windows code type-checks and passes clippy for `x86_64-pc-windows-msvc`, including `src/identity/windows_cng.rs`, `tests/device_key_windows.rs`, `tests/mtls_windows.rs`, and (since the TLS modes and configuration file work) `src/config.rs`, `src/check.rs`, `tests/tls_modes.rs`, `tests/check_upstream.rs` and `tests/config_cli.rs`. | See below. |
| The device key lifecycle rules hold: an existing `tpm` or `software` key is reused; both providers are always probed, and keys in both are an error for `key init` and a warning for `key info`; a TPM that is present but not ready during lookup is an error that creates nothing in either provider, even when a software key exists; any other open failure than "not found" or "provider unavailable" is an error and creates nothing; an unavailable TPM, a failed TPM creation or a failed TPM self-test falls back to software (deleting a half-created TPM key first); a TPM reported as not ready while TPM Base Services report `TBS_E_TPM_NOT_FOUND`, or while `Tbsi_GetDeviceInfo` is missing (expected on Windows 7), counts as unavailable, so a software key is created on first init (or an error with fallback disabled, creating nothing) and reused afterwards, while not ready with a TPM present stops with an error and creates nothing; disabled fallback is an error; `--backend software` skips the TPM; `key info` never creates. | Unit tests in `src/identity/device_key.rs` against a fake key store. |
| The DER SubjectPublicKeyInfo built from an uncompressed P-256 point equals the one AWS-LC produces; the fingerprint is lowercase hex SHA-256; the ECC public blob parser rejects a wrong magic, a wrong `cbKey` and wrong lengths with a specific error. | Unit tests in `src/identity/encoding.rs`. |
| CNG status codes are classified as "not found" (`NTE_BAD_KEYSET`, `NTE_NOT_FOUND`, `NTE_NO_KEY`), "provider unavailable", meaning absent (`NTE_PROV_DLL_NOT_FOUND`, `NTE_BAD_PROVIDER`, `NTE_DEVICE_NOT_FOUND`, `TBS_E_TPM_NOT_FOUND`), "provider not ready", meaning present but not usable now (`NTE_DEVICE_NOT_READY`, `NTE_PROVIDER_DLL_FAIL`, `TBS_E_SERVICE_NOT_RUNNING`, `TBS_E_SERVICE_DISABLED`), or other failures. When opening a provider fails, "not found" codes also count as absent; "not ready" and other failures are passed through and stop the lookup. A "not ready" result from the Platform Crypto Provider becomes "provider unavailable" only when the TPM Base Services probe returns `TBS_E_TPM_NOT_FOUND`; a successful probe or any other probe failure keeps it "not ready", with the probe result appended to the reason; the probe runs only for "not ready". | Unit tests in `src/identity/cng_status.rs`. Whether Windows actually returns these codes is not verified; see Unverified. |
| `gateinto key init` and `key info` fail with "device keys are only supported on Windows" on other platforms. | `tests/cli.rs`. |
| TLS modes offer `[X25519MLKEM768, X25519]` (`hybrid_preferred`), `[X25519MLKEM768]` (`hybrid_required`) and `[X25519]` (`classical_only`); the post-handshake check accepts only TLS 1.3 with a group the mode offers. | Unit tests in `src/tls.rs`. |
| Through the proxy, against in-process upstream fixtures offering `[X25519MLKEM768, X25519]` (hybrid) or `[X25519]` (classical): `hybrid_preferred` negotiates `X25519MLKEM768` with the hybrid and `X25519` with the classical upstream and both tunnels relay data; `hybrid_required` negotiates `X25519MLKEM768` with the hybrid upstream, and with the classical one the upstream handshake fails with `NoKxGroupsInCommon` and the local client gets `502`, never `200`; `classical_only` negotiates `X25519` with the hybrid upstream; every mode still rejects an untrusted CA and a name mismatch with `502`. The negotiated group is recorded on the fixture's server side. | `tests/tls_modes.rs`. |
| Upstream connections never resume a session or send early data: `enable_early_data` is off, and a second handshake with the same client configuration against a fixture that issues session tickets is full on both sides. Temporarily removing `Resumption::disabled()` made the test fail with `HandshakeKind::Resumed`. | `tests/session_resumption.rs`. |
| The negotiated version and group are logged once per TLS connection at `debug` and not at `info`, for the default and each `--tls-mode`. | `tests/proxy.rs` (spawning the binary). |
| `check-upstream` reports TLS 1.3, the negotiated group (`X25519MLKEM768` or `X25519` per fixture and mode), a `TLS13_*` cipher suite, the server certificate subject and whether a client certificate was not requested, requested but not sent, or sent; with `--target` the upstream status line only (no headers or body). The binary prints the group for each fixture and mode and exits nonzero for `hybrid_required` against the classical fixture, an unreachable upstream, an untrusted CA, a non-`2xx` `CONNECT` reply and a malformed `--target`. | `tests/check_upstream.rs` (library calls and the binary). |
| Configuration file: every section and key, defaults, unknown keys and sections (including the earlier `[listen]`, `[upstream]` and `[tls]`) rejected, invalid values rejected, gateway names limited to 1 to 64 characters from `[A-Za-z0-9_-]` (as table keys and for `--gateway`), a missing or incomplete upstream is an error naming the gateway and `--upstream-host`/`--upstream-port`, the only gateway is used without `--gateway`, several gateways without `--gateway` and a reference to an unknown gateway are errors listing the configured gateways, the removed `[device_session]` section is refused with an error naming it, gateway lookup by name reads only the loaded file, flags override the selected gateway key by key and leave the others unchanged, relative paths in every gateway resolve against the file, errors name the file, `config.example.toml` parses. Through the binary: `check-upstream`, `session browser`, `key init` and `key info` read `--config`; flags override it; `check-upstream --gateway` checks the named gateway, applies flags to it and names the file and the configured gateways for an unknown one; `check-upstream` and `session browser` refuse several gateways without `--gateway` and limits beyond the HTTP/2 bound; `[limits] max_concurrent_tunnels` takes effect in `session browser`; the removed `proxy` command is rejected. | Unit tests in `src/config.rs`; `tests/config_cli.rs`; `tests/cli.rs`. |
| Sessions: several sessions in one process each bind their own loopback listener (ephemeral ports differ), build their own TLS client configuration and resolver, and with a self-signed source issue their own certificate, so the upstream fixture sees one fingerprint per session over several alternating tunnels, the same SPKI for all, and never the source's or the other session's certificate, on one gateway and on two gateways (each session reaching only its own upstream). Closing a session refuses new connections on its port without reaching the upstream, aborts its established tunnels, and leaves the other session's tunnels and new tunnels working with their own certificate; closing every session refuses every port. A required self-signed certificate that cannot be issued for a session fails its start; an optional one starts the session without a client certificate. A non-loopback listen address is refused. | `tests/sessions.rs`; unit tests `a_reissue_has_its_own_certificate_for_the_same_key` in `src/identity/certificates.rs` and `a_session_gets_its_own_self_signed_certificate_but_shares_a_fixed_one` in `src/identity/client_cert.rs`. |
| `session_credentials`: the user name is the fixed `gateinto` and any other is refused; generated passwords are grouped, drawn uniformly from the 31-symbol alphabet and fresh per session; a `CONNECT` without credentials gets `407` with `Proxy-Authenticate: Basic realm="Gateinto session <hex>", charset="UTF-8"` and reaches no upstream; the issued credentials work for many sequential and concurrent tunnels and are not forwarded upstream; an unknown credential gets `407`, also when it is the first one, and never starts to work; a rejected request causes no DNS lookup, routing decision or gateway connection; malformed credentials get `400`; the failure limit answers `429` with `Retry-After` even for the issued credentials; sessions have distinct credentials that work only on their own port; closing a session ends its tunnels, closes its port, and a new session's credentials differ so the old ones get `407`; `trace` logs contain neither the password nor a base64 credential. Through the binary: `session browser` listens on an ephemeral loopback port, prints `listen` and `realm` but not the credentials, shows them in the prompt, and fails closed when there is nowhere to show them; two processes have separate ports, realms and credentials; `basic_tofu` in a link or an IPC request is refused with an error naming `session_credentials`. | Unit tests in `src/proxy/session_credentials.rs`, `src/http.rs`, `src/prompt.rs`, `src/uri.rs` and `src/ipc.rs`; `tests/session_credentials.rs`; `tests/session_credentials_logs.rs`; `tests/config_cli.rs`. The prompt is captured through a test hook; the Windows message box is only type-checked. |
| `os_user`: TCP table rows decode addresses and network-order ports, and the owner is the row whose local end is the client and whose remote end is the listener, also for IPv6 with a scope and IPv4-mapped addresses, an IPv4 client is also looked up as an IPv4-mapped row in the IPv6 table, rows without an owning process lose to rows with one, and a row count beyond the table buffer is a lookup error; with a fake owner lookup, the lookup sees the client and listener addresses, a passed check tunnels without credentials, every denial falls back to the exact `Basic` `407` when `session_credentials` is offered (where the issued credentials still pass) and is `403` with `Connection: close` when `os_user` is alone, denials never count toward `429` while wrong session credentials still do, a lookup that outlasts the connect timeout gets `408` without waiting for it and is logged, only the first denial of a session is a warning, and no lookup happens without `os_user`; browser sessions offer `os_user` with `session_credentials` on Windows only when the browser is in a job and their launch answers carry no credentials then, while a browser without a job gets only `session_credentials` and its launch answer carries them; when putting the browser in its job fails, the agent closes that attempt's session, logs one warning and starts the browser again without a job in a session that accepts only `session_credentials`, and its launch answer carries the credentials; binding a proxy with `os_user` fails outside Windows and Linux and succeeds on Linux; on Linux, over a fake `/proc` tree with real live, sleeping, zombie and reaped processes for the pidfd, a live holder of our uid is accepted, an IPv4 client is also found as a mapped row in `tcp6` and an IPv6 client only in `tcp6`, no row, inode 0, a holder of a different socket, an exited and a zombie holder are "no owner", a row or a holder with another uid in any of the four fields is another user, a holder of our uid wins over one of another uid, an unreadable process next to a readable holder is accepted while an unreadable process or a malformed status without a holder is a lookup failure, processes of other uids are not inspected, an unreadable or malformed table is a lookup failure, a passed deadline stops the scan as a timeout that gets `408`, and `ENOSYS` from `pidfd_open` is a lookup failure; job command lines quote arguments for the Microsoft C runtime and refuse NUL. | Unit tests in `src/proxy/os_user.rs`, `src/proxy/os_user/linux.rs`, `src/proxy/local_auth.rs`, `src/proxy/mod.rs`, `src/job.rs` and `src/agent.rs`; `tests/agent.rs`, `tests/launch.rs`. The real Linux lookup is exercised by `tests/os_user_linux.rs` (the current user tunnels without credentials; with `GATEINTO_TEST_SUDO_NOBODY=1`, set by the `ubuntu-latest` job, a client under `sudo -u nobody` gets `403` and the warning names another OS user). The real lookup and job are exercised only by `tests/os_user_windows.rs` (the current user tunnels without credentials, a connection from outside a job gets `403`, a process started in the job tunnels and the upstream sees its `CONNECT`), `tests/job_windows.rs` (killing the browser process ends its children and leaves the job with no active process; dropping it empties the job in the background on a runtime and before returning outside one) and a unit test in `src/job.rs` (the suspended-and-assign fallback runs the process inside the job), which passed on `windows-latest` on `f4661ea`. |
| Containment prerequisites on Linux, over fake trees in temporary directories: a complete tree passes and returns `/usr/bin/systemd-run`, whatever the process's own cgroup (`/`, a `session-<n>.scope` outside `user@<uid>.service`, or below it) and with v1 lines before the `0::` line; `cgroup.controllers` missing, a directory or a symbolic link is "no cgroup v2"; an unreadable, empty, v1-only or malformed `/proc/self/cgroup`, two `0::` lines, a cgroup that is missing, deleted (`... (deleted)`), a file, or has a `..` component (also when the joined path exists) is "own cgroup not visible"; `XDG_RUNTIME_DIR` unset, empty, relative (also when it names the real directory from the current directory), missing, a file, a symbolic link, with any group or other bit, or owned by another uid is refused; the user manager is found with only `bus` or only `systemd`, and refused with neither, with `bus` not a socket or a symbolic link, with `systemd` a file or a symbolic link, and (as root) with either owned by another uid even if the other is fine; the delegated cgroup missing, a file, a symbolic link or of another uid is refused; `systemd-run` falls back from `/usr/bin` to `/bin` only when the first is missing, a dangling link counts as missing, a link to a safe file is accepted and (as root) a link to a file of another uid is refused, while a group- or other-writable, non-executable, non-regular, foreign-owned or uninspectable (`ENOTDIR`) first candidate is refused without falling back, and a relative candidate is refused; the first missing piece in check order is reported; every refusal is `Unsupported` with a fixed message; the real check uses `/proc`, `/sys/fs/cgroup`, `XDG_RUNTIME_DIR`, the effective uid and the two fixed candidates. Also run as uid 65534 with `TMPDIR` in a directory it owns. | Unit tests in `src/job/linux.rs`. On this hybrid host the real check fails with the cgroup v2 message; it has not passed on a host with a user manager. |
| `status`, `setup` and the account check on Linux: `status` prints `device-key: unavailable: no device key backend on Linux; connections are unauthenticated`, the config, gateway and agent lines, `transparent-sessions: unavailable: transparent sessions need Windows` (with no `transparent-engine` line while no agent runs) and the `uri-handler` line, then `terminal-sessions: not supported on Linux yet`, `terminal-containment: available` or `unavailable:` with one of the fixed prerequisite messages, and `os-user: not offered by any session on Linux yet; pidfd_open is available`, in that order and with exact text in a temporary XDG tree; an override warning comes first among these lines, with control and format characters escaped; `ENOSYS` and other errors from `pidfd_open` give their own `os-user` text; each missing containment prerequisite of a fake tree gives its fixed message; with `gateinto` registered, `status` shows it with no warning, and with `XDG_CURRENT_DESKTOP=KDE` and a `kde-mimeapps.list` naming another installed desktop file it shows `another program` and the `uri-handler-warning` naming that file and id, while a lookup that finds no installed default for our installed desktop file gives the warning without a file and a foreign desktop file gives none; `setup` prints the config lines and then fails with the Linux message and no `device-key` line; `setup` and `uri register` refuse an existing home or XDG root of another uid (a directory chowned to uid 65534 when run as root, `/` otherwise) with the ownership message before reading a missing `--config`, and create nothing there, while `key init` is not refused by it; only effective uid 0 is warned about, and `uri register` writes exactly the warning to stderr as root and nothing as another user. | Unit tests `only_root_is_warned_about`, `the_os_user_state_names_a_kernel_without_pidfd_open` and `the_linux_status_puts_an_escaped_override_warning_before_the_terminal_and_os_user_lines` in `src/lifecycle.rs`, `only_an_anchor_of_another_user_fails_the_owner_check` and `an_installed_handler_reports_a_default_that_overrides_it` in `src/registration/handler.rs`, `the_availability_names_each_missing_prerequisite_with_a_fixed_message` in `src/job/linux.rs` and `the_pidfd_probe_of_this_process_succeeds_on_this_kernel` in `src/proxy/os_user/linux.rs`; `tests/cli.rs` (`status_on_linux_reports_the_device_key_terminals_and_os_user_as_they_are`, `setup_on_linux_points_to_uri_register`) and `tests/uri_registration_linux.rs`. Run locally as root on a cgroup hybrid host, where `terminal-containment` is the cgroup v2 message, and as uid 65534. The `ENOSYS` text is checked only with a constructed error; `terminal-containment: available` has not been seen from the binary. |
| Launch URIs and the agent, on Linux with a Unix socket and a fake browser: the strict URI grammar and its rejections; `open` refusing invalid URIs before any agent exists, starting a detached agent, and later calls reaching it; the agent re-validating requests, refusing unknown profiles, malformed and oversized requests, launches beyond 5 a minute (a lower limit in the test) and beyond the session cap; each launch starting a new session and a browser with its own marked profile directory, the session's proxy and the configured `portal_url` or `about:blank`; a tunnel with the issued session credentials through the launched session; the credentials returned to `open` and shown in the prompt but not printed, shown again by `session credentials <id>` until the session closes, then refused with `no session <id>`; `session close` ending the session's tunnels; the browser's exit, `session close`, `stop`, SIGINT and SIGTERM closing the session and deleting the profile; stale profiles swept at agent start without touching other directories; a second agent refused. The registration command string and its recognition. | `tests/agent.rs`, `tests/launch.rs`; unit tests in `src/uri.rs`, `src/ipc.rs`, `src/agent.rs`, `src/browser.rs`, `src/registration.rs`. Also passed on `windows-latest` on `f4661ea`, which runs the Windows paths of `tests/agent.rs` and `tests/launch.rs` (named pipe, SID), and `tests/uri_registration.rs` for the registry. |
| `key init` flags override `[device_key] software_fallback_on_first_create` in both directions (`--no-software-fallback` over `true`, `--software-fallback` over `false`), the default allows fallback, and the two flags cannot be combined. | Unit tests in `src/main.rs`. |
| The `[default: ...]` values in `--help` of `check-upstream`, `session browser` and `key` match `DEFAULT_KEY_NAME`, the default backend, TLS mode and client certificate mode. Temporarily changing `DEFAULT_KEY_NAME` made the test fail. | `tests/cli.rs`: `help_defaults_match_the_real_defaults`. |
| The crate, including `serde` and `toml`, builds and all tests pass with Rust 1.88.0. | `cargo +1.88 test --all-targets --all-features --locked`. |

### Windows type check from Linux

`cargo xwin` could not download the MSVC CRT through the network proxy (403),
and its `windows-msvc-sysroot` backend failed to compile AWS-LC's `hrss.c`
because of conflicting SSE intrinsic headers. Type checking does not link, so
AWS-LC's C build can be replaced by a stub "system" install that only provides
headers and the pre-generated bindings shipped in `aws-lc-sys`:

```sh
rustup target add x86_64-pc-windows-msvc
SYS=$(dirname $(cargo metadata --format-version 1 | jq -r '.packages[] | select(.name=="aws-lc-sys") | .manifest_path'))
STUB=$(mktemp -d)
mkdir -p "$STUB/lib" && cp -r "$SYS/aws-lc/include" "$STUB/" && touch "$STUB/lib/crypto.lib"
python3 -c 'import re,sys; s=open(sys.argv[1]).read(); open(sys.argv[2],"w").write(re.sub(r"#!\[allow\([^\]]*\)\]","",s,count=1))' \
  "$SYS/src/x86_64_pc_windows_msvc_crypto.rs" "$STUB/bindings.rs"
AWS_LC_SYS_SYSTEM_DIR="$STUB" AWS_LC_SYS_SYSTEM_BINDINGS="$STUB/bindings.rs" \
  cargo clippy --target x86_64-pc-windows-msvc --all-targets --all-features --locked -- -D warnings
```

This checks Rust types and FFI signatures only. Nothing is linked or run.

The same check passes for `i686-pc-windows-msvc` (`rustup target add
i686-pc-windows-msvc`) with stub `cc` and `ar` scripts set as
`CC_i686_pc_windows_msvc` and `AR_i686_pc_windows_msvc` and a `nasm` on `PATH`,
since the `aws-lc-sys` build script assembles the x86 sources even for a type
check.

### 32-bit Windows (i686)

`i686-pc-windows-msvc` is built and released as an executable next to the x64 one.
What is verified:

- CI (`windows-i686` job in [.github/workflows/ci.yml](../.github/workflows/ci.yml))
  builds it on `windows-latest` and runs
  `cargo test --workspace --target i686-pc-windows-msvc --all-targets --all-features --locked`.
  The tests run as 32-bit processes under WOW64 on 64-bit Windows Server,
  including the CNG Software KSP tests, the named-pipe agent tests and the
  registry tests. The job then runs the static C runtime check on the 32-bit
  `gateinto.exe`. `dumpbin` from the `Hostx64\x64` toolset reads the import
  table of 32-bit PE files as well, and the `KERNEL32.dll` check is
  case-insensitive.
- The release workflow runs the same tests, builds the release binary and runs
  the static C runtime check before packaging.
- The CI job passed on `f4661ea` (run 41111115882). The release workflow has
  not run these steps yet.
- The `transparent-windows` CI job also runs the transparent session tests as
  the i686 build under WOW64, with the x86 WinDivert files; that run passed on
  ddc4cb5 (run 46460713505). See [Transparent sessions](#transparent-sessions).

Not verified: running on a real 32-bit Windows 10 installation, a TPM key from a
32-bit process, Chrome or Edge launched by a 32-bit agent, and transparent
sessions on 32-bit Windows. The x86 MSI is installed only under WOW64 in CI
(`ci.yml` `msi`, x86 run, with the i686 debug build) and is untested on
Windows 7.

`aws-lc-sys` 0.46.0 compiles the `generated-src/win-x86/*.asm` sources with
NASM (`-f win32`). Its prebuilt NASM objects exist only for `x86_64`
(`use_prebuilt_nasm` requires `target_arch() == "x86_64"`), and without NASM
the build stops with "NASM command not found! Build cannot continue."
`aws-lc-rs` recommends installing NASM from nasm.us. The i686 jobs install
NASM 2.16.03 with `ilammy/setup-nasm` v1.5.2 (pinned by commit SHA), which downloads that release from
nasm.us; the x64 jobs do not install it, so they keep using the prebuilt
objects. `aws-lc-sys` ships pre-generated `i686-pc-windows-msvc` bindings, so
no `libclang` is needed.

A 32-bit process on 64-bit Windows sees a different registry and environment:

- Reads from `HKLM\SOFTWARE` are redirected to `WOW6432Node`, where 64-bit
  Chrome and Edge do not register their App Paths. Gateinto reads the
  registry with `KEY_WOW64_64KEY` (`RRF_SUBKEY_WOW6464KEY` for
  `RegGetValueW`), so 32-bit and 64-bit builds see the same keys.
  `src/registry.rs` tests this by creating a key under `HKLM\SOFTWARE` in the
  64-bit view and reading it back. Without the flag it is expected to fail in
  the 32-bit build only (both views are the same in a 64-bit process); this
  has not been observed yet. It skips outside GitHub Actions when the
  process is not elevated.
- `ProgramFiles` is `C:\Program Files (x86)` in a 32-bit process. Browser
  discovery also looks under `ProgramW6432` (the 64-bit `Program Files`), so it
  finds 64-bit Chrome and Edge installed there; duplicates are dropped when
  both variables name the same folder. Unit tests in `src/browser.rs` cover
  both environments.
- `HKCU\Software\Classes\gateinto` (the URI handler) and
  `HKCU\...\CurrentVersion\Run` are not redirected, so registration is the
  same for both builds. The handler registered by a 32-bit build points to the
  32-bit exe.
- No code casts pointers or handles to integers; `usize` casts are between
  `usize` and `u32` or `u64` and are lossless on 32-bit.

### On GitHub Actions

The CI workflow ([.github/workflows/ci.yml](../.github/workflows/ci.yml))
runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets
--all-features --locked -- -D warnings` and `cargo test --workspace --all-targets
--all-features --locked` in two jobs, `ubuntu-latest` and `windows-latest`. Pull requests that change
only Markdown files or files under `docs/` skip the workflow, except changes to
`README.md` and `docs/quickstart.md`; no test or job reads any other
documentation file. `master` has no required status checks. If required checks are ever added,
this paths filter has to change, because a skipped workflow never reports
its checks and the pull request would wait for them forever. Pushes to `master` always run it. A new push to a pull
request cancels the run still in progress for it.
Other runs, such as pushes to `master`, each get their own concurrency group,
so none of them is cancelled or replaced by a later one.

A `build-windows-release` job runs the quickstart's
`cargo build --release --locked` on `windows-latest`, builds the
`test_upstream` example, checks the release `gateinto.exe` with the static C
runtime check below and uploads both executables; the `quickstart` and `msi`
jobs download them instead of compiling. This split, and the `quickstart` job
in its current form, passed in CI on `f4661ea` (run 41111115882); the detailed
results below were recorded earlier, when each job built its own binary. The
`quickstart` job runs the
[quickstart](quickstart.md) commands on `windows-latest` with that release
build: `key init` and `key info` (asserting
the software key created after the TPM fallback, or printing the backend if a
TPM is ever present), `check-upstream` with a configuration file derived from
`config.example.toml` (asserting `TLSv1_3`, `X25519MLKEM768` and the
upstream's `200` for `example.com:443`). It no longer tunnels `curl.exe`
through a session, because a session's credentials are only shown in a
prompt and the runner has no desktop or terminal; the integration tests cover
the relay, `200` and `405` through a session. The upstream is `examples/test_upstream.rs`, a development-only cargo
example built on `tests/fixture/`: it generates a throwaway test CA, writes
only the CA certificate, listens on loopback only, accepts TLS 1.3 with
`X25519MLKEM768` and `X25519`, and relays one `CONNECT`. Its in-process tests
run in both CI jobs. The job has run and passed: `key init` created a software
key after the TPM fallback and `key info` matched it; `check-upstream` reported
`TLSv1_3`, `X25519MLKEM768`, `TLS13_AES_256_GCM_SHA384` and
`HTTP/1.1 200 Connection established` for `example.com:443`; `curl.exe` got
`200` and `405`; and `certutil -delkey` removed the key afterwards.

Every job that compiles Rust uses `Swatinem/rust-cache` v2.9.3 (pinned by commit SHA) with its own
`shared-key`. The CI jobs save their cache only on `master`, so pull requests
restore the `master` cache without evicting it with their own. The Windows 7
workflow saves its cache only when it is started by hand (`workflow_dispatch`),
so a run started from `master` fills the cache that its pull request runs
restore. The release
workflow only restores caches (`save-if: false`): the x64 build restores the
`windows-latest` CI job's cache (`shared-key: check-windows-latest`) and runs
the same `cargo test --all-targets --all-features --locked` without `--target`
(the runner's host is `x86_64-pc-windows-msvc`), so it reuses that job's debug
build; the i686 build restores the `windows-i686` CI job's cache and reuses its
debug build of the same `cargo test --target i686-pc-windows-msvc`. Neither cache contains a
`target\<target>\release` directory, so each shipped `gateinto.exe` is
compiled from scratch, and a release never writes a cache.

The release workflow
([.github/workflows/release.yml](../.github/workflows/release.yml)) ran once
via `workflow_dispatch` on a branch and produced the `x86_64-pc-windows-msvc`
zip artifact. No release was created and no tag was pushed. The workflow has
since been changed to publish the rolling `alpha`, `beta` and `latest`
releases with bare executables and the MSI (see
[install.md](install.md#releases)); that version has not run yet.

### Static C runtime

Builds before the static C runtime change imported `VCRUNTIME140.dll` and the
UCRT (`api-ms-win-crt-*`). On Windows 10 only `VCRUNTIME140.dll` was missing
without the Visual C++ Redistributable, because the UCRT ships with Windows
10; the UCRT only matters on Windows 7 and 8.1. `.cargo/config.toml` now sets
`-C target-feature=+crt-static` for `cfg(all(windows, target_env = "msvc"))`,
which covers `x86_64-pc-windows-msvc`, `i686-pc-windows-msvc` and
`i686-win7-windows-msvc`. No
workflow sets `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS`, which would replace
these flags.

AWS-LC's C code follows the same setting. `aws-lc-sys` 0.46.0 uses its `cc`
builder here; it does not call `cc::Build::static_crt`, so `cc` 1.9.0 reads
`CARGO_CFG_TARGET_FEATURE` and passes `-MT` instead of `-MD` when it contains
`crt-static`. The CMake builder checks the same variable (`is_crt_static` in
`builder/main.rs`) and sets `CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`. In a
Linux cross build for `x86_64-pc-windows-msvc` with a logging stub compiler,
all 257 AWS-LC compiler invocations got `-MT`; with `RUSTFLAGS` set in the
environment they got `-MD`.

`.github/scripts/assert-static-crt.ps1` runs `dumpbin /dependents` (found with
`vswhere`) and fails if `gateinto.exe` depends on `VCRUNTIME*.dll`,
`MSVCP*.dll`, `MSVCR*.dll`, `CONCRT*.dll`, `VCOMP*.dll`, `VCCORLIB*.dll`,
`ucrtbase*.dll` or `api-ms-win-crt-*.dll`, or if the list lacks
`KERNEL32.dll`. The `windows-latest` CI job runs it on the debug binary that
`cargo test` builds, the `build-windows-release` CI job on the release binary
used by the `quickstart` and `msi` jobs, the release workflow on the release
binary of each target before packaging, the `windows-i686` CI job on the
`i686-pc-windows-msvc` debug binary, and the Windows 7 workflow on the
`i686-win7-windows-msvc` builds of `gateinto.exe` and `gateinto-gui.exe`,
whose import table names `kernel32.dll` in lower case; the `KERNEL32.dll` check
is case-insensitive. Whether the binary starts on a Windows 10 machine without
the redistributable has not been checked; only this import check verifies it.

On `windows-latest`:

| Claim | How |
| --- | --- |
| For `x86_64-pc-windows-msvc`, `aws-lc-sys` builds with only the runner's preinstalled tools. This is expected because `rustls/aws_lc_rs` enables `aws-lc-rs/prebuilt-nasm` and `aws-lc-sys` ships pre-generated `x86_64-pc-windows-msvc` bindings. `i686-pc-windows-msvc` needs NASM; see [32-bit Windows](#32-bit-windows-i686). | The x64 jobs have no NASM or CMake setup step. |
| Creating, opening, exporting and deleting an ECDSA P-256 persisted key in "Microsoft Software Key Storage Provider" works; creating an existing key fails. | `tests/windows_cng.rs`: `creating_an_existing_key_fails`, `exported_public_key_is_an_uncompressed_p256_point`, `persisted_key_can_be_reopened_and_deleted`. |
| `NCryptSignHash` returns a 64-byte raw `r \|\| s` signature for P-256. | `tests/windows_cng.rs`: `ncrypt_signature_is_raw_r_and_s`. |
| `gateinto::identity::p256_signer::P256SigningKey` over a CNG key produces a DER `ECDSA-Sig-Value` for `ECDSA_NISTP256_SHA256`, verified with `aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1`, and returns no signer when offered only `ECDSA_NISTP384_SHA384` and `RSA_PSS_SHA256`. | `tests/windows_cng.rs`: `rustls_signer_produces_der_ecdsa_p256_sha256_signature`, `rustls_signer_rejects_unsupported_schemes`. |
| An in-process TLS 1.3 handshake succeeds in which a rustls server requires a client certificate issued by a test CA for the CNG public key and the client signs `CertificateVerify` through CNG, negotiating `X25519MLKEM768`. | `tests/windows_cng.rs`: `tls13_client_authenticates_with_cng_key`. |
| The three `tests/key_exchange.rs` tests pass. | `tests/key_exchange.rs`: 3 passed. |

### Device key tests on Windows

`tests/device_key_windows.rs` is written for `windows-latest`, where the
Platform Crypto Provider is expected to be unusable, so the software fallback
runs for real: init creates once and a second init reuses the same
fingerprint, `key info` matches `key init`, `NCRYPT_EXPORT_POLICY_PROPERTY`
reads 0, and exporting `ECCPRIVATEBLOB` or `PKCS8_PRIVATEKEY` fails. Tests that
depend on a TPM require the outcome for the environment that TPM Base Services
report (see below). Test keys get unique names and are deleted from both
providers by a drop guard. The first version of these tests failed in CI
(see below); the fixed tests run in the `windows-latest` job. Only job results
were checked; the per-test logs were not retrieved, so which TPM branch the
tests took is not recorded.

### Hosted runner without a TPM

An earlier version of the suite failed 10 of 13 tests in `tests/device_key_windows.rs` on
`windows-latest`: opening a key in the Microsoft Platform Crypto Provider
returned `NTE_DEVICE_NOT_READY` (`0x80090030`), which was classified as "TPM
present but not usable", so the lookup stopped before the software path ran.

`NTE_DEVICE_NOT_READY` alone cannot tell "no TPM" from "TPM present but not
ready". `CngStore` now asks TPM Base Services (`Tbsi_GetDeviceInfo` from
`tbs.dll`) whenever the Platform Crypto Provider reports a "not ready" code
during open or create. `TBS_E_TPM_NOT_FOUND` (`0x8028400F`) makes the provider
count as absent, so the software key is created once and reused afterwards;
anything else keeps the "not ready" error. On the hosted runner TBS is expected
to return `TBS_E_TPM_NOT_FOUND`. The suite passes there, but the returned
code itself has not been observed.

`tests/device_key_windows.rs` calls `Tbsi_GetDeviceInfo` itself to decide which
outcome to require. Without a TPM: opening a missing TPM key is "provider
unavailable", default init falls back with `TpmProblem::Unavailable`, and init
with fallback disabled fails with "the TPM provider is unavailable" and creates
nothing in either provider. With a TPM: opening a missing TPM key is "not
found", and init with fallback disabled either creates a `tpm` key or fails
without creating a software key.

A TPM disabled in firmware is indistinguishable from no TPM, so it leads to a
software identity. Use `--no-software-fallback` on machines known to have a TPM.

### Negotiated key exchange

Evidence for which group is negotiated comes from the tests above and from
`gateinto check-upstream`, which prints the group the client actually
negotiated (`negotiated_key_exchange_group()`); run it against a real upstream
to see what that upstream supports. `hybrid_required` is enforced twice: the
client offers only `X25519MLKEM768`, so an upstream without it cannot complete
the handshake, and after the handshake the negotiated group is checked again
and the tunnel is refused with `502` if it is anything else. The second check
cannot be reached through a real handshake with the restricted offer; unit
tests cover the group check and its mapping to a local `502`, and temporarily offering both groups in every mode
showed the `tests/tls_modes.rs` `hybrid_required` test still getting `502`
from the post-handshake check alone (but failing on the server-side assertion
that the handshake itself failed).

### Configuration file

The schema has gateway profiles (`[gateways.<name>]` with `host`, `port`,
`server_name`, `ca_file`, `tls_mode`, `client_certificate`,
`client_cert_file`, `self_signed_client_cert`), `[device_key] name`, `preferred`,
`software_fallback_on_first_create` and `[limits] max_concurrent_tunnels`,
`connect_timeout_seconds`, `idle_timeout_seconds`, `header_max_bytes`. The
earlier `[listen]`, `[upstream]` and `[tls]` sections were replaced, not kept
as aliases, since no release used them. Adaptations:

- Relative `ca_file` and `client_cert_file` are resolved against the
  directory of the configuration file.
- `[device_key] preferred` and `software_fallback_on_first_create` are used by
  `key init` only; sessions only open `[device_key] name`.
- `check-upstream` uses `[limits] connect_timeout_seconds` as the limit for the
  whole check and `header_max_bytes` for the `CONNECT` reply; other limits are
  ignored there.
- The removed `[device_session]` section is refused with an error naming it.
  There is no key or flag for a non-loopback listen address.

The suites for TLS modes, `check-upstream` and the configuration file
(`tests/tls_modes.rs`, `tests/check_upstream.rs`, `tests/config_cli.rs` and
the unit tests in `src/config.rs`) run in both CI jobs. Their first
`windows-latest` run failed because
`config::tests::relative_paths_are_resolved_against_the_file` treated
`/abs/client.pem` as absolute, which it is not on Windows. That was a bug in
the test, fixed in the test; production code did not change. After the fix
these suites passed in both jobs.

## HTTP/2 upstream transport

`tests/h2_connect.rs` uses a loopback TLS/HTTP/2 fixture with real certificate
verification. It covers concurrent and sequential reuse, ALPN fallback and
protocol changes, RFC 9113 CONNECT authorities, session isolation and shutdown,
GOAWAY drain and reconnect, transport failure without replay, status/reset
mapping, stream limits, flow control, per-stream timeouts, half-close and early
bytes. Injected clocks test the 12-hour certificate rotation boundary, 24-hour
expiry and 60-second retry, with required and optional modes and matching
server-side certificate validation time. No real gateway has been tested with
HTTP/2.

## Interactive verification

The `Gateinto` challenge in an upstream `407` (see
[design/interactive-auth.md](design/interactive-auth.md)) is covered by
automated tests only. The CI checks (12 of 12, including `ubuntu-latest`,
`windows-latest` and `i686-pc-windows-msvc` under WOW64) passed on the heads
of the pull requests #90, #91, #92, #94 and #96 into `feat/interactive-auth`,
the last on 3500292 (run 42340455556). The tests are:

- Unit tests in `src/proxy/mod.rs`
  (`a_challenge_without_a_sent_certificate_or_binding_is_a_plain_status`,
  `a_challenge_answers_bad_gateway_with_a_fixed_text`),
  `src/proxy/challenge.rs` (parsing and validation of
  `auth_uri`, `user_code` and `expires_in`, the origin check and
  `verification_origins`), `src/proxy/verifications.rs` (the store's rules,
  limits, expiry and dismissal), `src/prompt.rs` (the printed block and the
  fixed line), `src/ipc.rs` (the `verification` and `dismiss` requests) and
  the GUI crate (`gui/src/verification.rs`: the ticketed reply, the per-poll
  re-check, the end conditions, the countdown, the link check, the QR code
  and the zeroized buffers; `gui/src/board/dialog/verification.rs`: the
  layout; `gui/src/pointer.rs`: the mouse-only buttons).
- `tests/agent.rs`: a refused tunnel is shown on request until it is
  dismissed, and a challenge naming another session's certificate is not
  offered to it. `tests/h2_connect.rs`: challenges on a reused HTTP/2
  connection share one entry, a challenge answered after a renewal is
  dropped, a challenge over a legacy connection is bound to its certificate,
  and the agent and `check-upstream` send `User-Agent` and
  `Gateinto-Auth-Version: 1` over HTTP/2. `tests/proxy.rs`: an upstream `407`
  maps to `502` without its headers or body. `tests/verification_log.rs`:
  logs at trace level never contain the link, the code or the challenge.
  `tests/sessions.rs`: a refused tunnel flags its session until the session
  closes.
- `tests/cli.rs`, against a fake agent: `session verification` on a
  redirected standard error fails with the fixed error; with the
  `test-hooks` file `GATEINTO_TEST_VERIFICATION_FILE`, the whole block
  arrives in that file, standard output stays empty and standard error
  carries no secret, and a file that cannot be written is reported; the
  "too old" agent message; the `session list` note.
- Not covered by an integration test: printing to a real terminal (only the
  unit test `a_verification_reaches_only_a_terminal` in `src/prompt.rs`
  checks `show_on_terminal` with an in-memory writer), and the in-process
  `session browser` on a redirected standard error (only the unit test
  `an_announcement_off_a_terminal_is_only_the_fixed_line` checks the fixed
  line).
- The fuzz target `fuzz/fuzz_targets/proxy-authenticate.rs`.

No real gateway, identity product, browser or Windows desktop has been used.

## Client certificate (mTLS)

Design choices:

- The certificate store is read with `rustls-cng` `CertStore` (already a
  dependency, no extra `unsafe` in Gateinto) rather than with Crypt32 through
  `windows-sys`. All selection logic runs on the DER bytes, so it is the same
  code on every platform.
- X.509 fields (SubjectPublicKeyInfo, validity, extended key usage, subject)
  are read by a small DER reader in `src/identity/x509.rs` instead of a new
  crate; `Cargo.lock` is unchanged. The thumbprint is SHA-1 over the
  certificate DER, as Windows computes it. Certificates the reader cannot
  parse are skipped during the store search and are an error in a
  `--client-cert-file`.
- The client certificate is only checked against the device key. Gateinto does
  not validate its chain or issuer; the upstream does.
- Self-signed certificates are DER-encoded by hand in
  `src/identity/certificates.rs` instead of with `rcgen`, which stays a
  dev-dependency. `rcgen` 0.14.10 can sign with an external `SigningKey`, but
  without its `crypto` feature its defaults differ (no default serial number,
  and an empty subject key identifier for an explicit non-CA certificate), and
  the dev-dependency enables that feature in test builds,
  so tests would not cover the release behavior. The encoding is a fixed
  template; `Cargo.lock` is unchanged. The certificate is signed through the
  rustls `SigningKey` of the device key (`CngSigningKey` on Windows), the same
  object that signs `CertificateVerify`.

Where each check runs:

| Check | Where | Platforms |
| --- | --- | --- |
| SPKI, validity (UTCTime and GeneralizedTime, inclusive bounds), EKU, subject and thumbprint extraction; malformed DER is rejected. | Unit tests in `src/identity/x509.rs` with `rcgen` certificates. | All (Linux locally and in CI, Windows in CI) |
| Store candidate selection: SPKI equality, Client Authentication EKU or no EKU, validity at a given time, latest NotAfter among several, unparsable entries skipped. | Unit tests in `src/identity/client_cert.rs`. | All |
| PEM loading: leaf and intermediates in order; missing file, file without certificates and malformed leaf name the file. | Unit tests in `src/identity/client_cert.rs`. | All |
| `optional`/`required`/`off` decision table, including unsupported platform, missing key, missing certificate, mismatched certificate and unreadable file; the key is opened, never created; a mismatched certificate is refused before the signing key is opened. | Unit tests in `src/identity/client_cert.rs` against a fake `ClientIdentityStore`. | All |
| An upstream that requires client certificates (`WebPkiClientVerifier` with a test client CA) rejects an agent without one (`502`, never `200`); accepts the certificate bound to a software test key (tunnel works and the fixture recorded exactly that certificate); rejects a certificate from another CA (`502`). A certificate for a different key is refused locally before any connection. | `tests/mtls.rs` with a test-only software `ClientIdentityStore`. | All. Ran locally on Linux, and passed in CI on `f4661ea` (`ubuntu-latest`, `windows-latest`). |
| `--client-certificate` values, `--key-name` validation; `required` fails with "device keys are only supported on Windows" off Windows, also with `--client-cert-file`; `optional` (default) logs the "mTLS is not configured" warning exactly once and relays; `off` does not warn. `key info --client-cert-file` fails off Windows. | `tests/cli.rs`, `tests/proxy.rs` (spawning the binary). The warning tests pass a key name that does not exist, so they also hold on Windows. | All; the Windows branches only in CI. |
| A software CNG device key with a unique name gets an `rcgen` test-CA certificate for its SPKI. (a) Via `--client-cert-file` semantics the tunnel through the mTLS fixture works, signed by `CngSigningKey`, and `key info --client-cert-file` reports its thumbprint. (b) After importing it into `CurrentUser\My` (Crypt32 `CertAddEncodedCertificateToStore`), the proxy finds it by SPKI with no file, the tunnel works, and `key info` reports it with source `CurrentUser\My`. Drop guards remove the certificate and delete the key. | `tests/mtls_windows.rs`. | `windows-latest` only (Software KSP; the TPM-absent probe makes init use software there). Runs in the `windows-latest` CI job. |
| Self-signed certificate fields (version, serial, `ecdsa-with-SHA256`, `CN=Gateinto device`, 5-minute backdating, 24-hour validity, critical non-CA basic constraints, critical `digitalSignature`, `clientAuth`), distinct serials and fingerprints with the same SPKI, signature accepted by `rustls-webpki` with the certificate as its own anchor (validity bounds included), refusal of a key that does not match the public key or cannot sign ECDSA P-256 SHA-256, renewal at 12 hours. One certificate was also inspected with OpenSSL 3.0.13 (`openssl x509 -text`; `openssl verify -purpose sslclient` with itself as CA: `OK`), outside the test suite. | Unit tests in `src/identity/certificates.rs` and `src/identity/x509.rs`. | All. Ran locally on Linux, and passed in CI on `f4661ea` (`ubuntu-latest`, `windows-latest`). |
| With a self-signed certificate from a software test key, two proxy starts tunnel through an upstream fixture whose test-only verifier accepts only the device SPKI and has `rustls-webpki` check the certificate with itself as anchor; the fixture recorded two different certificates with the same SPKI. A fixture trusting another SPKI rejects the handshake. `check-upstream` reports the source, the certificate SHA-256 and the device key SPKI SHA-256. `--self-signed-client-cert` and a certificate file are refused together. | `tests/mtls.rs`, `tests/check_upstream.rs`, `tests/cli.rs`, `tests/config_cli.rs`. | All. Ran locally on Linux, and passed in CI on `f4661ea` (`ubuntu-latest`, `windows-latest`). |
| The same two self-signed certificates from a real Software KSP device key, so CNG signs the certificate and `CertificateVerify`. | `tests/mtls_windows.rs`: `self_signed_certificates_are_signed_by_the_cng_device_key`. | `windows-latest` only. Passed in CI on `f4661ea`. |
| TPM-backed device key signing the client authentication. | Manual steps in [tpm-verification.md](tpm-verification.md). | Not executed. |

### URI launch error reporting

Failed `gateinto open` calls show a Windows error dialog only on an interactive
desktop with an unshared or absent console and without redirected stderr.
`GetConsoleProcessList`, `GetFileType` and the existing window-station check
make that decision; no URI handler command or MSI registration changed. The
error is still written to stderr with a nonzero exit status, including `open`
argument errors. Unrelated commands and successful launches do not notify.

Unit tests cover the decision and complete dialog text. With `test-hooks`,
`tests/open_errors.rs` and `tests/launch.rs` capture notifications without
modals, covering argument errors, invalid URIs, agent startup errors, returned
agent errors, success, help/version and unrelated commands. A Unix test also
closes stderr before launching the binary. Real Windows console detection and
MessageBox display are not runtime-verified locally; manual checks are in
[browser-verification.md](browser-verification.md#launch-uri-and-agent).

### MSI installer

Only a reduced variant of `packaging/wix/gateinto.wxs` was compiled locally:
WiX 5.0.2 on Linux, with the `Directory` elements removed because WiX on Linux
rejects every `Directory/@Name`, stops at binding (no `msi.dll`). The committed
source was first built, ICE-validated and installed in the `msi` CI job on
`windows-latest`, which passed with the Microsoft Software Key Storage
Provider: silent per-user install, uninstall with a running agent, reinstall
with the same SPKI, purge and a new SPKI (see
[verification.md](verification.md)). A TPM key, interactive install and
uninstall, the Windows 10/11 matrix, an upgrade between two versions, the
logon autostart starting an agent at a real logon, and a `gateinto://` link
clicked in a real browser after installing are manual and not verified. There
is no WinGet package.

## Local proxy authentication (`os_user`)

`os_user` is available on Windows and Linux. On Windows, for each
connection Gateinto finds the process that owns the client's end in the TCP
connection table and accepts the connection only when that process's token
has the same user SID as its own (`EqualSid`); in browser sessions the
process must also be inside the job object the browser was started in. The
client sends no credentials, so any client works, whatever proxy
authentication it supports. On other platforms a configuration naming it
fails to load.

On Linux the check is at uid level: the client's row in `/proc/net/tcp` or
`/proc/net/tcp6` must have Gateinto's effective uid, and a live process
whose four `Uid:` fields all equal it must hold the socket, checked with a
pidfd (Linux 5.3 or later; older kernels deny every connection). No session
offers it on Linux yet: browser sessions accept only `session_credentials`,
there are no terminal sessions, and asking for it together with a
session's containment fails to bind, because Linux has no equivalent of the
job object yet. [design/linux-support.md](design/linux-support.md)
describes the remaining steps. A client running as another user gets `403`
when `os_user` is alone, which `tests/os_user_linux.rs` checks on
`ubuntu-latest` with a client started under `sudo -u nobody`; the same test
accepts a client of the same user. `gateinto status` reports in its
`os-user` line whether `pidfd_open` works on the running kernel. Not
verified on Linux: containers (a hidden `/proc/net` or a `/proc` of another
pid namespace), kernels without `pidfd_open`, non-dumpable clients such as
setuid programs and sandboxed browser processes (denied, because their fd
links cannot be read), and the cost of the scan on a desktop with many
processes.

The browser is started in its job with `PROC_THREAD_ATTRIBUTE_JOB_LIST`
(Windows 10 and later). Where that fails, the agent creates the browser
suspended, assigns it to the job and resumes it; where that fails too (for
example on Windows 7, which does not allow nested jobs, when the agent
itself runs in a job), it logs one warning for that launch, closes the
session it had started and starts the browser without a job, in a new session
that accepts only `session_credentials`, so `gateinto open` shows the
credentials. The fallback and the launch without a job are not
verified on real Windows 7 or 8.1.

Results of manual checks in Windows Sandbox with a local account, using a
test probe that performs the same lookup (versions not recorded). Windows
Sandbox gives a medium-integrity process a restricted token rather than a
real UAC linked token, so the elevation results are approximate:

- Edge started by the probe inside a job: every connection came from
  `msedge.exe`, inside the job, with the same SID, and was accepted. Lookups
  took about 0.2 to 3.7 ms and always found the row on the first attempt.
- The probe at medium integrity with an elevated `curl.exe` client of the
  same user: the lookup, `OpenProcess` and `OpenProcessToken` worked, and the
  client was accepted.
- The probe elevated with a medium-integrity `curl.exe` client of the same
  user: accepted.
- Edge also sends plain HTTP `GET` requests through the proxy (network time,
  update downloads); Gateinto answers them `405` as before.

With a real UAC split token, a Gateinto that is not elevated may be unable
to open an elevated client's process or token. The check fails closed, so
such a client gets the `Basic` challenge. This is not verified.

Not verified: Chrome inside the job, a real UAC split token, domain-joined
machines and domain accounts, browsers launched by the Gateinto agent itself
(rather than by the probe), the suspended-and-assign fallback and the launch
without a job on real Windows 7 and 8.1, and `tests/os_user_windows.rs`,
`tests/job_windows.rs` and the Windows unit test in `src/job.rs` on Windows
CI.

## Transparent sessions

Transparent sessions (Windows only) route the IPv4 TCP connections of the
processes in a session's job through the session's route by IP address,
with an elevated `gateinto divert` helper and the WinDivert 2.2.2 driver;
see [design/transparent-session.md](design/transparent-session.md). Nothing
about them has been verified on client Windows. Two experiments on
GitHub-hosted `windows-2022` and `windows-2025` images, elevated, IPv4 only,
with one external destination and small samples, ran the packet path with
an experimental engine and bridge rather than Gateinto's helper and listener
([Evidence](design/transparent-session.md#evidence)). On 13cf1fe the
Windows unit tests of transparent sessions ran on `windows-latest` in CI,
also under WOW64, and the `msi` jobs installed and removed the WinDivert
files. The agent's Windows engine is tested only by
`tests/transparent_windows.rs`, whose elevated CI job `transparent-windows`
passed on 48379fb (CI run 46252111394) on Windows Server 2025 x64 with the
pinned x64 WinDivert files: an elevated agent started Gateinto's helper
through `ShellExecuteExW` with `runas`, the helper opened a WinDivert handle
and added and deleted its firewall rule, and the tagged TCP connections of
transparent terminal sessions were routed through the transparent listener
to an in-process gateway on loopback. On ddc4cb5 (CI run 46460713505) it
passed there again, for x64 and for the i686 build under WOW64 with the
pinned x86 WinDivert files. The hosted runners are elevated, so nothing has
run unelevated on Windows and the UAC prompt is untested. The GUI's window
code has no tests; CI only builds and lints it. Test and packaging status
is in [verification.md](verification.md).

The gateway must accept `CONNECT` to IP literals. A transparently routed
connection names its target by IPv4 address and port, never by host name,
so gateway policy keyed on host names sees only IP literals for those
connections; programs that honour the session's proxy settings still send
host names. Whether the production gateway accepts IP-literal targets needs
verification.

Expected behaviour and status, from the design's [compatibility
table](design/transparent-session.md#compatibility):

- Windows Server 2022 and 2025, elevated, IPv4 TCP: routed, and untagged
  traffic goes direct. Seen in Experiment 2, with small samples, and with
  Gateinto's helper only on Windows Server 2025 x64, where the
  `transparent-windows` CI job passed on 48379fb and on ddc4cb5.
- Windows 10 1607 and later and Windows 11: as on Server. Needs
  verification.
- Windows before 10 1607, the experimental Windows 7 build and ARM64:
  unavailable, and `gateinto status` says why. Expected by design.
- The i686 build under WOW64, with the x86 DLL and the 64-bit driver: as for
  x64. Seen only on Windows Server 2025 x64, elevated, where the x86 run of
  the `transparent-windows` CI job passed on ddc4cb5. On a 32-bit Windows the
  x86 DLL loads `WinDivert32.sys` instead; that needs verification.
- In a transparent terminal, programs that honour the proxy variables, such
  as curl, git and pip, keep using the session's loopback proxy with host
  names; Java, Node.js, `ssh`, PowerShell 5.1 and `winget` are routed by IP
  literal, also from dual-stack IPv6 sockets carrying IPv4. In a transparent
  browser session, Chrome and Edge keep using `--proxy-server`; connections
  that bypass it are routed only if the tag reaches the processes in
  Chrome's own nested sandbox jobs. All of this needs verification.
- QUIC, WebRTC UDP, application UDP DNS and IPv6 to other hosts are
  dropped, so applications must fall back to TCP over IPv4. Needs
  verification.
- VPN clients, antivirus, anti-cheat, other WFP products and another
  product's WinDivert: unknown; an already loaded WinDivert driver of
  another version is refused. Needs verification.
- QoS policies that use the transparent DSCP code point do not work while
  the helper runs. Expected by design.
- An older Gateinto refuses a configuration file with `[transparent]`
  (unknown section), and an older agent refuses a transparent launch, after
  which the CLI and the GUI ask for an agent restart. Expected.

## Unverified

Not exercised:

- TLS modes and `check-upstream` against a real upstream proxy or a
  TLS-terminating middlebox; only the in-process rustls fixtures were used.
- mTLS with a TPM-backed key, including whether `CngSigningKey` signs with it
  silently. Manual steps are in [tpm-verification.md](tpm-verification.md).
- The `certutil -user -addstore My` import shown in the README. The OpenSSL
  commands there were run with OpenSSL 3.0.13 on Linux against a stand-in key,
  and the result was parsed by `load_certificate_file`.
- A real upstream proxy requiring client certificates.

- That `Tbsi_GetDeviceInfo` returns `TBS_E_TPM_NOT_FOUND` on `windows-latest`
  is expected, not observed; `tests/device_key_windows.rs` passes there
  either way.
- The Platform Crypto Provider path on a machine with a TPM. Manual steps are
  in [tpm-verification.md](tpm-verification.md); they have not been executed.
- Which status codes Windows returns for a missing key, a missing TPM or a TPM
  that is present but not ready in the Platform Crypto Provider, beyond the
  `NTE_DEVICE_NOT_READY` observed on `windows-latest`. If it returns a code
  outside the lists above when opening the provider or a key, `key init` stops
  with an error instead of falling back.
- `keys_in_both_providers_stop_init_and_make_info_warn` returns early unless a
  TPM key can be created, so it only checks anything on a machine with a TPM.

Not exercised on physical hardware:

- Windows 10/11 machines. Runtime results so far come only from the
  GitHub-hosted `windows-latest` runner image, which has Visual Studio and
  its C runtime DLLs installed, so it cannot show a missing C runtime.
- A person following the [quickstart](quickstart.md) on a physical machine or
  VM. The `quickstart` CI job runs the same commands against a local test
  upstream.

Design-only, not exercised at all:

- UI/PIN behavior for TPM keys.
- Browsers with `session_credentials`: whether Chrome and Edge show their
  native sign-in dialog for the `407`, cache the credentials across tunnels
  and restarts, what they do when the session closes, and whether they ask
  again or resend the old credentials for a new session with a new realm and
  new credentials. The credentials message box on a real Windows desktop has
  not been seen either. Manual steps are
  in [browser-verification.md](browser-verification.md); they have not been
  executed.
- Chrome and Edge started by the agent, and a `gateinto://` link clicked in
  them. Only a fake browser has been started; manual steps are in
  [browser-verification.md](browser-verification.md#launch-uri-and-agent).
- The URI handler registration and the named pipe on Windows beyond the CI
  tests (`tests/uri_registration.rs`, the named-pipe path of `tests/agent.rs`),
  which passed on `windows-latest` on `f4661ea`.
- The proxy against a real third-party upstream HTTPS proxy, and with
  browsers. `curl.exe` through the proxy runs only in the `quickstart` CI job,
  against the local test upstream `examples/test_upstream.rs`.
- Interactive verification with a real gateway or identity product: the
  challenge format, the binding to `cert_sha256`, and whether a retry on the
  same HTTP/2 connection is accepted after verification. The checks are
  listed under
  [Needs verification](design/interactive-auth.md#needs-verification).
- The verification dialog on a real Windows desktop: "Open verification"
  through `ShellExecuteExW` with the default browser, "Copy link", scanning
  the QR code with a phone, and the dialog on Windows 7.
- Transparent sessions with an unelevated agent and its UAC prompt, on
  client editions of Windows, on 32-bit Windows, with "block all incoming
  connections", on IPv6-capable networks, against the production gateway and
  with browsers. The `transparent-windows` CI job ran transparent terminal
  sessions only from an elevated agent on Windows Server 2025 x64, against an
  in-process gateway on loopback, and passed there on 48379fb and on
  ddc4cb5, where it also ran as the i686 build under WOW64. See
  [Transparent sessions](#transparent-sessions).

## Open issues

- `rustls` 0.23.46 was released on 2026-10-14. The 0.24 line is in pre-release;
  its `SigningKey` API may change and `rustls-cng` will need a matching release.
- `rustls-cng` hashes with `BCryptHash` and converts P1363 to DER with
  `CryptEncodeObjectEx`. If TPM keys need different flags (for example
  non-silent operations) the adapter may have to be replaced by a thin custom
  `SigningKey`.
- `rustls-cng::key::NCryptKey::sign` uses `NCRYPT_SILENT_FLAG` by default; a TPM
  key with a PIN or consent UI would fail instead of prompting.
- Ctrl+C is handled by `gateinto session browser` and
  `gateinto agent`, which close their sessions before exiting; on Windows
  also Ctrl+Break, closing the console, logoff and shutdown, and on Unix
  SIGTERM. The handlers are registered before any session starts. Tests
  send SIGINT and SIGTERM on Unix only; the Windows console events are not
  exercised by a test, and Windows ends a process a few seconds after a
  console close, which may cut the cleanup short. An agent started by
  `gateinto open` has no console and is stopped with `gateinto stop`.
- The Unix bind lock is a plain `O_EXCL` lock file, because `File::lock`
  needs Rust 1.89 and `flock` would need `libc`. Two agents that find the
  same lock file older than 10 seconds at the same moment can both take it
  over; this needs a crashed agent and two simultaneous starts, and Unix is
  a development platform.
- `tests/agent.rs` and `tests/launch.rs` find the fake browser next to their
  own executable in `target/<profile>/deps` (`fake_browser-<hash>`), because
  `cargo test` builds examples as test harnesses and only exposes binaries,
  not test targets, through `CARGO_BIN_EXE_*`. Running one of those test
  files alone with `--test` needs `--test fake_browser` too.
- Self-signed certificates are now issued per session. `gateinto session
  browser` with `--self-signed-client-cert` therefore signs twice at startup
  with the device key: once to check the key while configuring client
  authentication, and once for its session. On a TPM this is a second signing operation.
- Test keys are user-scoped and deleted by a drop guard. A test process that is
  killed before the guard runs leaves a key named `gateinto-test-<pid>-<nanos>-<n>`
  or `gateinto-test-device-<pid>-<nanos>-<n>` in the user's key store.
- A software device key is only marked non-exportable. An administrator, or
  malware running as the user, can still copy the key files.
