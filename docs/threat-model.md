# Threat model

Gateinto is a pre-release proof of concept. This document states what it is
meant to protect, against whom, and what it does not protect.
[security-model.md](security-model.md) summarizes the mechanisms;
[verification.md](verification.md) says which of them are tested.

## Assets

- **Device private key.** A non-exportable ECDSA P-256 key in Windows CNG (TPM
  preferred, software key storage as fallback) that authenticates the device
  to the upstream proxy with mutual TLS when a certificate for it is
  installed.
- **Tunnel traffic.** The bytes clients send through the tunnel, and the target
  `host:port` of each tunnel.
- **Upstream credentials.** Whatever the upstream proxy trusts to grant
  access: the device key and its certificate, and the CA bundle that decides
  which upstream Gateinto trusts.
- **Configuration.** The configuration file and command line decide which
  upstream is trusted and which TLS mode is used. They contain no secrets.

## Trust boundaries

- **Local processes and the loopback listener.** Every browser session
  requires `session_credentials`: it accepts only the user name `gateinto`
  with the random password generated for it, so it excludes local processes
  that do not know the password. On Windows browser sessions also offer
  `os_user`: it accepts a connection whose owning process runs as the
  Windows account running Gateinto and is inside the job object the browser
  was started in. Terminal sessions (`gateinto session terminal`, with or
  without `--agent`, Windows only) are the one exception: they accept only
  `os_user` with the job object the shell was started in and have no
  session credentials; a denied connection gets `403` (or `408` when the
  owner lookup times out) and is closed, never a `407` challenge. If the job
  cannot be created or the shell cannot be put in it, nothing is started.
  On Linux no session offers `os_user` yet; a proxy bound with it alone
  accepts a connection only when a live process whose four uids are the
  effective uid running Gateinto holds the client's socket, and denies it
  with `403` otherwise.
  There is no shared session and no setting that removes authentication.
  The credentials are shown to the user, who types them into
  the browser's proxy sign-in dialog; a program running as the user can get
  them from the agent or from memory.
- **Remote hosts and the transparent listener.** On Windows, while the
  elevated helper runs, the agent also listens on a non-loopback IPv4 port
  for the connections of transparent sessions, and asks them for no
  credentials. Remote hosts are kept out by the helper, which drops every
  inbound packet to that port; every accepted connection must also be
  attributed to a process of the user in exactly one of the agent's live
  transparent session jobs. See
  [security-model.md](security-model.md#exposure-and-logs).
- **The elevated helper and the kernel driver.** For transparent sessions
  the agent starts one `gateinto divert` helper, elevated after a UAC
  prompt, from its own `gateinto.exe`; the per-user MSI installs it in
  `%LOCALAPPDATA%\Programs\Gateinto`, which the user can write, and it is
  not code-signed. The helper loads WinDivert, a kernel driver signed by
  its third-party publisher. Its only input from the unelevated side is its
  validated command line and, on the pipe, a one-byte startup
  acknowledgement; any later byte only ends it. It reads no configuration,
  and the agent reads only `ready`, `stopping`, a fixed `error` line and
  integer counter lines from it. It holds no credentials, cannot open
  tunnels and cannot use the device key. UAC is not a boundary against code
  of the same administrator.
- **Websites and the launch URI.** Any web page, e-mail or document can open
  a `gateinto://` link. When the handler is registered, the URI reaches
  `gateinto open` and then the agent as untrusted input. It can name a known
  gateway and a start page on that gateway's portal origin, or bring a new
  gateway (host, port and optional portal only) that is used only after the user
  approves it; see [protocol/launch-uri.md](protocol/launch-uri.md).
- **Programs of the same user and the agent's IPC endpoint.** Any program
  running as the user can send requests to the agent, including `approve`
  for a confirmation it requested itself, so it can add a gateway without
  the dialog. That is no new privilege: it could also write
  a file in `gateways/` or the configuration file directly. The
  confirmation token only ties an answer to the request the agent
  validated; it does not prove that a person answered. Other users and
  remote machines cannot write to the endpoint.
- **Gateinto and the upstream proxy.** The upstream proxy sees the target
  `host:port` of every tunnel, the source IP address and the device
  certificate. It does not see the content of an inner TLS session between the
  client and the target. Traffic that is not encrypted end to end inside the
  tunnel is visible to the upstream proxy.
- **Network between Gateinto and the upstream proxy.** Untrusted. Protected by
  TLS 1.3 with certificate verification.
- **TPM versus software key protection.** A TPM-backed key cannot be
  exported from the TPM, though a process running as the user can still ask the
  TPM to sign with it. A key in the "Microsoft Software Key Storage Provider"
  is protected by the operating system (DPAPI) only; anyone with the user's or
  an administrator's rights can extract or misuse it.
- **Administrators and malware running as the user.** Outside the boundary.
  They can read process memory, replace the binary, change its arguments, add
  CAs, and use the device key for signing. Gateinto does not defend against
  them.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| Other machines on the network use the proxy and the identity behind it. | A session's listen address must be loopback. A non-loopback address is always refused; no flag or configuration key allows one. The only non-loopback listener is the agent's transparent listener on Windows, open only while the elevated helper runs; see the transparent listener rows below. |
| A configuration file with a typo silently runs with defaults. | Unknown sections and keys are errors (`deny_unknown_fields`), and there is no default upstream. |
| Gateinto reads or alters tunnel content. | No MITM: Gateinto never terminates the client's inner TLS and does not inspect tunnel bytes. |
| Malformed or hostile requests cause request smuggling, desynchronisation or resource exhaustion. | Strict parser: only `CONNECT host:port HTTP/1.1` with exactly one `Host` header; rejects bare LF, CR inside lines, NUL, obs-fold, control characters, `Transfer-Encoding` and a non-zero `Content-Length`. Header block size limit, request and upstream timeouts, idle timeout, and a limit on concurrent connections. |
| A client believes a tunnel exists when the upstream refused it. | A gateway route sends local `200` only after the upstream answers `2xx`; a mixed direct route requires a connected TCP socket. Upstream error headers and bodies are not forwarded. |
| An attacker on the network impersonates the upstream proxy or downgrades TLS. | TLS 1.3 only (`rustls` without `tls12`). The upstream certificate and name are verified with WebPKI against the Mozilla roots or `--ca-file`. There is no option to disable verification. |
| Recorded traffic is decrypted later by a quantum computer. | The hybrid key exchange `X25519MLKEM768` is preferred, with `X25519` as fallback (`hybrid_preferred`). This protects the confidentiality of the outer TLS session only if the upstream also supports it. It is not a post-quantum signature: certificates and the device key use classical ECDSA or RSA, so authentication is not quantum resistant. |
| An attacker on the network, or a misconfigured upstream, downgrades the key exchange to classical `X25519`. | `hybrid_required` offers only `X25519MLKEM768`, so the handshake fails (`502`) instead of downgrading, and every tunnel is also checked after the handshake and refused unless the negotiated group is one the mode offers. TLS 1.3 signs the handshake transcript, so an attacker without the server key cannot alter the negotiated group in the other modes either; `hybrid_preferred` still accepts `X25519` from an upstream that only offers it. `check-upstream` shows which group an upstream negotiates. |
| Another local program uses a browser session's port. | `session_credentials`: the session accepts only the fixed user name `gateinto` with the password generated for it from the system CSPRNG (about 59.4 bits); any other credential gets `407` and is never learned, however early it arrives. The check is an HMAC-SHA-256 under a per-session key compared in constant time, and it runs before any DNS lookup, routing decision, upstream connection or device key signature. Failures beyond 10 a minute get `429`. Closing the session revokes the credentials: the port closes, its tunnels end, and a new session has new credentials. |
| Another user of the machine, or a service under another account, uses a session's port on Windows with `os_user`. | Gateinto finds the process that owns the client's end of the connection in the TCP connection table, opens it, checks the row again while it holds the handle, and requires the user SID of its token to equal that of Gateinto's own token (`EqualSid`). Any failure denies: `403` and close, or the `Basic` challenge when `session_credentials` is offered. The check runs before the request is read and within the connect timeout, so before any DNS lookup, routing decision, upstream connection or device key signature. Denials do not count toward the `session_credentials` failure limit. |
| Another user of the machine uses a port bound with `os_user` on Linux. | Gateinto takes the client's row from `/proc/net/tcp` (and `/proc/net/tcp6` for IPv6 and IPv4-mapped clients) and denies it as another user when the row's uid is not its effective uid. Otherwise it accepts only a live holder of the socket inode among the processes of its uid: each candidate's pidfd is opened before its fd links and status are read and polled afterwards, so an exited or zombie process is discarded; all four `Uid:` fields must equal Gateinto's effective uid; and the row is read again and must keep its inode. Unreadable tables, unreadable processes without a holder, and kernels without `pidfd_open` deny. The scan checks the handshake deadline between processes. A socket passed to another user's process is accepted while a live process of our uid still holds it. |
| Another program of the same user uses a browser or terminal session's port on Windows with `os_user`. | The browser is started inside an unnamed, non-inheritable job object created for the session (`PROC_THREAD_ATTRIBUTE_JOB_LIST`, or created suspended and assigned to the job before it runs), and the session also requires `IsProcessInJob`, so a process outside the job is denied. A browser that cannot be put in a job gets a session that accepts only `session_credentials`. A terminal session's shell is started in its job the same way, and if that fails the command fails and nothing is started; there is no session without the job. Not a boundary: see residual risks. |
| A website phishes the session credentials with a page or dialog that imitates the browser's proxy sign-in. | The prompt that shows the credentials names the proxy address and says to enter them only in the proxy sign-in prompt for it, never in a website; whether the browser's prompt shows that address is not yet verified on Windows. Credentials typed into a page are useful only from this machine, because the port listens on loopback, and only until the session closes. Not prevented technically (see residual risks). |
| A website uses a `gateinto://` link to add a trust anchor or TLS setting, inject a credential, change a known gateway, open an arbitrary page or run a command. | The URI has no field for a CA, TLS mode, client certificate, server name, listen address, credential or command; `auth` is only `session_credentials`, and the removed `basic_tofu` is refused. A link that disagrees with the host, port or portal of a known gateway is refused, and the configuration file is never written. `url` must have the origin of the gateway's portal. Strict parser (allowed characters, no duplicates or unknown fields, 8192 bytes), applied by `open` and again by the agent. The handler passes the URI after `--` as one argument and nothing in link handling starts a shell; a link cannot ask for a terminal session. Only the local `terminal` IPC request starts one; any process of the same user can send it over the per-user pipe or socket (`gateinto session terminal --agent` and the GUI's Open terminal button are the intended senders; the GUI sends only a gateway name from its configuration file and `route=saved`, never a shell, command, argument or variable, and only while the agent is already running), subject to the shared launch rate limit and the terminal cap. |
| A website uses a `gateinto://` link to route the user through its own proxy (deliberate, user-approved deviation from the plan's rule that a URI never introduces a proxy host). | Only after an explicit first-time confirmation in `gateinto open` that names the profile, gateway `host:port` and portal origin or `none`, with OK and Cancel, Cancel as the default and no access keys, so no single keystroke approves it; no desktop or terminal means refusal. The agent never prompts, rate-limits before asking, keeps one confirmation open and needs the one-time token of that request (which binds the answer to the request but does not prove a person gave it). The gateway gets only default settings (public roots, host as server name); it is stored separately, listed with its source and removable with `gateinto gateway forget`. Remaining: phishing and the device certificate's SPKI (see residual risks). |
| A website floods the user with launches or confirmation dialogs, or a local program floods the user with terminal windows. | At most 5 launch and terminal requests per minute together (confirmations included), 4 browser sessions and 4 terminal sessions at a time per agent; at most one confirmation is open at a time. |
| A local program asks the agent to run a command or set variables in a terminal, or to open a terminal on a gateway approved from a link. | The `terminal` IPC request carries only a gateway name and a route; any other word, such as `shell=`, `command=` or `env=`, makes it invalid. The shell is the one of the agent's configuration file or the platform default, the environment is the agent's own with only the proxy variables replaced, and the gateway must be in the configuration file. Code of the same user can still inject into the shell once it runs; see residual risks. |
| A launch leaks state between browser sessions or into the user's profile. | Each launch gets a new session (port, realm, credentials, failure count, certificate) and a new browser profile directory, deleted when the browser exits or the session is closed. |
| Profile cleanup deletes the wrong directory. | Only directories directly in the profiles directory, with Gateinto's name pattern and marker file, are deleted; links are not followed. |
| Another user or a remote machine controls the agent. | Per-user named pipe (named after the SID, first instance, remote clients rejected, owned by the user, DACL granting access only to the user and SYSTEM); clients refuse a pipe owned by another user; `0600` socket in a `0700` directory owned by the user on Unix. |
| URI registration clobbers another application's handler or leaves a broken one. | On Windows only `HKCU\Software\Classes\gateinto` is written; on Linux only the user's `gateinto.desktop` and the `x-scheme-handler/gateinto` line of the user's `mimeapps.list`, both writable by the same user like HKCU. An existing non-Gateinto handler, or a Linux default naming another application, is reported and refused, never replaced; a failed first registration is rolled back, except on Linux when the `mimeapps.list` rename succeeded but could not be flushed to disk, where both files are kept on purpose so that the list never names a removed desktop file and a re-run is idempotent; unregistration removes only a Gateinto handler. On Linux, symlinked or non-regular files and directories not owned by the effective uid are refused, so `sudo` with a preserved `HOME` cannot write root-owned files into the user's home; no executable is run to register; a higher-priority default elsewhere is reported as a warning, not changed. |
| Logs leak secrets or traffic. | Tunnel payload and local proxy credentials are never logged, at any level. Session credentials exist only in memory and are never written to disk, part of an IPC error message or shown by `gateinto status`; the session verifies against an HMAC tag of them. Private keys are never logged; the client certificate's subject, thumbprint and NotAfter are logged at `info`. The target `host:port` of an established tunnel, the negotiated key exchange group and byte counts are logged at `debug`; a refused tunnel is logged at `warn` with its target `host:port`, never with credentials or the `Proxy-Authorization` header. `check-upstream` prints only TLS parameters, the server certificate subject and the upstream status line, never upstream headers or bodies. |
| A gateway's `407` verification challenge is forged, replayed or reflected (see [design/interactive-auth.md](design/interactive-auth.md)). | Only the gateway's response to Gateinto's own `CONNECT` is read, and only for a `407`; tunnel bytes are never inspected. The `cert_sha256` in `auth_uri` must equal the fingerprint of the certificate sent on that connection; without a sent certificate the `407` is plain. Strict parsing: one `Gateinto` challenge, no repeated parameter, `auth_uri` of at most 2048 bytes in RFC 3986 characters (no `;`, `#`, `"`, `\`, space or non-ASCII), `https`, no userinfo; `user_code` uppercase only (lowercase is rejected); `expires_in` clamped to 600. Anything else is a plain `407`. Either way the local client gets `502` and nothing is forwarded. |
| A gateway sends the user to a phishing verification page. | The gateway the session authenticated is trusted for its verification page, as it is for the tunnels. The origin is shown first and largest; a configuration-file gateway can pin origins with `verification_origins`, matched exactly; links can never set it. Not prevented without `verification_origins` (see residual risks). |
| Verification URL and pairing code leak. | Handled like session credentials: available only through the explicit `verification {id}` request (ticketed in the GUI), never logged, never written to disk; the `list` reply carries only a flag. The CLI prints them only when standard error is a terminal, otherwise a fixed line or a fixed error. Zeroized in the store and the GUI dialog, with the gaps listed in the design. Copy link clears the clipboard like credentials; the code has no copy action. |
| A challenge opens pages or floods the user. | Nothing opens a browser by itself: the GUI opens the URL only on a mouse click on "Open verification", and the CLI never opens one. One pending challenge per session, 16 per agent, 8 stored targets per challenge; further ones are counted only. A pending challenge is replaced only after its certificate is no longer the session's current one, by a challenge for the current certificate. |
| The gateway learns the Gateinto version. | `User-Agent: Gateinto/<version>` and `Gateinto-Auth-Version: 1` go only to the configured gateway, inside TLS, never on direct routes. |
| An installer running as `SYSTEM` or another account creates a device key the user cannot use, or a second identity. | The MSI is per user and has no custom action that touches a key. `gateinto setup` refuses LocalSystem, LocalService and NetworkService and reuses an existing key. The agent and `open` never create a key. |
| An uninstall, a silent uninstall or a script destroys the device identity. | Uninstall keeps the key and the config: the key is not an MSI component, and the config template the installer creates only when no config file exists is designed as a permanent component that is never reinstalled over the file. The CI MSI lifecycle test checks that repairs, a same-version major upgrade, two silent uninstalls and a reinstall keep an edited template; an unedited one, upgrades between two versions and interactive installs are not yet verified on Windows. `reset --purge-device-identity` requires the SPKI prefix, refuses without a terminal unless `--confirm-spki` matches, and deletes only the named Gateinto key after rechecking its SPKI. |
| Uninstall cleanup deletes the user's own browser data. | The uninstaller only runs `gateinto stop --remove-stale-profiles`, which deletes Gateinto-marked profile directories under `%LOCALAPPDATA%\Gateinto\profiles`, never the user's Chrome or Edge profiles. |
| The device identity is silently replaced, for example by an attacker or a bug that recreates the key. | `key init` reuses an existing key in either provider and creates one only when none exists; creating a key that already exists fails instead of overwriting it; sessions, `check-upstream` and `key info` only open the key, never create it. |
| A host on the network connects to the transparent listener port T. | The engine drops genuine inbound packets to T. The firewall rule that lets the reflected packets in allows only inbound TCP to T for `gateinto.exe`, so it opens nothing else. If the drop fails, attribution is defence in depth only (a host R using a client's local port p can match). |
| A local process outside the job connects to the transparent listener. | Attribution requires an owner in a live transparent job. A peer with a loopback address or any other address of this host (the listener's own, or another adapter's, found as preferred or deprecated in the host's IPv4 unicast address table without binding anything) is reset before it takes an attribution permit or reads a TCP table, so direct dials from this host cannot exhaust the attributions in flight; only if the address table cannot be read, or if the address is not in use and so cannot be bound, does such a dial take a permit, and attribution then refuses it. Dials from other hosts are the row above. Any other direct dial is refused before any owner is looked at: a loopback peer, or any row (whatever its pid or state) from the peer's address to the listener's, which is the dialer's own socket while it is connected or after it closed with a FIN; a dialer that resets leaves no such row, but its reset also ends the listener's accepted socket, whose row both readings must contain in the state `ESTABLISHED` or `CLOSE_WAIT`. So a process cannot borrow the port of a client in a job (`SO_REUSEADDR`, or the same port on another local address) to take over that client's session and destination; a process in a job that dials the listener is refused the same way. |
| A local process uses a transparent session by tagging its own job with the transparent DSCP code point N. | Attribution requires one of the agent's own jobs, so a foreign job is closed; code that joins or injects into the session's job is trusted, as with `os_user`. |
| The helper dies and tagged traffic leaks. | The pipe breaks; the agent marks the engine stopped, refuses new launches and kills every transparent job; the window between is documented. `MaxBandwidth` hardening needs verification. |
| The agent dies and its session processes are still sending. | `KILL_ON_JOB_CLOSE` ends them; the helper keeps dropping for 5 s before it exits. |
| A replaced `gateinto.exe`, a planted DLL or a replaced WinDivert file gains elevation. | The helper opens each WinDivert file with read sharing only, checks its SHA-256 digest through that handle and holds the handles until `WinDivertOpen` has succeeded and the driver version is checked, so in between the files cannot be written, renamed or deleted and Windows refuses to rename their folder or its ancestors. `WinDivert.dll` is loaded by absolute path with the search for its dependencies limited to its folder and System32. A driver already loaded by another product is refused unless it reports the pinned version. Nothing protects `gateinto.exe` or planted DLLs beyond UAC. Documented residual risk: Windows loads the DLL, and WinDivert installs the driver, by pathname, so a path component that can still be redirected (such as a junction on the path) is not ruled out; that adds no new risk, because the elevated program is the unsigned, user-writable `gateinto.exe` in the same folder. |
| The unelevated side misuses the helper to black-hole a port. | The helper accepts only ports 49152 to 65535, DSCP 1 to 63 and the fixed pipe name pattern. |
| A local user blocks transparent sessions. | None; local denial of service through the machine-wide mutex, documented. |
| A link triggers UAC prompts. | No link field selects a transparent session; the IPC mode word is not part of `LaunchRequest`. |
| The engine misparses a hostile packet. | Bounds-checked pure parser, unit and fuzz tests, drops on any malformed input or IPv4 options. |

## Residual risks

- With `session_credentials`, a local process that does not know the
  credentials can still make the session answer `429` to everyone, the
  browser included, for up to a minute at a time by sending wrong ones.
  Closing the session and starting a new one gives a new realm and new
  credentials, and a new failure count.
- A website can draw a dialog or page that looks like the browser's proxy
  sign-in and ask for the session credentials. The prompt warns against it
  and names the proxy address, but nothing stops a user from typing them in.
- The job check of browser and terminal sessions is not a boundary against
  code of the same user: such code can inject into the browser or the shell, or duplicate the job
  handle out of Gateinto's process and assign its own processes to the job,
  or create a process with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` set to the
  browser or the shell, which inherits the job.
  Every process the browser or the shell starts inherits the job and is
  accepted too.
- The owner is checked once per connection; an open tunnel is not
  re-checked.
- On Linux `os_user` is a uid check only: any process of the same uid is
  accepted, a socket passed to another user's process is accepted while a
  process of our uid still holds it, and root is outside the model. A
  non-dumpable holder of our uid cannot be read and is denied. Containers,
  kernels without `pidfd_open` and the scan's cost on a busy desktop have
  not been verified.
- A Gateinto that is not elevated may fail to open the process of an
  elevated client of the same user under a real UAC split token; the check
  then fails closed (`403`, or the `Basic` challenge). This, domain-joined
  machines, Chrome inside the job and terminal sessions on real Windows
  (including agent-hosted windows and Ctrl-C in them) have not been
  verified.
- A user who copies the password puts it on the clipboard, where every
  program of the user, and clipboard history or sync if enabled, can read it.
- Session credentials give no isolation from programs running as the same
  user: they can ask the agent for them over its IPC endpoint
  (`gateinto session credentials`), read the prompt or process memory, or
  use the device identity directly. The credentials are not zeroized.
- How Chrome and Edge on Windows show the proxy sign-in dialog for a
  session, whether and how long they cache the credentials, and what they do
  after the session closes has not been verified; see
  [browser-verification.md](browser-verification.md).
- Any valid verification page from the authenticated gateway is accepted
  unless `verification_origins` is set, and linked gateways cannot set it, so
  such a gateway can present a phishing page as its verification page.
  Programs of the same user can read or dismiss a pending verification over
  IPC, as they can read session credentials. Gateinto cannot stop a user from
  typing the pairing code into an attacker's page.
- Administrators and malware running as the user can use or steal the
  identity, read traffic before it enters the tunnel, or redirect Gateinto to
  another upstream.
- A software-stored device key can be exported by anyone with the user's
  rights. TPM storage reduces this to misuse while the attacker has access.
- `--ca-file` replaces the default roots entirely; a wrong or compromised
  bundle makes Gateinto trust the wrong upstream.
- The upstream proxy learns every target `host:port` and can block, log or
  redirect tunnels.
- Traffic is linkable to the device by the upstream proxy when mutual TLS is
  used.
- With `hybrid_preferred` (the default), an upstream without
  `X25519MLKEM768` gets classical `X25519` only. Use `hybrid_required` where
  that is not acceptable.
- Anyone who can edit the configuration file can point Gateinto at another
  upstream or CA bundle, like anyone who can change its command line.
- A website can select `route=mixed` in a launch link for a known gateway.
  For a gateway saved as `gateway` (All) this needs the user's explicit
  approval of a prompt naming the switch from All to Mixed for this session;
  refusal, timeout or any failure opens no session. Once approved, mixed
  routing exposes local DNS and the source IP of direct connections, which
  bypass gateway policy. DNS/IP matching is a
  heuristic: a service on another IP may go direct, and a shared gateway IP
  may send unrelated traffic through it. Only that new session is affected;
  the stored gateway and other browser sessions are unchanged.
- Mixed routing is the default: a gateway without a saved `route`, including
  one approved from a link that names no route, starts mixed sessions, so
  sites that share no IP with the gateway see the user's local DNS lookups
  and source IP and bypass gateway policy unless the gateway is set to the
  strict `gateway` route ("All" in the GUI). A link approved for a new
  gateway saves its route; the confirmation names it and warns about mixed
  mode, but a user can approve without reading it. The GUI's Add dialog
  preselects Mixed with the same warning, so a user who accepts the default
  there also gets mixed sessions.
- A website can open up to 5 browser windows a minute (4 at a time) on
  configured gateways' portals, each with a proxy credential prompt that a
  user might mistake for a real login.
- A user can be talked into approving a hostile gateway from a link
  (phishing). That gateway then sees hosts routed through it (every CONNECT
  with the `gateway` route), can block or misroute those connections and chooses the start page,
  where it can phish credentials. It cannot read end-to-end HTTPS content and
  gets a new, empty browser profile.
- The confirmation stops accidental approval, not a user who is persuaded:
  a page can tell the user to click OK, or to press Tab (or an arrow key)
  and then Enter or Space, for example by posing as a required setup step.
  A deliberate focus change followed by Enter or Space, or a click on OK,
  approves the gateway.
- An approved gateway that requests a client certificate gets the device
  certificate from `CurrentUser\My` (default `client_certificate =
  "optional"`) and so the stable SPKI of the device key, which lets it
  recognise the device and correlate it with other gateways.
- An approved gateway stays usable by any later link with the same name,
  gateway address or profile until `gateinto gateway forget` removes it, and there is
  no setting yet to disable gateways from links other than not registering
  the handler. The confirmation dialog has not been verified by hand on
  Windows.
- A browser that relaunches itself or keeps running after its windows close
  can end a session early or keep it open; the user then closes it with
  `gateinto session close`.
- Another user can still create a pipe with the agent's name before the
  agent starts. The agent then cannot start and reports that another user
  holds the pipe name (or, if the pipe stays busy for a second, that it could
  not open it), and `gateinto open` refuses to talk to that pipe because
  another user owns it, so launches fail until the other pipe is gone
  (denial of service, no data reaches that user). The pipe DACL and this
  check are exercised on `windows-latest` only as the same user; the
  other-user cases are not tested.
- SYSTEM and administrators can always act as or impersonate the user and
  are outside the boundary, as for the rest of Gateinto.
- Purging the key locally does not revoke the device at a gateway. Until the
  gateway operator revokes it, a copy of a software key (see above) still
  authenticates.
- Anyone running as the user can run `reset --purge-device-identity` with the
  SPKI shown by `status`. The confirmation protects against mistakes, not
  against malware running as the user.
- The MSI uninstall deletes the whole `HKCU\Software\Classes\gateinto` key it
  installed, even if another program changed it afterwards.
- Transparent sessions run an elevated helper from
  `%LOCALAPPDATA%\Programs\Gateinto`, which the user can write, and
  `gateinto.exe` is not code-signed, so the UAC prompt shows an unknown
  publisher. Malware of the user can replace `gateinto.exe`, or plant a DLL
  beside it whose name is not a KnownDLL (for example `iphlpapi.dll`), and
  wait for the user to approve the next prompt, which transparent sessions
  make routine. UAC is not a security boundary against code of the same
  administrator. The WinDivert files are checked through handles held
  across the load, but Windows loads the DLL, and WinDivert installs the
  driver, by pathname, so a path component that can still be redirected is
  not ruled out; beside the replaceable executable that adds no new risk.
- WinDivert is a third-party kernel driver loaded with the user's approval:
  a vulnerability in it is a kernel vulnerability. If another product's
  WinDivert driver is already loaded, the helper uses it when it reports
  the pinned version, and the pinned digests do not prove which driver
  binary runs. Coexistence with antivirus, VPN clients and other WFP
  callouts has not been verified.
- If the helper dies unexpectedly or its stop acknowledgment times out,
  tagged packets of transparent sessions can go out directly, with their
  DSCP mark on the wire, until the agent kills the jobs.
- Only one helper runs per machine, and any local user can deny transparent
  sessions to every user by creating its machine-wide mutex first.
- In a transparent session, the names that programs ignoring the proxy
  settings look up are resolved by the system DNS client outside the job,
  so those lookups stay local and visible even on the `gateway` route
  (inference, untested), and the gateway sees only IP literals for those
  connections. Processes outside the job are not covered.
- The transparent listener asks for no credentials. If the helper's inbound
  drop failed, a host connecting from the local port of a client in a
  transparent job could match that client and be attributed to its
  session; the attribution is defence in depth for that case, not a
  guarantee.
- The code has not had an external security review and has not been tested
  against a real upstream proxy or on physical Windows machines.

## Non-goals

- Anonymity or hiding target hosts from the upstream proxy.
- Inspecting, filtering or caching tunnel content.
- Protecting against administrators, malware running as the user, or physical
  attacks on an unlocked machine.
- Proving which local program is connecting. `os_user` checks the Windows
  account of the owning process and, in browser and terminal sessions,
  membership in the session's job, not the program itself. On Linux it
  checks only the uid; no session uses it there until session containment
  exists.
- Acting as a general-purpose HTTP proxy (only `CONNECT` is supported).
- Post-quantum authentication.
- Forcing system-wide traffic through the proxy. Only clients configured to
  use it are proxied, and a transparent session adds only the IPv4 TCP
  connections of the processes in its own job.
- Authorizing access to services on the remote Edge's behalf; that decision
  stays with the upstream.
