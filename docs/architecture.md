# Architecture

This describes the current code. [Not implemented](#not-implemented) lists
what does not exist.

## Data path

The `gateway` route ("All" in the GUI) follows this path:

```text
 client (browser, curl, ...)
   |  TCP to the session's 127.0.0.1:<ephemeral port>
   |  CONNECT target:443 HTTP/1.1
   v
+------------------------------- gateinto ---------------------------------+
|  1. read and parse the request head (limits, timeout)                    |
|  2. select the session's shared h2 connection, or open upstream TCP       |
|  3. TLS 1.3 handshake, WebPKI verification of the upstream certificate,  |
|     client certificate signed by the device key if configured;           |
|     check the negotiated version and key exchange against the TLS mode   |
|  4. send HTTP/2 CONNECT on a new stream, or HTTP/1.1 CONNECT inside TLS   |
|  5. read the upstream response status and headers                        |
|  6. upstream 2xx: send local 200, then relay bytes in both directions    |
|     otherwise:    send a local error status and close                    |
+--------------------------------------------------------------------------+
   |  TLS 1.3 to the upstream HTTPS proxy
   v
 upstream HTTPS forward proxy
   |  TCP
   v
 target:443
```

The client's own TLS session with the target (for example HTTPS to
`example.com`) runs inside the tunnel. Gateinto does not terminate or inspect
it; it relays bytes. ALPN offers `h2`, then `http/1.1`; the selected protocol
determines the upstream CONNECT encoding. HTTP/2 multiplexes streams on one
lazy TLS connection per session; a connection that stops answering is
replaced on a later request. HTTP/1.1, including no ALPN, keeps one TLS
connection per tunnel. See [upstream HTTP CONNECT](protocol/http-connect.md)
for connection ownership, flow control, reconnect, draining and timeouts.

Each gateway has a saved default route (`KnownGateway::route`), read from
`route` in its configuration section or linked gateway file and `mixed`
when missing (`proxy::Route::default`). `link::resolve` gives a new session
the launch's `route` if it names one, otherwise the saved default. A launch
URI's `route` applies only to its new browser session; a gateway approved
from a link is stored with the route the link named, or `mixed` when it named
none. A launch that asks for `mixed` on a gateway saved as `gateway` is a
loosening (`link::Loosening`): `resolve` returns it as an `Ask` to confirm
through the same token flow as a new gateway, and only an approval opens
that one mixed session; the saved route never changes.

A gateway may also carry an optional display name
(`KnownGateway::display_name`, a `config::DisplayName`), read from
`display_name` in its configuration section or linked gateway file. It is
only shown by the GUI; the command line, IPC and `gateinto://` links keep
using the identifier (`GatewayName`), and a link can never set it. Loading
refuses a display name that is not already normalized (trimmed, single
spaces), longer than 64 characters or containing control or text direction
characters.
`proxy::routing` resolves target and gateway concurrently, selects gateway on
missing/error answers or a canonical IP intersection, and otherwise tries TCP
to the resolved target addresses. Discovery and direct TCP share half the
opening deadline; failure falls through to the ordinary gateway pool within
the original total deadline. A direct success uses the same authenticated
local CONNECT response and byte relay with no upstream TLS. Gateway failures
and established tunnels cannot switch routes. The mode is held by the
session and reported for mixed launches and session listings; a launch's
route is never written to a gateway file. See [session routing](protocol/launch-uri.md#session-routing)
for the heuristic's limits and DNS/source-IP exposure.

`dns` owns the process-wide budget of 64 queued or running system lookups for
both mixed discovery and gateway connection setup. It acquires capacity
without waiting before submitting `ToSocketAddrs` to `spawn_blocking`; the
closure retains the slot even if its async waiter is dropped. IP literals
bypass the resolver. Both TCP paths connect resolved address vectors, and a
full DNS budget returns an immediate error. System calls already running can
still delay process shutdown. See [DNS work budget](protocol/http-connect.md#dns-work-budget).

## Sessions and gateway profiles

```text
             one device key (CNG)
                     |
     +---------------+-------------------+
     |                                   |
 session 1 (browser)                 session 2 (browser)
   listener 127.0.0.1:<ephemeral>      listener 127.0.0.1:<ephemeral>
   local auth: session_credentials     local auth: session_credentials
     (and os_user on Windows)            (and os_user on Windows)
   own TLS client config + resolver    own TLS client config + resolver
   own client certificate              own client certificate
   own connection limits, tunnels      own connection limits, tunnels
     |                                   |
 gateway profile "default"           gateway profile "office"
     |                                   |
 upstream HTTPS proxy                upstream HTTPS proxy
```

A gateway profile (`config::GatewayProfile`, from a `[gateways.<name>]`
table) describes one upstream: host, port, server name, CA file, TLS mode and
client certificate settings. `ConfigFile::gateway` looks a profile up by name
in the loaded file and nothing else, so a caller that only has a name can
select a configured upstream but cannot add a host, a CA or any other trust
setting.

A session (`sessions::Session`) is one local entry point bound to one gateway.
`SessionManager::start` builds everything the session uses and shares none of
it with other sessions: its own listener (port `0` gives an ephemeral port),
its own `rustls` client configuration, per-handshake certificate resolvers and
HTTP/2 pool, its own
connection and reject limits, and its own set of connection tasks. Its client
certificate comes from the configured source through
`ClientCertificate::for_session`: a self-signed source issues a new
certificate with the device key for every session (and each session renews
only its own), so two sessions never present the same self-signed
certificate; a file or `CurrentUser\My` certificate is the same certificate in
every session, because only one exists for the key. Each session also has a
local authentication policy (`proxy::LocalAuth`). Every session that a
command or the agent starts has `SessionCredentials`, which makes `Proxy::bind` generate the session's own
`proxy::SessionCredentials` and a `Verifier` for them, owned by that session
only (see below).

`SessionManager::close` closes a session: the accept loop stops before it
accepts anything else, the listener is dropped so its port refuses new
connections, and every connection task of the session, including established
tunnels and connections still being answered, is aborted, which closes both
its client and upstream stream. All current and draining HTTP/2 driver tasks
are also aborted, including when the proxy run future itself is cancelled.
`close` returns once the session tasks are stopped.
The session's TLS configuration, resolver and self-signed certificates are
dropped with it; no other session holds them, so no later `CONNECT` can use
that certificate. Other sessions are not affected.

Kind: `SessionKind::Browser` is a session for one browser and
`SessionKind::Terminal` one for a shell and the processes it starts (see
[Terminal sessions in the agent](#terminal-sessions-in-the-agent)). There is
no shared session for background programs. `gateinto session
browser` starts one on `127.0.0.1:0` with `SessionCredentials`, prints its
port and realm, shows the credentials (see below) and runs until Ctrl+C (or
SIGTERM on Unix), then closes it with `SessionManager::close_all` and exits.
The agent (below) starts browser sessions for launch URIs. A session kind
that this build does not know, such as `device` from an older agent, is
listed as `unknown`.

### Local proxy authentication (`session_credentials`)

`SessionCredentials::generate` pairs the fixed user name `gateinto` with a
password of 12 symbols from the 31-symbol alphabet
`abcdefghjkmnpqrstuvwxyz23456789`, drawn by rejection sampling from the system
random generator and grouped by four with hyphens (about 59.4 bits).
`SessionCredentials::parse` accepts no other user name. `Verifier` holds, per session: a realm
`Gateinto session <16 hex digits>`, a random HMAC-SHA-256 key, the tag of the
issued `user:password` under that key, and a failure counter with the time
of the first failure in the current window, behind a mutex. The session keeps
the credentials themselves only so that they can be shown
(`Session::credentials`). `Shared::handle` calls `Verifier::check` right
after the request head is parsed and before any DNS lookup, routing decision,
upstream connection or signature with the device key:

1. If the failure window (60 s from its first failure) has passed, the
   counter is reset. If it holds 10 or more failures, the answer is `429`
   with `Retry-After`, whatever the request carries.
2. No `Proxy-Authorization`: `407` with
   `Proxy-Authenticate: Basic realm="<realm>", charset="UTF-8"`. Not a
   failure.
3. The header is parsed strictly (`http.rs` already refuses a repeated
   header with `400`). Another scheme: `407`. A malformed `Basic` credential:
   `400`.
4. A well-formed credential is MACed and its tag compared with the issued
   one in constant time: equal is accepted, different is `407` (logged at
   `warn` without the credential). Nothing is ever learned from a request.

Every `407` for a wrong credential or other scheme, and every `400` from
step 3, counts as a failure. The upstream `CONNECT`
is built from the target alone, so the local credential never reaches the
upstream. `ConnectRequest`'s `Debug` output redacts the header value, and
`SessionCredentials`' `Debug` output redacts both fields.

The credentials are shown by the command that started the session, never by
the agent: `prompt::show_credentials` uses `MessageBoxW` on an interactive
Windows desktop, otherwise the terminal (stderr), and returns `false` when
there is neither. The text (`prompt::credentials_text`) names the proxy
address and warns against entering the credentials in a website. The agent
returns them only in a successful `launch` answer and for `credentials <id>`;
`gateinto open` and `gateinto session credentials` take them out of the
lines they print (`ipc::without_credentials`) and show them in the prompt.
Closing the session drops the credentials and the verifier with it.

### Local proxy authentication (`os_user`)

`Authenticator` (`src/proxy/local_auth.rs`) combines the session's methods:
the `session_credentials` verifier, an `Owners` lookup for `os_user`, or
both. `Shared::handle` sets one deadline for the connection (the connect
timeout) and, before reading the request, asks `Authenticator::os_user` about
the client's address and the listener's address; the lookup runs in
`spawn_blocking`. Reading the request head shares the same deadline. Then
`Authenticator::check` decides: a passed `os_user` opens the tunnel; otherwise
the `session_credentials` verifier decides as before when it is offered, and
`os_user` alone answers `403`. A lookup past the deadline answers `408`. The
first denial of a session logs a warning, later ones a debug line; denials
never touch the verifier's failure count.

`src/proxy/os_user.rs` holds the denial reasons, the `Owners` trait and the
matching of TCP table rows to a connection (for an IPv4 client, the IPv6
table is also searched for an IPv4-mapped row); tests use a fake `Owners`.
`src/proxy/os_user/windows.rs` is the Windows lookup: `GetExtendedTcpTable`
with `TCP_TABLE_OWNER_PID_CONNECTIONS`, `OpenProcess`, a second table lookup
while the process handle is held, `OpenProcessToken`, `EqualSid` against the
agent's own user SID and, when the session has a job, `IsProcessInJob`.

For transparent sessions, `os_user::original` matches a connection accepted
by the transparent listener (peer `R:p`, local `L:T`) to the row of the
application's socket, `L:p` to `R`, from both tables, compared canonically.
A direct dial is refused first (`SelfTarget`): a loopback peer, or any row,
whatever its pid, from the peer's address to the listener's, which is the
dialer's own socket, in any state. A dialer that reset its connection
leaves no row, and its reset also ends the listener's accepted socket, so
every reading must also contain the listener's own row (local `L:T`, remote
`R:p`, an owning process, and the state `ESTABLISHED` or `CLOSE_WAIT` that
`Row` carries from the table), or the connection is not found. Rows in
`TIME_WAIT` or with remote port 0 are excluded. The same socket listed in
both tables counts once. Exactly one candidate must remain before the
owner is checked, and its remote port is the original destination. An
unidentified candidate still contributes to ambiguity. When it is the
only candidate, the owner is not found. A candidate owned by the agent's
own process is refused before admission (`OwnConnection`): it is the
agent's upstream traffic carrying the transparent DSCP, possibly from a
job the agent runs in or a QoS policy. `Attribution`
(`src/proxy/os_user/windows.rs`) admits an owner with the agent's user SID
whose process is in the job of exactly one of the transparent sessions it is
given (`IsProcessInJob`), reads the tables again while the owners' handles
are held, retries like the `os_user` lookup and stops at its deadline.
It implements the `Attribute` seam of the transparent listener's dispatch
loop (`src/transparent/serve.rs`), to which the agent's Windows engine
(`src/agent/engine.rs`) hands it.

On Windows the agent creates one job object per browser session (`src/job.rs`:
`CreateJobObjectW` without a name or inheritable handle, with
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), passes it to the session as
`Config::os_user_job`, and starts the browser in it with `CreateProcessW` and
`PROC_THREAD_ATTRIBUTE_JOB_LIST`, or, when that fails, with `CREATE_SUSPENDED`,
`AssignProcessToJobObject` and `ResumeThread`. Stopping the browser process, or
the browser exiting, terminates the job and waits up to 5 seconds until it has
no active process, before the session closes and the profile is removed; a job
still not empty then is logged as a warning. Dropping the browser process
without stopping it terminates the job and leaves that wait to the background.
The waits and the browser start run on the blocking thread pool. Browser
sessions in a job offer `os_user` and `session_credentials`; their `launch`
answers carry no credentials, so `gateinto open` shows no prompt, and
`credentials <id>` still returns them. When no job can be created or the browser
cannot be put in one, the agent logs one warning for that launch, closes that
attempt's session and starts a new one with only `session_credentials` and the
browser outside any job; its `launch` answer carries the credentials. A
transparent browser session has no such fallback: without a job, or when the
browser cannot be put in it, the launch fails and its session is closed.

## Agent, launch URIs and browser sessions

```text
 browser click: gateinto://connect?gateway=proxy.example[&portal=..][&url=..]
        |
 Windows URL handler (HKCU\Software\Classes\gateinto)
        |  "gateinto.exe" open --config "<file>" -- "%1"
        v
 gateinto open ---- uri::LaunchRequest (strict parse; invalid URI ends here)
        |  "launch office session_credentials [url=..] [gateway=..] [portal=..]\n"
        |  named pipe \\.\pipe\gateinto-agent-<SID> (Unix socket in tests)
        |  (no agent: spawn detached `gateinto agent --config <file>`, retry)
        v
 gateinto agent ---- agent::Agent
        |  parse again, rate limit, session cap
        |  link::resolve against the config file + gateways/*.toml
        |    known gateway ----------------------------------------------.
        |    new gateway, or mixed for a gateway saved with All:          |
        |       answer "confirm: <token>", keep the request               |
        |       <- gateinto open asks the user (MessageBoxW / terminal)   |
        |       <- "approve <token>": LinkedStore::add, then -------------|
        |       <- "deny <token>": forget the request                     v
        |-- SessionManager::start(Browser, 127.0.0.1:0, SessionCredentials)
        |-- browser::ProfileDir::create(<profiles>/<id>-<random>, marker)
        |-- chrome.exe --user-data-dir=... --proxy-server=http://127.0.0.1:<port> ... <start page>
        '-- watch task: browser exit or close request
               -> SessionManager::close, delete marked profile directory
```

The full protocol, limits and guarantees are in
[protocol/launch-uri.md](protocol/launch-uri.md).

- `uri::LaunchRequest` parses a gateway-address or legacy-profile launch
  selector, with optional `portal`, `url`, `route`, `auth` and `v`. At least
  one of `gateway` or `profile` is required; the profile and portal remain
  optional throughout URI, IPC and pending confirmation handling.
  `LaunchRequest::from_fields`, `LaunchRequest::with_route` and
  `LaunchRequest::with_link` hold the value rules
  and are also used by the agent to parse IPC requests, so the agent applies
  the same rules again instead of trusting `open`. Its `Display` prints the
  canonical URI.
- `link` holds the strict `GatewayAddress` (`host[:port]`) and `Origin`
  parsers, deterministic endpoint-derived internal profile names, and
  `resolve`, a pure function from a request, the known gateways and
  a `Confirm` decision (approve, deny or defer) to a launch, a confirmation
  to ask for, or an error. `link::store::LinkedStore` keeps one file per
  approved gateway in `gateways/`, named only from the canonical address,
  loads them with per-file failure isolation into `Known` (valid gateways,
  invalid entries that still block their name and address, or a store that
  cannot be read), and writes new files atomically without replacing any. `ConfigFile::with_linked` turns linked entries into
  minimal `[gateways.<name>]` tables, so they get exactly the defaults of a
  configured gateway with only `host`, `port` and an optional `portal_url`.
  Address-only selection reuses a unique existing profile and its trust
  settings without DNS identity lookup, and refuses ambiguous endpoints.
  Unknown addresses need first-time approval; internal name collisions and
  damaged stored entries fail closed.
- `prompt` asks the user in `gateinto open`: `MessageBoxW` on an interactive
  Windows desktop, otherwise a `yes` prompt on a terminal, otherwise it
  refuses. It also shows the session credentials the same way.
- `ipc` holds the request and response types (`Request`, `Response`), their
  one-line text encoding with size limits, the per-user `Endpoint` (a named
  pipe named after the user's SID on Windows, owned by the user, with a DACL
  for the user and SYSTEM only, a socket in a private directory on Unix, both
  suffixed by `GATEINTO_INSTANCE` when it is set), the `Server` that only one
  agent can bind (on Unix under a lock file), and `send` for clients, which
  checks on Windows that the pipe is owned by the same user and gives up
  after 60 seconds, or 300 seconds for a transparent launch or terminal
  request (`Request::timeout`), whose answer can wait for the UAC prompt of
  the transparent engine, and on Windows always stops retrying a busy pipe
  after 60 seconds; `RequestError::TimedOut` names the limit that ran
  out. The agent has no deadline for handling a request or writing its
  answer, only for reading the request line (10 seconds).
- `agent::Agent` owns a `SessionManager` and one watch task per browser
  session. `Agent::serve` first deletes profile directories left by an
  earlier agent, then accepts at most 8 connections at a time, answers one
  request per connection and stops on `stop` or when its shutdown future
  (Ctrl+C) completes, closing every session before it returns. Launches are
  serialized; each is counted by a sliding-window limiter (5 per 60 s) and
  refused beyond 4 open browser sessions; a launch that needs a confirmation
  is counted too, and the agent keeps at most one pending confirmation
  (token, request, expiry after 120 s). The `agent::Profiles` trait lists the
  known gateways, stores an approved one and turns a gateway name into the
  proxy configuration of a browser session; `main.rs` implements it with the
  loaded configuration file and `LinkedStore` (read again for every launch),
  the tests with in-process fixtures. The agent calls it only in
  `spawn_blocking`: `LinkedStore` reads, writes and syncs files in the
  per-user configuration directory (`%APPDATA%` on Windows, which can be
  redirected to a network share), and building a plan reads the CA file
  and can sign with the device key. The agent forces the session to
  `127.0.0.1:0` and `SessionCredentials` whatever the profile says, and
  answers a launch with the session's credentials, which `gateinto open`
  shows.
- The agent also answers `terminal <gateway> route=<saved|gateway|mixed>`;
  see [Terminal sessions in the agent](#terminal-sessions-in-the-agent).
  `stop` answers the agent's process ID and a `terminals-closed: <n>` line,
  which `gateinto stop` prints as "closed <n> terminal sessions" when it is
  not 0 and the GUI shows as a note.
- A browser's watch task waits for the browser process to exit or for a
  close request (`close <id>`, `stop`, Ctrl+C), kills the browser in the
  second case, closes the session, deletes the profile directory (each
  attempt in `spawn_blocking`, retrying for about 10 seconds with an async
  pause between attempts) and removes itself. `close` and `stop` answer only
  after that is done.
- `browser` finds Chrome or Edge, builds the argument list, starts the
  process without a shell (`tokio::process`, killed when the agent drops it)
  and manages profile directories. A profile directory is deleted only if it
  lies directly in the profiles directory, has the `<id>-<16 hex>` name, is
  a real directory and holds the marker file with the exact marker content.
- `registration` builds and recognizes the handler command and, on Windows,
  writes and deletes `HKCU\Software\Classes\<scheme>` through `registry`
  (thin `windows-sys` wrappers).
- `gateinto open` (in `main.rs`) parses the URI first, then sends the
  request; if no agent answers it starts one (Windows: `DETACHED_PROCESS`
  and `CREATE_NEW_PROCESS_GROUP`, standard handles made non-inheritable; Unix:
  a new process group) and retries with backoff for up to 30 seconds.
  `--transparent` adds `mode=transparent` to the request, keeps the link
  from the installed GUI (which would receive only the link and lose the
  mode), prints a notice that administrator approval may be asked on stderr
  before sending, and waits the full 300 seconds for the answer even from
  an agent it has just started. `session terminal --agent --transparent`
  never starts an agent or hands off to the GUI: it adds `mode=transparent`
  to the terminal request, prints the same notice before sending and waits
  300 seconds for the answer. A transparent request answered with
  the parser's exact `invalid launch request` or `invalid terminal request`
  comes from an older agent and is shown as "the agent is too old for
  transparent sessions; restart it"; a successful answer gets a
  `mode: transparent` line after its `session:` line.
- The GUI (`gateinto-gui.exe`) starts an agent only when the user clicks
  Start agent, which it offers on the sessions page and in the tray flyout
  only while its last poll found no agent. It runs `gateinto.exe agent
  --detach` from the GUI's own directory by absolute path, without a shell or
  `--config`, with null standard handles and, on Windows, `CREATE_NO_WINDOW`.
  At most one start is in flight; the button stays disabled until it ends.
  The GUI waits for that command to exit, off the UI thread, for up to 45
  seconds (then kills it), and polls the agent again at the next allowed
  poll after a clean exit.
  A nonzero exit, a failure to start it or the timeout shows a fixed message,
  never the command's output or error, on the sessions page and in the tray
  flyout until the next start or until a poll finds the agent no longer
  stopped; there are no retries. After a timeout, an agent the command had
  already started may still come up, so the next poll can find it running.
  Quitting the GUI while a start is in flight normally ends the `agent
  --detach` command as the GUI's worker shuts down, so whether an agent comes
  up depends on how far it got. If
  `gateinto.exe` is not a file next to the GUI, it shows a fixed message and
  starts nothing. Demo mode never starts an agent. This is unit-tested but has
  not been tried on a real Windows desktop.
- The GUI's link-approval dialog (`gui/src/approval.rs`,
  `gui/src/win/approval.rs`) shows a link's new gateway or route switch and
  sends Approve only from its Allow button. Allow answers only a mouse press
  and release on it, both after a 1-second arming delay
  (`approval::ARMING`) that restarts whenever the dialog is activated,
  focused, moved or resized, so that an Enter meant for another window
  cannot approve. Enter, Space and Escape always Deny, as do closing the
  dialog and its timeout; other keys do nothing. Keyboard-only and
  screen-reader users therefore cannot approve a link there, only Deny it.
  The dialog widens up to the work area to show the whole notice; when even
  that cannot hold it, it shows a fixed message instead and no Allow button,
  so the details are never cut off (`gui/src/board/approval.rs`). Not yet
  verified on Windows.
- The GUI worker asks the agent for `list` (and `config`, `transparent`, and
  the log page while the Log page is open) at most once every 2 seconds
  (`gui/src/worker.rs` `POLL`). No command polls sooner: a probe, a watch
  change, a dialog answer, a credentials reveal, a link or a start delivers
  the last polled state at once, and a command that changes the agent (a
  launch, a revoke, a stop) shows its result from the next poll, which comes
  2 seconds after the previous one; a gateway added or removed in the GUI
  shows up at that poll too. Clicking repeatedly never makes the GUI poll
  faster.
- The agent remembers which config file it loaded (`ipc::ConfigSource`): the
  absolute form of `--config`, the default file when it existed at start, or
  none. The `config` request answers `config: <path>` or `config: none` and
  nothing else (`ipc::config_line`, `ipc::config_source`, which accepts only
  an absolute path). The GUI worker sends it right after each `list` that
  finds the agent running, in the same 2-second poll, and passes the answer
  (`gui/src/agent.rs` `Config`) to the loaders. An absolute path from the
  agent replaces the default path; `none` means no file; a stopped or
  unreachable agent, an error such as `invalid request` from an older agent,
  or any other answer leaves the default path in use. Gateways, agent
  settings, the device key name and the add-gateway name check use that path.
  Open config file uses the file the agent reported, and the default path in
  every other case, including when the agent loaded no file. Settings shows
  the path, with a fixed note when it is not the default one. When the agent
  loaded no file, it shows the default path with "not created yet", or
  "restart the agent to use it" when a file exists there now. The agent card
  says "From the config file" when the agent reports a file, "Built-in
  defaults" when it reports none, and, while it reports nothing, "From the
  config file" only if the default file exists. The GUI only reads the file
  and opens it in the system's editor on request; when the file is missing,
  Open config file opens its folder in Explorer if the folder exists, and
  shows a fixed failure message otherwise. It never creates or writes the
  file. This is unit-tested but has not been tried on a real Windows desktop.
- Settings shows whether the agent starts at sign-in, read-only. On Windows
  `gui/src/win/run.rs` reads, with `RegGetValueW` and no expansion, the
  installer's `Gateinto` value in
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and the `Gateinto`
  value in
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`,
  where Windows records whether the user turned the entry off. It does not
  use the string helper of the app's own `Gateinto App` value, which treats
  a value of another type as missing. `sys::reg_value` returns each value as
  absent, a string, binary data or another type, and `settings::agent_start`
  decides the state without Windows calls. Only a missing Run value is Off.
  A Run value of another type, any command other than a program named
  `gateinto.exe` followed exactly by `agent --detach`, or a read error is
  Unknown. When the command matches, a missing StartupApproved value or one
  whose first byte is `02` is On, a first byte of `03` is Off, and any other
  first byte, an empty value, another type or a read error is Unknown. Each
  state is a fixed translated text; the values and their paths are never
  shown. A fixed note says the installer sets it, for example with
  `AUTOSTART=1`. The GUI has no control for it and never writes, creates or
  deletes either value. This note, and the one saying the app's own switch
  opens the app and not the agent, are not drawn as text: each sits behind a
  small info icon after the row's label. The icon is a keyboard focus stop
  with no action. Hovering it shows the sentence in the window's standard
  tooltip; focusing it with the keyboard shows the same sentence in a second,
  tracked tooltip placed below the icon while the window is active
  (`board::focused_tip`, `win/tips.rs`); while that tooltip is shown, the
  icon has no hover tooltip, so only one appears (`board::unpinned`). The
  GUI has no accessibility tree of
  its own, so a screen reader gets the sentence only if it reads tooltip
  windows; this has not been tried. It reads it when Settings is
  selected and, while Settings stays selected, on worker updates at most once
  per 2-second poll (`settings::reread`); there is no extra timer. Demo mode
  shows a fixed On and never reads the registry. The app's own switch is
  labelled as starting the app, not the agent. This is unit-tested but has
  not been tried on a real Windows desktop.
- The GUI removes a gateway added from a link without the agent: its gateway
  details offer Remove only when the listed gateway's source is the link
  store (a config gateway, including one that shadows a linked entry of the
  same name, has no such control). A confirmation dialog names the gateway
  as the list shows it, with Cancel first in the tab order. Confirming reads
  the config file from the same path as the list and calls
  `LinkedStore::forget_gateway` on `store::default_dir()`, the decision
  `gateinto gateway forget` uses: a name in the config file, a name held by
  several files, a damaged entry or a missing name removes nothing, and an
  unreadable config file or store refuses too. Each refusal maps to a fixed
  message in the dialog (`gui/src/remove.rs`), never the error, which can
  hold paths. Only that gateway's file is deleted. Sessions are not stopped,
  as with the command line. The list changes at the next 2-second poll. Demo
  mode only shows a fixed note. This is unit-tested but has not been tried
  on a real Windows desktop.
- The GUI adds a gateway without the agent: its Add dialog asks for a
  display name, the gateway address, an optional portal and the route.
  The display name is trimmed, its whitespace collapsed, and an empty,
  over-long or already shown name is refused (`gui/src/add.rs`). The
  identifier the command line and links use is generated from it, or from
  the host when nothing usable is left, made unique against the listed
  gateways and never shown (`gui/src/naming.rs`). Mixed is preselected and
  the disclosure then carries the link approval's direct-connection warning
  (`link::MIXED_WARNING`); All uses its all-traffic wording
  (`link::ALL_TRAFFIC`). In Chinese the disclosure uses the phrases of the
  approval window's Chinese notice (`i18n::chinese_disclosure`). The gateway is written with `LinkedStore::add` on
  `store::default_dir()` with its approval time and chosen route; the config
  file is never written. The list and details show the saved route of each
  gateway, and a browser started from the GUI asks for that saved route
  (`route=saved`). Everywhere else the GUI names a gateway by its display
  name, falling back to the identifier. This is unit-tested but not yet
  verified on Windows.
- While the agent runs, each configuration-file gateway row has an Open
  terminal button that sends `terminal <name> route=saved`
  (`Command::Terminal`); it never starts the agent, and gateways from links
  have none, because the agent refuses them. It counts as a launch: while
  any launch is pending, every Open terminal and Start browser button is
  disabled. The answer shows only its warnings; an
  `invalid request` from an older agent becomes "the agent is too old for
  terminal sessions; restart it". Terminal rows on the sessions page are
  titled by their shell and offer no credentials and no portal. Closing a
  terminal row, and Stop while the last list has a terminal or a terminal
  request is pending or accepted since that list, first ask in a dialog with
  Cancel first (`gui/src/confirm.rs`); closing a browser row does not. This
  is unit-tested but not yet verified on Windows.
- While the agent runs, the worker sends `transparent` after `config` on each
  poll (`gui/src/worker.rs`); `agent::Transparent` keeps the answer, and a
  refused or failed request leaves it unreported without touching the rest
  of the refresh. Only for `availability: available` does the Gateways page
  show a Proxy | Transparent choice (`Transparent::offer`,
  `gui/src/board/gateways.rs`) on the row of Add gateway, under the
  full-width subtitle, which applies to Start browser and Open terminal of
  every card: `Command::Launch` and `Command::Terminal` carry the `Mode`, so
  a transparent one adds `mode=transparent` and `ipc::send` waits 300
  seconds for it. `Transparent::start` decides the mode of each start by
  where it comes from (`agent::Origin`): a Gateways card gets the chosen mode
  while it is offered, and the Sessions page's Start browser, the tray and
  `gateinto://` links always get `Mode::Proxy`. While a transparent start is
  pending, the Gateways and Sessions subtitles say that starting the engine
  may ask for administrator approval (`Launches::notice`). The worker keeps
  one launch or terminal request in flight (`opening`) beside its polls,
  links and other commands, as it does for a link's `linking`. The window
  sends no other start while one is pending (`Launches::busy`); a launch or
  terminal that reaches the worker meanwhile all the same waits in order and
  is sent when the one in flight is answered. Quitting Gateinto drops the
  pending start and those queued behind it; the agent still completes a
  request it has already received. A transparent request answered as by an
  older agent (`ipc::agent_too_old_for_transparent`) shows "the agent is too
  old for transparent sessions; restart it", checked before the terminal's
  `invalid request` check, which proxy-mode requests keep. A transparent
  session has a Transparent pill after its number (`gui/src/sessions.rs`,
  `gui/src/board.rs`), and Settings ends the Agent card with the
  availability or the engine's state (`settings::transparent`). This is
  unit-tested but not yet verified on Windows.

### Terminal sessions in the agent

```text
 gateinto session terminal --agent --gateway <name> [--route ..] [--transparent]
        |  "terminal <name> route=<saved|gateway|mixed>[ mode=transparent]\n"
        |  (no agent: fail, never start one)
        v
 gateinto agent ---- agent::Agent::terminal
        |  rate limit (shared with launch), Launcher::terminals(),
        |  at most AgentLimits::max_terminal_sessions (4) terminals
        |  Profiles::terminal_session: config-file gateways only, route, shell
        |  absolute %USERPROFILE% in the agent environment (else refuse)
        |-- Job::new (no job: answer an error, start nothing)
        |-- SessionManager::start(Terminal, 127.0.0.1:0, os_user with the job)
        |-- Job::spawn_with(shell, CREATE_NEW_CONSOLE, %USERPROFILE%,
        |                   "Gateinto: <name>", agent environment + proxy vars)
        '-- watch task: shell exit (terminate the job) or close request (kill)
               -> SessionManager::close
```

- The request has only a gateway name and a route; a link cannot produce
  it. The answer has `session`, `gateway`, `listen`, `route`,
  `auth: os_user` and `shell` (the shell's file name) lines, the gateway
  warnings and, for `mixed`, the mixed-route warning, never credentials.
  An agent that does not know the request answers `invalid request`, which
  the CLI and the GUI show as "the agent is too old for terminal sessions;
  restart it".
- `ConfigProfiles::terminal_session` (`main.rs`) refuses a gateway that is
  not in the configuration file, even one the agent knows from a link, and
  takes the shell from `[terminal] shell` and `args`, else `%ComSpec%`.
- The environment is the agent's own start-time environment without the
  hidden `=<drive>:` entries, with the proxy variables replaced by
  `terminal::terminal_environment`. The spawn runs on the blocking thread
  pool; if it fails, the session is closed and the request answers an
  error.
- `session list` shows the shell in the `PROGRAM` column (`SessionInfo`
  `shell`); `session close` and `stop` kill the job. While a shell is
  starting, `session list`, `stop` and `session close` of any session that
  is not a browser wait until it is registered, so they see it. The `Launcher` trait
  is the test seam: `System` answers `terminals()` with `cfg!(windows)` and
  creates real jobs, the tests use fake jobs and record the spawns.
  `Launcher::tag` sets the DSCP tag of a transparent session's job (on
  Windows through `Job::set_dscp_tag`, which reads it back) on the blocking
  thread pool; `SessionInfo` `transparent` marks a transparent session, and
  is left out of the JSON when false. `session list` and the session table
  of `status` append ` (transparent)` to such a session's `PROGRAM` cell
  (`src/session_table.rs`).
- On Windows the agent calls `SetConsoleCtrlHandler(NULL, FALSE)` once at
  start, so that its children do not inherit an "ignore Ctrl-C" attribute
  from the detached agent's new process group; a failure is logged as a
  warning. Whether this restores Ctrl-C in the terminal windows has not been
  verified.

## Modules

| Path | Role |
| --- | --- |
| `src/main.rs` | Command line (`check-upstream`, `session browser`, `session terminal`, `session list`, `session close`, `session credentials`, `session verification`, `agent`, `open`, `stop`, `gateway list`, `gateway forget`, `uri register`, `uri unregister`, `key init`, `key info`, `setup`, `status`, `reset`, and on Windows the hidden `divert` that runs the elevated helper with its raw arguments and a silent panic hook, before the Tokio runtime is built), the default config file location, merging flags over the configuration file, logging setup, building `proxy::Config`, starting a browser session, running a terminal session in-process or asking the agent for one (`--agent`, with `--transparent` for a transparent one), the `--transparent` flag of `open` (not handed to the GUI, which the `test-hooks` variable `GATEINTO_TEST_GUI` can replace with a fake), the notice before a transparent request, the `mode: transparent` line of its answer and the older-agent message, the agent's `Profiles` from the configuration file (including the terminal plan from configuration-file gateways only), restoring Ctrl-C processing for the agent's children on Windows, starting a detached agent for `open` (`send_while_starting`, with the spawn and the request as seams), the `transparent-sessions` and `transparent-engine` lines of `status`, Ctrl+C handling. |
| `src/lifecycle.rs` | `setup`, `status` and `reset` helpers: service account refusal and the elevation note, handler and gateway reporting (with their source), the files a config purge deletes, the purge warning and confirmation, and the purge order (confirm the SPKI, stop the agent, delete the key). |
| `src/uri.rs` | Strict parser for `gateinto://` launch URIs and their canonical form. |
| `src/link.rs` | Gateway addresses and portal origins, the resolution of a link against known gateways, and the confirmation text. |
| `src/link/store.rs` | The per-gateway files in `gateways/`: file names from canonical addresses, safe loading, adding, forgetting (with the `gateway forget` decision shared with the GUI) and purging. |
| `src/prompt.rs` | The confirmation in `gateinto open`: Windows message box, terminal prompt or refusal; the session credentials notice (message box, terminal or not shown); the pending verification text on a terminal or the fixed line without values; failed URI launch notifications on interactive Windows desktops without a persistent terminal or redirected stderr. |
| `src/ipc.rs` | Agent requests and responses, their line encoding, the per-user named pipe or Unix socket endpoint, server and client. A browser launch (`Request::Launch`, which carries the link type `LaunchRequest`) and a terminal request carry a `Mode` of their own; `Mode::Transparent` is the last word `mode=transparent` of the line, accepted once and only there, which a `gateinto://` link cannot produce. `Request::timeout` gives a transparent launch or terminal request 300 s (`TRANSPARENT_REQUEST_TIMEOUT`) and every other request 60 s (`REQUEST_TIMEOUT`); `send` applies it, and `RequestError::TimedOut` carries the limit. `agent_too_old_for_transparent` recognizes the parser's `invalid launch request` and `invalid terminal request` (`INVALID_LAUNCH_REQUEST`, `INVALID_TERMINAL_REQUEST`) as an older agent's answer to a transparent request. `TransparentStatus` is the answer to `transparent` (`availability` and `engine` lines, other keys ignored), and `transparent_status` reads it, names an `invalid request` from an older agent as too old and refuses a malformed answer. |
| `src/logbook.rs` | The agent's in-memory logbook: a `tracing` layer that keeps the last 500 events at `info` and above, each message cut to 1000 characters and scoped to its session or module, and the page of events after a sequence number for the IPC `log` request. Never written to disk. |
| `src/agent.rs` | The agent: launch validation, rate limit and session caps, browser and terminal sessions and their watch tasks, `list`, `close`, `stop`, sweeping stale profiles. A separate pool caps pending transparent launches at eight and leaves regular IPC slots available. Console shutdown and IPC `stop` share one attempt to close sessions and confirm helper exit. IPC stays open through that wait, and `stop` can retry an unsuccessful wait. Reading the known gateways (`Agent::known`), storing an approved one (`Agent::link`) and deleting a closed browser's profile run in `spawn_blocking`. Transparent sessions: read-only pre-checks (`LaunchLimiter::would_allow`, the platform, availability, capacity and the gateway, refusing a browser request that needs a confirmation, then the browser plan and the browser executable (built in `spawn_blocking`, like the plan of every browser launch, and built again under `launching` because the linked gateways, the CA file, the client certificate and the browser executable can change while the helper starts), or the terminal plan (built in `spawn_blocking`, like the plan of every terminal launch, and built again under `launching` and `terminals` because the CA file, the client certificate and the shell executable can change while the helper starts) and the shell's absolute `USERPROFILE`), the engine start before any launch lock is taken (one start per generation shared by concurrent requests, a biased look at the running handle at the hand-over, then the stop-watcher and the listener's loop), the job, its DSCP tag (`Launcher::tag`, read back by `Job::set_dscp_tag` on Windows), registration with the session's adopter and the spawn under the session's mark (`launched`); the stop-watcher records the cause, stops its generation (`State::stop` in `spawn_blocking`), shuts that listener down, waits for a launch in progress (`launching`) and closes the sessions through `close`; if that blocking stop does not finish, it closes every transparent session instead. Every close path unregisters the session. The `transparent` request answers the availability, checked through the engine seam in `spawn_blocking`, and the engine's phase with the last helper error (`Agent::transparent_engine`), only while stopped; a successful start clears that error before the stop-watcher is spawned, and a failed start, a start abandoned because its request was cancelled (through `Starter::on_abandon`) and the stop-watcher record theirs before the phase becomes stopped, so a stopped engine reports what stopped it or made its last start fail, and a running one no error. No fallback to proxy mode, and none to a browser without a job. |
| `src/agent/engine.rs` | The engine seam of the agent (`Engine`: availability and the start of one generation's helper and listener, yielding the helper's `stopped` future and a `Listener` that runs the dispatch loop until its shutdown). On Windows `Divert` keeps one `Supervisor<helper::Windows>` for the agent's lifetime, so a start waits for the previous generation's helper, and per start creates the `Attribution`, reserves the port, starts the helper, listens after `ready` and serves with the default handshake timeout; elsewhere the engine is unavailable. The agent tests replace it with a fake. |
| `src/browser.rs` | Chrome and Edge discovery, browser arguments, process start, marked per-session profile directories and their safe deletion. |
| `src/registration.rs`, `src/registry.rs` | The URI handler command string and its per-user registration in `HKCU\Software\Classes` (registry calls on Windows only). |
| `src/config.rs` | TOML configuration file (`serde`, `toml`, unknown keys rejected), gateway profiles (with their validated `portal_url` and optional `display_name`) and their lookup by name, the refusal of the removed `[device_session]` section, the `[browser]` executable, the `[transparent]` DSCP value (`TransparentSection`, read once by the agent into `AgentOptions::dscp`; only a table is accepted, and the message line of its errors, after toml's `TOML parse error at line N, column M` and the excerpt, starts with `[transparent]`), flag-over-file merge, defaults, relative path resolution. |
| `src/dns.rs` | Process-wide admission for queued/running OS DNS work, blocking-job-owned capacity, IP-literal bypass and resolved socket addresses shared by routing and gateway connections. |
| `src/sessions.rs` | `SessionManager`: starting a session (its own client certificate, TLS configuration and listener) and closing it (listener dropped, its tunnels aborted). A session keeps its proxy's adoption channel (`Session::adopter`) for transparent registration. |
| `src/terminal.rs` | Terminal sessions: the shell (`--shell`, `[terminal] shell`, the platform default; a bare name is searched in `PATH` only, never in the current directory), the proxy variables and the Windows environment block, the route, the job and `os_user`-only proxy configuration, and supervising the shell through console control events. |
| `src/check.rs` | `check-upstream`: one connection to the upstream, report of the negotiated TLS parameters, optional `CONNECT`. |
| `src/http.rs` | Strict parsers for the local `CONNECT` request and the upstream response head, and the IP-literal `Authority` of a socket address (the original destination of a transparent connection). Pure functions over byte buffers, no I/O. |
| `src/proxy/mod.rs` | Listener and accept loop of one session, until it is closed; connection limit, local authentication hook, per-connection state machine, upstream connect and post-handshake TLS mode check (`Endpoint`, shared with `check.rs`), status mapping, error responses. Streams handed in through `Adopter` (transparent sessions) are adopted under the same tunnel limit, without the owner lookup, a request head or local authentication and with no local status line, and are reset (RST) when no permit is free, the upstream fails or the session closes before they are taken. |
| `src/proxy/challenge.rs` | The `Gateinto` challenge in an upstream `407`: the `Proxy-Authenticate` parser, `auth_uri`, `user_code` and `expires_in` validation, the certificate fingerprint and `verification_origins` checks. |
| `src/proxy/verifications.rs` | A session's pending verification: at most one per session and 16 per agent, at most 8 stored targets, expiry, dismissal by serial, and removal when the certificate it names is no longer current. |
| `src/proxy/session_credentials.rs` | `session_credentials` local proxy authentication of one session: credential generation, realm, strict Basic and base64 parsing, keyed constant-time comparison with the issued credentials, failure rate limit. |
| `src/proxy/local_auth.rs` | The configured local authentication methods (`LocalAuth`) and the per-connection decision between `os_user` and `session_credentials`. |
| `src/proxy/os_user.rs`, `src/proxy/os_user/windows.rs` | `os_user`: denial reasons, the owner lookup interface, TCP table row matching, and the Windows lookup of the owning process, its user SID and its job. For transparent sessions: the match of an accepted connection to the application's row and its original destination, refusing direct dials to the listener, connections whose listener row is missing and the agent's own connections (`original`), the kind of a denial for aggregate logs (`Denial::kind`), the session whose job holds an owner (`one_session`), the second reading and the retries under a deadline, and the Windows lookup over the jobs of the given sessions (`Attribution`). |
| `src/job.rs` | Job objects for browser and terminal sessions and starting a process inside one, optionally with its own environment block, and tagging a job's network traffic with a DSCP value that is read back before the job is used (Windows only); command-line quoting, also as a parameter string without the executable (`parameters`, for `ShellExecuteExW`). |
| `src/divert.rs`, `src/divert/engine.rs`, `src/divert/flows.rs`, `src/divert/packet.rs`, `src/divert/fuzzing.rs` | Platform-independent core of transparent sessions: the validated DSCP value (`Dscp`, 1 to 63, default 43), the default flow table capacity (`DEFAULT_CAPACITY`, 16384), the WinDivert filter text, IPv4/TCP parsing and the in-place rewrite with checksums recomputed in full (`packet.rs`), the bounded flow table keyed by local and remote IPv4 addresses and client port, with separate opening and idle timeouts, the linger of ended flows and at most one sweep per second while full (`flows.rs`), the per-packet step that reflects tagged client packets to the listener, restores its replies and drops and counts everything else, including TCP with IPv4 options (`engine.rs`), and the invariant checker of the `divert-engine` fuzz target (`fuzzing.rs`, only with `--cfg fuzzing` or in tests). Pure, without I/O or `unsafe`. |
| `src/divert/protocol.rs`, `src/divert/pump.rs`, `src/divert/helper.rs`, `src/divert/firewall.rs` | Platform-independent part of the elevated `divert` helper. The liveness pipe protocol: the `ready`, `error <code>` and counter lines the helper writes, and `StatusReader`, the agent-side reader that accepts exactly one status line first, then counter lines with every field in a fixed order and canonical decimals and an optional final `stopping` line, lines of at most 1024 bytes in printable ASCII, and fails on anything else (`protocol.rs`, fuzzed by `divert-status`). The engine loop around `Engine` over the `DivertPort` seam: it injects exactly the received length, counts failed sends and continues, ends normally on `Shutdown` and fatally on any other receive error, publishes the counters to a snapshot that a reporter writes every 10 s when changed, and shuts the port down 5 s after the agent is gone (a `Liveness` wait or a failed write), on a fatal packet-loop error, the helper reports `stopping` and holds its capture handle until the agent closes its sessions and disconnects, or 25 s elapse. A panic in the packet loop follows the same path, a panic in the reporter shuts the port down, and a panic in the liveness wait counts as the agent gone; if the packet loop has not ended 5 s after the port was shut down (`SHUTDOWN_DEADLINE`), the pump calls the helper's give-up action (`pump.rs`). Argument validation (`PipeName`, `ListenerPort` in 49152 to 65535, agent pid, DSCP), the fixed exit codes, the pinned driver version (`DRIVER_VERSION`, 2.2), a SHA-256 check over a reader, and the helper sequence over the `Platform` seam that the Windows bindings implement: connect, wait for startup acknowledgement, validate, mutex, firewall rule, files, driver and version, `ready`, engine, then close the handle, delete the rule and release the mutex in that order, a panic after the rule was added counting as a fatal engine error; a failed `add` is followed by the same ignored `delete`, and the give-up action deletes the rule and ends the process with exit code 5 through the `Abandon` seam (`helper.rs`). The exact `netsh` command lines that delete and add the inbound rule `Gateinto-transparent-listener` and the check of the program path: on a drive (`X:\` or `\\?\X:\`), without `"`, `%` or control characters, not ending in `\` (`firewall.rs`). Without `unsafe`; only threads and locks, everything else goes through the seams. |
| `src/divert/windivert.rs`, `src/divert/windows.rs` | The WinDivert 2.2.2 side of the `divert` helper. `windivert.rs` (Windows and tests only, so it is unit-tested on Linux): the `WINDIVERT_ADDRESS` layout (80 bytes, `Outbound` at bit 17, `IPChecksum` and `TCPChecksum` at 21 and 22 of the bit-field word), the inbound copy of a received address, `ERROR_NO_DATA` as the shutdown, and the pinned files with their SHA-256 digests per architecture, which the availability check of `src/transparent/availability.rs` also reads. `windows.rs` (Windows only): the `Platform` and `DivertPort` implementations. The overlapped liveness pipe with the server pid check and a wait on a one-byte read and the agent process; the `Global\Gateinto-divert` mutex (`create_lock`, which tests call with a random name); the WinDivert files opened with read sharing only, hashed and held; `WinDivert.dll` loaded by absolute path with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32` and its six exports called `extern "C"`; `netsh` from the system directory, killed after 10 s; the give-up action, which runs that `netsh` delete and then `std::process::exit`. |
| `src/transparent.rs`, `src/transparent/listener.rs`, `src/transparent/listener/windows.rs` | The transparent listener's socket. The port choice over the `Bind` seam: the system's ephemeral port when it is in 49152 to 65535, otherwise, after closing that socket, up to 64 independent random ports in that range (`PORT_ATTEMPTS`), skipping ports in use (`AddrInUse`) or excluded (`PermissionDenied`) and stopping at any other error (`listener.rs`). On Windows, `reserve` binds `0.0.0.0` with `SO_EXCLUSIVEADDRUSE` without listening, and `Reserved::listen` starts listening later, so the agent can hold the port before the helper is ready and listen only after it (`windows.rs`). The agent's Windows engine uses it. |
| `src/transparent/state.rs` | The engine state of transparent sessions and their registry, under one `std::sync::Mutex`: `stopped`, `starting(g)` or `running(g)` with a generation per start (`State`, `Phase`). A start from `stopped` gets a `Starter`, requests during it a `Joiner` that receives the outcome of that generation only, and `Starter::finish` moves its own `starting(g)` to `running(g)` or `stopped` and changes nothing otherwise; a dropped `Starter` counts as a failed start and first passes its error to the hook set with `Starter::on_abandon`. The pipe-break handler `State::stop(g)` acts only on its own generation: under the lock it sets `stopped` and takes the sessions registered under `g`; after releasing it, it sets each session's mark to closing and terminates its job through the `Terminate` seam (`Job`; outside Windows it fails as unsupported), logging a failure or a panic and going on with the others, and returns all their keys. Registration only under `running(g)`, once per key; the snapshot of the jobs registered under one generation for attribution, and the adoption of a stream by a session of one generation, looked up and sent under the state lock so that no stop or unregister falls in between. A per-session `Mark` whose `Launch` guard is held while a process is spawned into the job and is refused once the mark is closing. The agent keeps one for its lifetime (`Inner::registry`). |
| `src/transparent/serve.rs`, `src/transparent/serve/windows.rs` | The accept and dispatch loop of one generation's transparent listener over the `Attribute` seam (`Attribution` on Windows). A peer that can never be reflected (loopback, also IPv4-mapped, the accepted socket's own address, or any other address of this host) is reset before it takes a permit or reaches the attribution. Addresses of this host are the preferred and deprecated rows of the IPv4 unicast address table (`GetUnicastIpAddressTable` with `AF_INET`, `src/transparent/serve/windows.rs`), read per stream, and an IPv4-mapped peer is compared by its IPv4 address; a tentative, duplicate or invalid address and a table that cannot be read count as remote. Nothing is bound to a peer's address on Windows; elsewhere, where transparent sessions do not exist, a UDP bind to the peer's address stands in so that the check can be tested. Otherwise per stream a snapshot of the sessions registered under the loop's generation, the attribution in `spawn_blocking` under the handshake timeout, and the hand-over to the attributed session of that generation (`State::adopt`) with the original destination as an IP-literal `Authority`; a denial, a timeout, a panicked attribution, a session not registered under the generation or an adopter that hands the stream back resets it. At most 64 attributions in flight (`MAX_ATTRIBUTIONS`), each holding its permit until its blocking lookup returns; beyond that a stream is reset at once. The shutdown future ends the loop, drops the listener and aborts the dispatches in flight, which resets their streams. Refusals are logged at `debug` by the denial's kind only, except the loop's first refusal of the agent's own connection, a `warn` that names the possible causes (a job around the agent or a QoS policy) and the remedy (start the agent outside that job, or change `[transparent] dscp`). The agent's Windows engine runs one loop per generation until that generation's helper stops. |
| `src/transparent/helper.rs`, `src/transparent/helper/windows.rs` | The agent side of the elevated `divert` helper for one generation, over the `Platform`, `Pipe` and `Process` seams (`helper.rs`, platform-independent): `Supervisor::start` waits at most 25 s for the previous helper's process to end (`PREVIOUS_HELPER_TIMEOUT`, above the helper's worst-case end of about 20 s), creates the liveness pipe under a random `PipeName`, launches `divert --pipe <name> --agent-pid <pid> --port T --dscp N`, and then waits at most 60 s from the launch returning (`START_TIMEOUT`) for the helper to connect, registers the process for shutdown, checks the client's pid, acknowledges startup and reads the first status line with `StatusReader`; a process that ends first is reported with an `error` line drained from the pipe within 1 s (`DRAIN_TIMEOUT`) or else with its exit code. `ready` returns `Running`, whose `stopped` completes once with the pipe closing, a protocol error or the process exit and logs counter lines at `debug` as aggregate fields; dropping it closes the pipe. The supervisor keeps the process handle and can retry failed exit observation through that handle. Shutdown prevents subsequent startup registration. `StartError` names the cause per error code, exit code, timeout, declined prompt (`ERROR_CANCELLED`) and pid mismatch, without addresses, ports, pids or paths. On Windows (`windows.rs`): the pipe server (`Server`: `first_pipe_instance`, `reject_remote_clients`, duplex, one instance, a not inheritable handle, a DACL for the user and the Administrators group, `GetNamedPipeClientProcessId`), the launch (`ShellExecuteExW` with `runas`, `SW_HIDE`, `SEE_MASK_NOCLOSEPROCESS \| SEE_MASK_NOASYNC \| SEE_MASK_FLAG_NO_UI`, in `spawn_blocking`, without COM) and the process (`Elevated`: `GetProcessId`, and `job`'s wait on a thread of its own). The agent's Windows engine uses it. |
| `src/transparent/availability.rs`, `src/transparent/availability/windows.rs` | Whether transparent sessions are available, as `available` or `unavailable: <reason>`: not Windows, a Windows version before 10.0.14393 (`RtlGetVersion`), ARM64 (a build that is neither x86 nor x64, or `IsWow64Process2` reporting an ARM64 machine), a missing WinDivert file or one whose digest differs, naming the file (`availability.rs` over a `Probe` seam, unit-tested on every platform). The Windows probe looks both functions up at runtime and opens the pinned files next to the executable (`windows.rs`). The agent's pre-check and its `transparent` answer read it through the engine seam in `spawn_blocking`; `gateinto status` calls it directly for its `transparent-sessions` line. |
| `src/token.rs` | The current process token and the user SID of a token (Windows only), shared by the named pipe, the elevation check and `os_user`. |
| `src/proxy/h2.rs`, `src/proxy/pool.rs` | Flow-controlled HTTP/2 CONNECT streams and the session's lazy upstream connection pool, on-demand PING liveness checks, certificate rotation and owned connection drivers. |
| `src/proxy/routing.rs` | Per-session gateway/mixed mode, local DNS/IP comparison and bounded direct TCP attempt before gateway fallback. |
| `src/proxy/relay.rs` | Bidirectional copy between client and upstream with an idle timeout that any traffic in either direction resets. |
| `src/tls.rs` | TLS modes and their key exchange groups, the post-handshake negotiation check, the TLS 1.3 client configuration, the client certificate resolver; default roots from `webpki-roots`; loading `--ca-file` PEM bundles. |
| `src/identity/` | Device key lifecycle including the confirmed purge (`device_key.rs`), client certificate selection and binding to the device key (`client_cert.rs`, `x509.rs`), self-signed client certificates issued and renewed with the device key (`certificates.rs`), CNG status classification, and the Windows CNG store (`windows_cng.rs`, `cfg(windows)` only). |
| `gui/src/add.rs`, `gui/src/naming.rs` | The GUI's Add for gateways on this device: the form, its limits and route choice, the disclosure, the generated identifier and the store write. |
| `gui/src/log.rs`, `gui/src/board/log.rs`, `gui/src/wrap.rs` | The GUI's log view: the journal of agent log events, the filter, copying, and the drawn rows. A long message wraps onto continuation lines under its message column: `wrap.rs` breaks at the last space that fits and cuts tokens wider than a line, measured with per-character advances of the mono font. Shown scopes and messages drop text direction controls and the invisible U+200B, U+2060 and U+FEFF, and show control characters and the U+2028 and U+2029 separators as spaces; copying keeps the text as it was. |
| `gui/src/remove.rs` | The GUI's Remove for gateways added on this device: which gateways offer it, the confirmation text and the fixed refusal messages. |
| `gui/src/settings.rs`, `gui/src/win/run.rs` | The GUI's Settings page: config values, the transparent-sessions row (availability or the engine's state), the app's own sign-in value, which it reads and writes, and the installer's agent sign-in value and its StartupApproved state, which it only reads and maps to On, Off or Unknown. |
| `gui/src/start.rs` | The GUI's Start agent: finding `gateinto.exe` next to the GUI, the `agent --detach` command and the bounded wait for it. |

## Local 200 only after upstream 2xx

The local `200 Connection Established` is written only after the upstream
proxy has answered the inner `CONNECT` with a `2xx` status. Until then no byte
from the upstream is sent to the client. Bytes the client sent after its
request head are buffered and forwarded once the tunnel is up; bytes the
upstream sent after its response head are sent to the client right after the
local `200`.

## Status mapping

| Situation | Local status |
| --- | --- |
| Upstream `2xx` | `200 Connection Established`, then the tunnel |
| Upstream `403` | `403` |
| Upstream `407` with a valid `Gateinto` challenge for the certificate sent | `502`; the challenge may become the session's pending verification, subject to the rules in [design/interactive-auth.md](design/interactive-auth.md#pending-challenges), and is not forwarded |
| Upstream `407` without a valid challenge, or any other status | `502`; upstream headers and body are not forwarded |
| Upstream connect, TLS or certificate failure, malformed reply | `502` |
| Upstream connect, handshake or reply timeout | `504` |
| Method other than `CONNECT` | `405` with `Allow: CONNECT` |
| Malformed request | `400` |
| `session_credentials`: no credential, another scheme, or a credential other than the issued one | `407` with `Proxy-Authenticate: Basic realm="<session realm>", charset="UTF-8"` |
| `session_credentials`: malformed `Basic` credential or repeated `Proxy-Authorization` | `400` |
| `session_credentials`: 10 failures within 60 s | `429` with `Retry-After`, until the 60 s are over |
| `os_user` denied, with `session_credentials` offered too | as `session_credentials` without a credential: `407` with the `Basic` challenge |
| `os_user` denied, as the only method | `403` |
| `os_user` lookup not finished within the connect timeout | `408` |
| Request header block over the limit | `431` |
| Request not complete within the connect timeout | `408` |
| Too many connections | `503` |

Error responses have no body and close the connection.
[troubleshooting.md](troubleshooting.md) explains each status from the user's
side.

## Limits

| Limit | Configuration key | Default |
| --- | --- | --- |
| Concurrent connections per session, including those still sending their request | `[limits] max_concurrent_tunnels` | 64 |
| Request and upstream response header block | `[limits] header_max_bytes` | 16384 bytes |
| The `os_user` check and reading the local request together | `[limits] connect_timeout_seconds` | 10 s |
| Upstream TCP connect, TLS handshake and `CONNECT` reply together | `[limits] connect_timeout_seconds` | 10 s (separate budget) |
| Tunnel without traffic in either direction | `[limits] idle_timeout_seconds` | 300 s |
| `session_credentials` failures before `429` (`Limits::local_auth_failures`); `os_user` denials are not counted | none | 10 within 60 s |
| `Proxy-Authorization` Basic token | none | 1024 base64 characters |

Limits apply to each session separately and come only from the configuration
file. `Proxy::bind` refuses every listen address that is not loopback; no flag
or configuration key changes that.

## Configuration

Settings come from command line flags, then the `--config` TOML file, then
built-in defaults, resolved key by key. Gateway flags apply to the gateway in
use: the one named by `--gateway`, or the only configured one; with several
configured, `--gateway` is required. The upstream host
and port have no default. See the README for the schema.

## TLS

- TLS 1.3 only; `rustls` is built without `tls12`.
- Key exchange groups by TLS mode: `hybrid_preferred` (default) offers
  `X25519MLKEM768`, then `X25519`; `hybrid_required` offers only
  `X25519MLKEM768`; `classical_only` offers only `X25519`.
- After each handshake the negotiated version and group are logged at `debug`
  and checked: anything but TLS 1.3 with a group the mode offers ends the
  tunnel with `502`. For `hybrid_required` this is a second line of defense
  behind the offered list.
- The upstream certificate is verified with WebPKI against the Mozilla roots
  from `webpki-roots`, or only against `--ca-file` when given. The name checked
  is `--upstream-server-name`, defaulting to `--upstream-host`.
- When the upstream requests a client certificate and one is configured, the
  certificate bound to the device key is sent and `CertificateVerify` is signed
  through CNG. With `--self-signed-client-cert` that certificate is issued in
  memory when a session starts, separately for each session, and signed by
  the same CNG key; the session's resolver issues a new one when the current
  one is 12 hours old
  ([protocol/client-cert.md](protocol/client-cert.md)). HTTP/2 stops using the
  old connection for new streams after renewal; accepted old streams drain.
- Every new upstream TLS connection performs a full handshake; resumption and
  early data remain disabled. HTTP/2 reuses an already open TLS connection.
- HTTP/2 transport and pooling live in `src/proxy/h2.rs` and
  `src/proxy/pool.rs`; `relay.rs` applies the same half-close and idle behavior
  to HTTP/1.1 TLS sockets and HTTP/2 streams.

## Installation and the device identity

The per-user MSI ([packaging/wix](../packaging/wix/README.md),
[install.md](install.md)) installs `gateinto.exe` and `gateinto-gui.exe` side
by side under `%LOCALAPPDATA%\Programs\Gateinto`, so the GUI's Start agent
finds `gateinto.exe` next to it, a per-user Start Menu shortcut to the GUI,
the `HKCU` `gateinto://` handler and an optional `HKCU` Run entry for the
agent. It never runs the GUI or the agent after installing and never writes
the GUI's own `Gateinto App` Run value. Installing binaries is separate from creating the
device key: no custom action touches a key. The uninstall custom actions,
all deferred, impersonated and run only on removal, are
`gateinto stop --remove-stale-profiles`, and `gateinto-gui.exe --uninstall`
on a full uninstall or `gateinto-gui.exe --quit` when a major upgrade removes
the old version. Both GUI flags are accepted only alone and never show a
window (`gui/src/uninstall.rs`); `gui/src/win/instance.rs` posts the private
`message::EXIT` to windows of the GUI's classes owned by the same user and
image, whose window procedure destroys the window as the tray's Exit does,
and waits at most 5 seconds. `--uninstall` then lets `gui/src/win/run.rs`
delete `Gateinto App` and its StartupApproved entry only when
`uninstall::removes` finds a plain string that launches the running
`gateinto-gui.exe`. The key is
created by `gateinto setup` (or `key init`) as the user who will use it;
`setup` refuses the LocalSystem, LocalService and NetworkService accounts.
Other commands only open the key. The key is not an MSI component, so an
uninstall keeps it and a reinstall keeps the SPKI. The MSI creates the config
file (`%APPDATA%\Gateinto\gateinto.toml`) from a template with every setting
commented out only when it does not exist. That component is permanent, its
condition is evaluated only on first install, and it is never reinstalled
while its `HKCU` marker exists, so by design the installer never overwrites or
removes the file. The CI MSI lifecycle test checks that the first install
creates the file from the template and that repairs, a same-version major
upgrade, two silent uninstalls and a reinstall keep an edited file. It does
not check the marker or the condition directly, and an unedited file at
uninstall, upgrades between two versions and interactive installs are not yet
verified on Windows. Only `gateinto reset --purge-device-identity` deletes the
key: it requires the SPKI prefix, stops the agent, reopens the named key with
`NCryptOpenKey`, checks the SPKI again and deletes that handle with
`NCryptDeleteKey`.

## Not implemented

Do not rely on these; they do not exist.

- **Enrollment.** Obtaining the client certificate for the device key
  (certificate request or enrollment protocol) instead of issuing and
  installing it by hand.
- **Key rotation.** A command to replace the device key. Deleting it is
  `gateinto reset --purge-device-identity`.
- **Machine-wide install, machine service and WinGet.** The MSI is per user
  only; there is no `HKLM` registration, no Windows service that runs without
  a logged-on user, no WinGet package and no code signing.
- **Detecting closed browser windows.** The agent watches the browser process
  it started, not its windows; see the limitations in
  [protocol/launch-uri.md](protocol/launch-uri.md#browser-launch).
- **Browsers other than Chrome and Edge.** Firefox and others are not looked
  for; `[browser] executable` can name another Chromium-based browser that
  accepts the same switches.

See also [security-model.md](security-model.md),
[threat-model.md](threat-model.md) and [verification.md](verification.md).
