# Design: application routing on Windows

Status: proposed. Nothing in this document is implemented. It builds on
[transparent sessions](transparent-session.md): the DSCP job tag, the
elevated `gateinto divert` helper, the transparent listener and its
attribution. Names marked *(proposed)* do not exist in the code yet; every
other name refers to the code of transparent sessions.

## Summary

Application routing sends the TCP connections that chosen programs open to
chosen domains through Gateinto, and names the target in the upstream
`CONNECT` by its domain, not by an IP address.

The agent answers DNS for the configured domains with addresses from a
private range (fake addresses) and remembers which domain each address
stands for. The elevated helper reflects every IPv4 TCP connection to that
range to the transparent listener, as it already does for tagged packets.
When the agent accepts one, it identifies the program that opened it and
either hands it to a session, which sends `CONNECT <domain>:<port>` through
the gateway, or closes it.

```text
 app: resolve api.corp.example
   |  Dnscache -> NRPT rule for .corp.example -> agent DNS on loopback
   v
 agent: A 198.18.0.7 (TTL 60 s), AAAA and every other type empty
   |  remembers 198.18.0.7 = api.corp.example
   v
 app: SYN L:p -> 198.18.0.7:443 (no tag needed)
   |  gateinto divert: destination in the fake range -> reflect to L:T
   v
 agent: transparent listener accepts 198.18.0.7:p
   |  TCP tables: owner pid -> image path, SID, job
   |  rule match -> application session or opted-in session
   v
 session's proxy: CONNECT api.corp.example:443 through the gateway
```

## Goals

- Two scenarios, both with the domain name sent to the gateway:
  1. **Application scope.** A program that runs outside any session, for
     example a Windows service, reaches an application service through
     Gateinto. It is matched by its image path or service name.
  2. **Session scope.** A program allowed by a rule uses an authenticated
     session that the user has open: its connections are sent through
     that session (its gateway, its upstream pool, its client certificate,
     its counters), whether or not the program runs in the session's job.
     Programs already in a transparent session's job get the domain name
     for the configured domains too.
- Fail closed: a connection to a fake address that matches no rule, or
  arrives when no suitable session is open, is closed. It never goes out
  directly, and the agent never resolves the domain locally for it.
- No IPv6 handling: the agent answers AAAA queries for the configured
  domains with no records, so applications use IPv4.
- Leave the machine unchanged when the feature is not configured or the
  helper is not running.

## Non-goals

- All traffic of a program regardless of the domain. That needs a mark on
  real destinations; see [Alternatives](#alternatives) (policy-based QoS).
- UDP, QUIC and ICMP to fake addresses: dropped by the helper.
- Applications that bypass the system resolver (DNS over HTTPS in a
  browser, a hard-coded DNS server, a hosts-file entry, a literal IP).
  They do not get fake addresses and are not routed.
- Direct connections to the real address for programs that match no rule.
  It would need an upstream resolver inside the agent, because the system
  resolver returns the fake address again. A later step.
- The `mixed` route for these connections: they always use the gateway,
  because a direct connection would need a local lookup of the domain.
- Linux and macOS.

## Design

### Configuration

**Decision: rules in the configuration file only, read once at agent
start.**

```toml
[application_routing]
# Private IPv4 range for fake addresses. Default 198.18.0.0/15 (RFC 2544,
# benchmarking). At least a /24; must not overlap a local route.
# range = "198.18.0.0/15"

[[application_routing.rules]]
name = "billing-service"
# Exact names, or "*." and a suffix for every name below it (not the
# suffix itself).
domains = ["billing.corp.example", "*.api.corp.example"]
# Absolute image paths, compared case-insensitively after canonicalization.
applications = ['C:\Program Files\Vendor\BillingAgent\agent.exe']
# Windows service names; the owner's token must carry the service SID.
services = ["VendorBilling"]
# application: an always-on session of this gateway, opened by the agent.
# session: a live session of this gateway that opted in.
scope = "application"
gateway = "default"
```

- `ApplicationRoutingSection` *(proposed)* in `src/config.rs` with
  `deny_unknown_fields`, like `TransparentSection`.
- A domain may appear in one rule only, so a fake address maps to one
  rule. A rule needs at least one domain and at least one entry in
  `applications` or `services`.
- A path in `applications` outside `%ProgramFiles%`, `%ProgramFiles(x86)%`
  and `%SystemRoot%` is refused unless the rule sets
  `allow_user_writable_path = true` *(proposed)*: a path a standard user
  can write lets any user run their own program under that name.

### DNS through NRPT

**Decision: the helper adds one Name Resolution Policy Table rule per
domain namespace for its lifetime; the rules point at the agent's DNS
listener on a loopback address.**

- Namespaces: `billing.corp.example` for an exact name, `.api.corp.example`
  for `*.api.corp.example`.
- Name server: `127.53.0.1` *(proposed)*, port 53. NRPT has no port
  setting; a dedicated loopback address avoids a clash with another local
  resolver on `127.0.0.1:53`. Binding a port below 1024 needs no elevation
  on Windows, so the unelevated agent owns the DNS listener and the
  mapping; the helper only changes the rules.
- The helper removes every rule it owns at start (a killed helper leaves
  them, as with the firewall rule) and at exit, and makes Dnscache reload
  them. Its rules are recognised by a fixed comment,
  `Gateinto-application-routing`.
- How the rules are written needs verification: `Add-DnsClientNrptRule`
  (PowerShell, slow to start) or the registry key
  `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
  and a Dnscache reload.
- While the helper runs and the agent's DNS listener does not, the
  configured domains fail to resolve (fail closed). Rules left after a
  crash of both stay until the next helper start; `gateinto status`
  *(proposed)* reports them.

### DNS responder

**Decision: a minimal UDP and TCP responder in the agent, no recursion.**

- `A` for a configured name: its fake address, TTL 60 s.
- `AAAA`, `HTTPS` (65), `SVCB` (64) and every other type for a configured
  name: `NOERROR` with no answers, so no IPv6 address and no address hints
  reach the application.
- A name outside the configured domains: `REFUSED`. NRPT sends only the
  configured namespaces, so this is a misconfiguration or another sender.
- Malformed queries are dropped. The parser gets a fuzz target like
  `connect-head`.
- Only loopback sources are answered.

### Fake address pool

**Decision: one pool per agent run, allocated on first query, kept while
in use.**

- Each queried name gets the next free address and keeps it for the agent
  run; a repeated query returns the same address, so Dnscache, the TTL and
  open connections agree.
- When the range is exhausted, the entry least recently queried, with no
  open connection and unused for at least 10 minutes, is reused; with
  none, the query fails with `SERVFAIL`.
- The mapping is not persisted. After an agent restart, addresses still
  cached by Dnscache or an application are unknown: the connection is
  closed and the application resolves again. The short TTL bounds this.

### Divert filter

**Decision: the helper also reflects untagged IPv4 TCP to the fake range,
and drops everything else sent to that range.**

`divert::filter` gains a clause *(proposed)*:

```text
(outbound and !loopback and ip and ip.DstAddr >= <first> and ip.DstAddr <= <last>)
```

TCP matched by it goes through `Engine::process` like a tagged packet;
anything else it matches is dropped. The helper receives the range as an
argument next to the listener port. The engine needs no other change: the
reflected connection already carries the original destination address as
the peer that the listener sees.

### Attribution

**Decision: extend the transparent listener's attribution with the
owner's image path and service SIDs, and choose the session from the
rule.**

For a connection whose original destination is a fake address:

1. Look up the domain and its rule in the pool. Unknown address: close.
2. Find the owner as today (unique candidate row, owner handle held, table
   read twice). The `OwnConnection` and `SelfTarget` checks stay.
3. If the owner is in the job of a live transparent session, use that
   session.
4. Otherwise read the owner's image path (`QueryFullProcessImageNameW`)
   and, for `services`, the service SIDs in its token, and match them
   against the rule:
   - `scope = "application"`: the application session of the rule's
     gateway. The owner may run as another account (SYSTEM, a service
     account): the rule is the user's consent. This is the only case where
     attribution accepts an owner without the agent's SID.
   - `scope = "session"`: the owner must have the agent's SID, and exactly
     one live session of the rule's gateway must have opted in. None or
     more than one: close, and log which.
5. No match: close, and log the rule, the image path and the pid once per
   path and agent run.

Connections to real addresses keep today's attribution unchanged.

### Sessions

- **Application session** *(proposed)*: one per gateway named by an
  `application` rule, opened when the helper reports ready and closed when
  the agent stops. It has a `Proxy` without a loopback listener, an
  upstream pool, its own counters and a client certificate like any other
  session, and no job. `session list` shows it as `application`. If the
  gateway needs interactive authentication, the GUI asks for it as for a
  browser session.
- **Session opt-in**: `gateinto session terminal --agent
  --application-routing`, `gateinto open --application-routing` and a GUI
  check box *(all proposed)* make a session eligible for `session` rules. A
  session that has not opted in is never used by a program outside its job.
- Both adopt the stream through `Proxy::adopter` with `Authority { host:
  Host::Name(domain), port }` and the gateway route.

### Lifecycle

- Application routing needs the helper. With any rule configured, the
  agent starts the helper at agent start (one UAC prompt), not at the
  first transparent session.
- Order: DNS listener bound, helper started with the range, filter active,
  NRPT rules added, application sessions opened. Stop in reverse.
- A service that starts before the user logs on and the agent runs cannot
  resolve the domains and so reaches nothing. Running the agent as a
  service is out of scope.

## Limits

- Machine-wide DNS: every process and every Windows user resolves the
  configured domains to fake addresses while the helper runs. Programs
  that match no rule cannot reach those domains.
- DNS over HTTPS in a browser bypasses NRPT (whether Chrome and Edge turn
  automatic DoH off when NRPT rules exist needs verification).
- An image path identifies a file location, not its content.
- One helper per machine, as for transparent sessions.
- A fake range that overlaps a real network breaks the routes to it.

## Security

- The device key and every credential stay in the unelevated agent. The
  helper gains NRPT changes and one filter clause; it learns no domain
  other than the configured namespaces.
- `scope = "application"` lets a process of another account use the
  user's device key and gateway identity for the listed domains. The
  gateway sees the user's identity; the configuration owner accepts that
  per rule. The default path restriction means impersonating the program
  needs write access to a protected directory.
- The DNS responder answers loopback only and never recurses, so it cannot
  serve as a resolver or an amplifier.
- Unknown fake addresses, unmatched programs and missing sessions are
  closed by the agent; packets to the range do not leave the machine while
  the helper runs.

## Alternatives

- **DNS response sniffing** (map real addresses back to names from
  observed answers): CDN addresses are shared by many names, DoH answers
  are invisible, and the race between the answer and the SYN is unbounded.
  Rejected.
- **TLS SNI and HTTP Host peeking** on reflected connections: TLS and HTTP
  only, and the connection must already be selected by address. Kept as a
  later step for transparent sessions without rules.
- **Policy-based QoS** (`New-NetQosPolicy -AppPathNameMatchCondition ...
  -DSCPAction <dscp> -PolicyStore ActiveStore`): marks a program's packets
  by image path with the transparent DSCP, so the existing filter catches
  them, and combines with `-IPDstPrefixMatchCondition`. With fake addresses
  the destination already selects the packets, so the mark adds nothing
  for domain rules. It is the candidate for routing all traffic of a
  program, a later step. Whether it marks on machines outside a domain
  needs verification.
- **A WFP callout driver** keyed on `FWPM_CONDITION_ALE_APP_ID`: a second
  kernel driver to sign and ship. Rejected.

## Implementation plan

Each step test-first, unit-tested on every platform unless marked.

1. Configuration: `[application_routing]`, rule validation, domain
   matching.
2. Fake address pool: allocation, reuse, lookup by address.
3. DNS message parsing and answers, with a fuzz target.
4. Agent DNS listener on `127.53.0.1:53`, UDP and TCP.
5. Helper: the range argument, the filter clause, dropping non-TCP to the
   range, NRPT rules with cleanup at start (Windows bindings tested on
   `windows-latest`).
6. Attribution: image path and service SIDs, rule match, session choice.
7. Application sessions and session opt-in; `Host::Name` targets on the
   gateway route.
8. CLI, IPC, GUI and `status`.
9. Windows integration test in the elevated `transparent-windows` job: a
   process outside every job resolves a configured name and connects, and
   the test upstream sees `CONNECT <name>:<port>`.

## Needs verification

- NRPT with a loopback name server other than `127.0.0.1`, and how fast
  Dnscache picks up added and removed rules.
- Chrome and Edge automatic DoH next to NRPT rules.
- WinDivert seeing the SYN to an address of the fake range (the default
  route is expected to carry it to the NETWORK layer).
- Service SIDs in the token of a service process, read by the unelevated
  agent with `PROCESS_QUERY_LIMITED_INFORMATION`.
- Whether the production gateway accepts these targets under its policy.
