# App routing probe

Checks the Windows premises of [application routing](../../docs/design/application-routing.md) that the design lists
under "Needs verification": NRPT with a loopback name server other than `127.0.0.1`, how rules are written and
applied, what happens when the name server is dead, whether an explicit server bypasses NRPT, whether Group Policy
NRPT rules hide local ones, and whether WinDivert sees the SYN to a fake address. Not product code.

- `dns_responder.py`: UDP responder on `127.53.0.1:53` for a fixed name set. `A`: the fake address `198.18.0.7`,
  TTL 60. Any other type for such a name: `NOERROR`, no answers, a synthetic SOA in the authority section with
  minimum 60. Other names: `REFUSED`. Malformed queries are dropped. Logs one JSON line per query.
- `divert_probe.py`: opens a WinDivert NETWORK layer handle in sniff mode with
  `outbound and !loopback and ip and tcp and ip.DstAddr == 198.18.0.7`, connects to `198.18.0.7:443` and reports
  whether the SYN was seen.
- `handoff.py`: sender and receiver for the socket hand-off case.
- `netlog.py`: summarizes a Chromium net log for one host, tolerating a log cut short by a killed browser.
- `ci.ps1`: runs the cases elevated on GitHub Windows runners; workflow `app-routing-probe.yml`.

The message builders and the packet parser have unit tests that run on Linux:
`python3 -m unittest discover -s experiments/app-routing -p 'test_*.py'`.

## Cases

Each case starts its own responder and rules and removes NRPT rules, registry keys, policy values and processes when it
ends, whatever the outcome. Before and after each case the harness removes every rule with the comment
`Gateinto-application-routing` and every key it wrote, then polls for up to 30 s, clearing the cache each time, until
no such rule is listed by `Get-DnsClientNrptRule` or `Get-DnsClientNrptPolicy` and `www.example.com` resolves to a
real address. If that fails, it sends `sc control dnscache paramchange` and waits again, then, once any case has
written a Group Policy NRPT key, runs `gpupdate /target:computer /force` and waits once more. Each step is recorded in
`clean_start` and `clean_end`, with the NRPT registry keys left afterwards; a case that still does not start clean is
`INCONCLUSIVE_DIRTY_START`. An exception turns only that case into `HARNESS_ERROR`; a case whose estimate plus a 60 s allowance for
the clean waits no longer fits the 1900 s budget is `SKIPPED_DEADLINE`. Resolution through Dnscache clears the cache before each attempt unless noted.

| Case | Question | Verdicts |
|---|---|---|
| `nrpt-loopback` | Does `Add-DnsClientNrptRule` with `127.53.0.1` make `Resolve-DnsName` and `System.Net.Dns` return the fake address, and how fast? Also records the AAAA answer, the cache entries and TTLs, the registry values the cmdlet wrote, and how fast removal takes effect. | `RESOLVED_FAKE`, `PARTIAL` (one API only), `NOT_EFFECTIVE` |
| `nrpt-registry` | Does a rule written directly under `Dnscache\Parameters\DnsPolicyConfig` (values copied from `nrpt-loopback`) take effect, and after which step: none (10 s wait, cache not cleared), `Clear-DnsClientCache`, `sc control dnscache paramchange`? | `EFFECTIVE_WITHOUT_RELOAD`, `EFFECTIVE_AFTER_CACHE_CLEAR`, `EFFECTIVE_AFTER_PARAMCHANGE`, `NOT_EFFECTIVE` |
| `explicit-server-bypass` | With the rule active, does `Resolve-DnsName -Server <interface DNS server> -DnsOnly` return the real address? | `BYPASSES_NRPT`, `FOLLOWS_NRPT`, `NO_ANSWER`, `NO_INTERFACE_SERVER`, `INCONCLUSIVE_RULE_NOT_EFFECTIVE` |
| `gpo-nrpt-precedence` | Does a Group Policy NRPT rule for an unrelated namespace (`.gpo-probe.invalid`) make Dnscache ignore the local rule, after a cache clear or after `gpupdate /target:computer /force`? A real answer counts as ignored only while the responder is alive and the policy key is present; if `gpupdate` removes the key, it is written again before the retest. Also records responder query counts around each wait, `Get-DnsClientNrptPolicy` and whether the local rule works again once the policy rule is removed. | `LOCAL_IGNORED_ON_CACHE_CLEAR`, `LOCAL_IGNORED_AFTER_GPUPDATE`, `LOCAL_STILL_EFFECTIVE`, `INCONCLUSIVE_RULE_NOT_EFFECTIVE`, `INCONCLUSIVE_RESPONDER_DIED`, `INCONCLUSIVE_GPO_KEY_REMOVED` (still gone after writing it again) |
| `browser-doh-<browser>-<mode>` | For Chrome and Edge (standard install paths), each in `default` (no policy), `automatic` and `secure` (`DnsOverHttpsMode` with `DnsOverHttpsTemplates` `https://dns.google/dns-query` under `HKLM\SOFTWARE\Policies\Google\Chrome` or `HKLM\SOFTWARE\Policies\Microsoft\Edge`, restored afterwards): with the rule proven effective, does a headless navigation to `http://www.example.com/` (fresh profile, `--log-net-log`) resolve the fake or the real address? `netlog.py` reads the host resolution results for the name, DoH requests (`dns.google`, `dns-query`, `secure` transactions), the DNS configuration events and any reason or secure-DNS fields; the details also list the queries the responder saw. Without a resolution result, the addresses connected to on port 80 decide. Before the navigation a headless `--dump-dom` of `chrome://policy` or `edge://policy` records whether `DnsOverHttpsMode` appears. The summary note says whether the browser exited or was killed after 30 s; leftover browser processes for the profile are killed and the profile deleted. | `FOLLOWS_NRPT`, `BYPASSES_NRPT` (any real address), `RESOLUTION_FAILED` (a `net_error` for the name), `NOT_INSTALLED`, `INCONCLUSIVE_POLICY_NOT_APPLIED` (automatic or secure, but the net log shows neither DoH traffic, a DoH server in the DNS configuration, nor an active secure DNS mode), `INCONCLUSIVE_RULE_NOT_EFFECTIVE`, `INCONCLUSIVE_NO_NETLOG`, `INCONCLUSIVE_NO_RESOLUTION`, `INCONCLUSIVE_NETLOG_PARSE` |
| `nrpt-dead-server` | With a rule that has just resolved through the responder, and the responder then stopped (no UDP listener on `127.53.0.1:53`), does resolution fail (fail closed) or fall back to the interface servers (fail open)? Runs last among the DNS cases. | `FAIL_CLOSED`, `FAIL_CLOSED_TIMEOUT` (no answer within 30 s), `FAIL_OPEN`, `UNEXPECTED_FAKE`, `INCONCLUSIVE_NO_BASELINE` (the name did not resolve without the rule), `INCONCLUSIVE_RULE_NOT_EFFECTIVE`, `INCONCLUSIVE_RESPONDER_STILL_LISTENING` |
| `socket-handoff` | Can a LocalSystem process hand an accepted socket to a medium-integrity standard user's process (`WSADuplicateSocketW` and `WSASocketW` through Python's `socket.share` and `socket.fromshare`), and can the receiver drive it with IOCP? `handoff.py sender` runs as SYSTEM from a scheduled task, listens on `0.0.0.0` and accepts with a plain blocking socket. `handoff.py receiver` runs through `Start-Process -Credential` as a new local user who is only in `Users`; if it does not start within 20 s, a second scheduled task runs it as that user (`/ru` and `/rp`), after granting the user `SeBatchLogonRight` with `secedit` (reverted afterwards). `receiver_path` says which path worked; the runner's session id and the receiver's exit code (hex) are recorded. A failed exchange logs the stage it reached, and the blocking fallback continues from the bytes already read. They exchange the receiver's pid and the framed share blob through files in a directory both may write. A client on the runner sends `ping` and expects `pong` from the receiver, written with asyncio's `ProactorEventLoop`, or with blocking calls if that fails. Records both integrity levels from `whoami /groups`. The task, user, profile and directory are removed. | `HANDOFF_OK_IOCP`, `HANDOFF_OK_NO_IOCP`, `HANDOFF_FAILED`, `INCONCLUSIVE_USER`, `INCONCLUSIVE_RECEIVER_START`, `INCONCLUSIVE_TASK` |
| `divert-fake-range` | Is the SYN to `198.18.0.7:443` seen at WinDivert's NETWORK layer with only the default route covering it? Records `Find-NetRoute`. | `SYN_SEEN`, `SYN_NOT_SEEN`, `OPEN_FAILED`, `NOT_RUN_NO_WINDIVERT` |

## Evidence

`ci.ps1` prints each case as one JSON line between `=== APP-ROUTING CASE <name> BEGIN ===` and
`=== APP-ROUTING CASE <name> END ===`, then the aggregate between `=== APP-ROUTING AGGREGATE BEGIN ===` and
`=== APP-ROUTING AGGREGATE END ===`, writes it to `$env:RUNNER_TEMP/app-routing-results/aggregate.json` (uploaded with
the responder logs and the browser net logs) and appends a table with a note column to the job summary. The job is red only for `HARNESS_ERROR`,
`SKIPPED_DEADLINE` or `INCONCLUSIVE_DIRTY_START`; every other verdict is a finding.
