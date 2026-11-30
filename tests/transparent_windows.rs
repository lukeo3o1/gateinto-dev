#![cfg(windows)]
#[allow(dead_code)]
mod fixture;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};

use fixture::{Behavior, PROXY_NAME, TestCa, UpstreamProxy, echo_server, gateway_connect, payload};
use gateinto::divert::Dscp;
use gateinto::divert::firewall::{self, RULE_NAME};
use gateinto::divert::helper::{EXIT_ENGINE_FAILED, EXIT_NORMAL};
use gateinto::divert::pump::{GRACE_PERIOD, REPORT_INTERVAL, SHUTDOWN_DEADLINE};
use gateinto::divert::windows::NETSH_TIMEOUT;
use gateinto::ipc::{self, Endpoint, Request, Response, SessionInfo, TransparentEngine};
use gateinto::job::{Job, SpawnOptions};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE, NO_ERROR, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::IsProcessInJob;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcess, OpenProcessToken,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};

const WINDIVERT_DIR: &str = "GATEINTO_TEST_WINDIVERT_DIR";
const WINDIVERT_ARCH: &str = if cfg!(target_arch = "x86") {
    "x86"
} else {
    "x64"
};
const TARGET: &str = "192.0.2.1:443";
const UDP_TARGET: &str = "192.0.2.1:9";
const CLIENT: &str = "client";
const CLIENT_DIR: &str = "client-dir=";
const COUNTERS: &str = "transparent engine counters";
const REFUSED: &str = "refused a transparent connection";
const SMALL: usize = 4096;
const LARGE: usize = 16 << 20;
const DATAGRAMS: u32 = 5;
const HELPER_BOUND: Duration = GRACE_PERIOD
    .saturating_add(SHUTDOWN_DEADLINE)
    .saturating_add(NETSH_TIMEOUT);
const HELPER_EXIT: Duration = Duration::from_secs(30);
const CLI_LIMIT: Duration = Duration::from_secs(330);
const CLIENT_IDLE: Duration = Duration::from_secs(300);
const POLL: Duration = Duration::from_millis(100);

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static HARNESS: AtomicU32 = AtomicU32::new(0);

#[ignore = "needs an elevated process and GATEINTO_TEST_WINDIVERT_DIR"]
#[tokio::test(flavor = "multi_thread")]
async fn a_tagged_connection_is_routed_through_the_gateway_and_echoed() {
    let mut harness = Harness::start().await;
    let mut session = harness.open_session().await;

    session
        .client
        .tcp(TARGET, SMALL, Duration::from_secs(30))
        .await
        .assert_echoed(SMALL);

    assert_eq!(
        harness.upstream.requests(),
        [gateway_connect(TARGET)],
        "the gateway should see exactly one CONNECT to the original destination"
    );
    harness
        .wait_for_counters("a new flow", Duration::from_secs(25), |counters| {
            counters.get("new_flows") >= 1
        })
        .await;
    let counters = harness.settled_counters().await;
    println!("engine counters after one echoed connection: {counters}");
    println!("the firewall's current profile:\n{}", firewall_profile());
    assert_eq!(counters.get("inbound_dropped"), 0, "{counters}");
    assert_eq!(counters.get("malformed_dropped"), 0, "{counters}");
}

#[ignore = "needs an elevated process and GATEINTO_TEST_WINDIVERT_DIR"]
#[tokio::test(flavor = "multi_thread")]
async fn a_large_upload_is_routed_and_echoed() {
    let mut harness = Harness::start().await;
    let mut session = harness.open_session().await;

    session
        .client
        .tcp(TARGET, LARGE, Duration::from_secs(120))
        .await
        .assert_echoed(LARGE);

    assert_eq!(
        harness.upstream.requests(),
        [gateway_connect(TARGET)],
        "the gateway should see exactly one CONNECT for the upload"
    );
    let counters = harness.settled_counters().await;
    println!("large send offload on this host's adapters:\n{}", offload());
    println!(
        "engine counters after a {LARGE}-byte upload: {counters}; send_errors={} \
         fragments_dropped={} options_dropped={}",
        counters.get("send_errors"),
        counters.get("fragments_dropped"),
        counters.get("options_dropped")
    );
    assert_eq!(counters.get("malformed_dropped"), 0, "{counters}");
    assert_eq!(counters.get("inbound_dropped"), 0, "{counters}");
}

#[ignore = "needs an elevated process and GATEINTO_TEST_WINDIVERT_DIR"]
#[tokio::test(flavor = "multi_thread")]
async fn untagged_and_direct_connections_are_not_routed() {
    let mut harness = Harness::start().await;
    let mut session = harness.open_session().await;

    let untagged = tokio::task::spawn_blocking(|| {
        TcpStream::connect_timeout(&TARGET.parse().unwrap(), Duration::from_secs(5)).map(drop)
    })
    .await
    .unwrap();
    let kind = untagged.err().map(|error| error.kind());
    assert!(
        matches!(
            kind,
            Some(
                io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::NetworkUnreachable
            )
        ),
        "an untagged connection to the documentation address should fail rather than be routed, \
         got {}",
        kind.map_or_else(|| "a connection".to_owned(), |kind| format!("{kind:?}"))
    );

    let port = session.port;
    for (name, ip) in [
        ("loopback", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ("this host's address", local_ip()),
    ] {
        let outcome = tokio::task::spawn_blocking(move || direct_dial(SocketAddr::new(ip, port)))
            .await
            .unwrap();
        assert!(
            matches!(
                outcome.as_str(),
                "eof" | "ConnectionReset" | "ConnectionAborted"
            ),
            "a direct connection to the listener port over {name} should be closed without \
             data, got {outcome}"
        );
    }

    assert_eq!(
        harness.upstream.accepted(),
        0,
        "no connection should reach the gateway"
    );
    assert!(
        harness.upstream.requests().is_empty(),
        "no CONNECT should reach the gateway: {:?}",
        harness.upstream.requests()
    );
    harness
        .wait_for_refusals("self-target", 2, Duration::from_secs(10))
        .await;
    assert_eq!(
        harness.refusals("self-target"),
        2,
        "each direct connection should be refused once as self-target"
    );

    tokio::time::sleep(REPORT_INTERVAL + Duration::from_secs(1)).await;
    let lines = harness.counter_lines();
    println!(
        "{} engine counter reports before any tagged traffic",
        lines.len()
    );
    assert!(
        lines.iter().all(|counters| counters.get("captured") == 0),
        "untagged and direct connections should not be captured: {}",
        joined(&lines)
    );

    session
        .client
        .tcp(TARGET, SMALL, Duration::from_secs(30))
        .await
        .assert_echoed(SMALL);
    assert_eq!(
        harness.upstream.requests(),
        [gateway_connect(TARGET)],
        "the tagged control connection should be the only CONNECT"
    );
    let counters = harness.settled_counters().await;
    assert_eq!(
        counters.get("new_flows"),
        1,
        "the counters are cumulative, so the tagged control connection should be the only flow: \
         {counters}"
    );
    assert_eq!(counters.get("inbound_dropped"), 0, "{counters}");
}

#[ignore = "needs an elevated process and GATEINTO_TEST_WINDIVERT_DIR"]
#[tokio::test(flavor = "multi_thread")]
async fn a_tagged_connection_from_outside_every_session_is_closed() {
    let mut harness = Harness::start().await;
    let mut session = harness.open_session().await;

    let foreign_dir = harness.dir.join("foreign");
    std::fs::create_dir_all(&foreign_dir).unwrap();
    let job = Arc::new(Job::new().unwrap());
    job.set_dscp_tag(Dscp::DEFAULT).unwrap();
    let mut process = job
        .spawn_with(
            &std::env::current_exe().unwrap(),
            &client_args(&foreign_dir),
            SpawnOptions {
                new_console: true,
                ..SpawnOptions::default()
            },
        )
        .unwrap();
    let mut foreign = Client::started(&foreign_dir, &mut BTreeSet::new()).await;

    let reply = foreign.tcp(TARGET, SMALL, Duration::from_secs(30)).await;
    assert!(
        reply.field("received") == "0"
            && matches!(
                reply.field("outcome"),
                "eof" | "ConnectionReset" | "ConnectionAborted"
            ),
        "a tagged connection from a process outside every session should be closed without \
         data: {reply}"
    );
    assert_eq!(
        harness.upstream.accepted(),
        0,
        "the foreign connection should not reach the gateway"
    );
    harness
        .wait_for_refusals("not-in-job", 1, Duration::from_secs(10))
        .await;

    session
        .client
        .tcp(TARGET, SMALL, Duration::from_secs(30))
        .await
        .assert_echoed(SMALL);
    assert_eq!(
        harness.upstream.requests(),
        [gateway_connect(TARGET)],
        "only the session's connection should reach the gateway"
    );
    process.kill().await.unwrap();
}

#[ignore = "needs an elevated process and GATEINTO_TEST_WINDIVERT_DIR"]
#[tokio::test(flavor = "multi_thread")]
async fn tagged_udp_is_contained() {
    let mut harness = Harness::start().await;
    let mut session = harness.open_session().await;

    let reply = session.client.udp(UDP_TARGET, DATAGRAMS).await;
    assert_eq!(reply.field("sent"), DATAGRAMS.to_string(), "{reply}");

    harness
        .wait_for_counters(
            "the datagrams contained",
            Duration::from_secs(25),
            |counters| counters.get("contained_udp") >= u64::from(DATAGRAMS),
        )
        .await;
    let counters = harness.settled_counters().await;
    println!(
        "engine counters after {DATAGRAMS} datagrams: {counters}; contained_other={} \
         contained_ipv6={}",
        counters.get("contained_other"),
        counters.get("contained_ipv6")
    );
    assert_eq!(
        counters.get("contained_udp"),
        u64::from(DATAGRAMS),
        "every datagram sent should be contained, and nothing else: {counters}"
    );
    assert_eq!(
        harness.upstream.accepted(),
        0,
        "no datagram should reach the gateway"
    );
}

#[ignore = "needs an elevated process and GATEINTO_TEST_WINDIVERT_DIR"]
#[tokio::test(flavor = "multi_thread")]
async fn stopping_the_agent_ends_the_engine_and_its_session_and_removes_the_rule() {
    let mut harness = Harness::start().await;
    let session = harness.open_session().await;

    let stop = harness.cli(&["stop"]).await;
    stop.assert_success();
    assert!(
        stop.stdout
            .lines()
            .any(|line| line == "closed 1 terminal session"),
        "{stop}"
    );
    assert!(
        session.client.process.wait(Duration::from_secs(10)).await,
        "the session's shell was still running 10 seconds after the stop"
    );
    let code = session.helper.exited_within(HELPER_EXIT, "the stop").await;
    println!("the transparent engine exited with code {code} after the stop");
    assert_rule_gone("after the stop");
    harness.agent_exit(Duration::from_secs(30)).await;
}

#[ignore = "needs an elevated process and GATEINTO_TEST_WINDIVERT_DIR"]
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_ends_within_its_bound_after_the_agent_ends() {
    let mut harness = Harness::start().await;
    let session = harness.open_session().await;

    let mut agent = harness.agent.take().unwrap();
    agent.kill().unwrap();
    agent.wait().unwrap();
    let ended = Instant::now();
    let exited = session.helper.wait(Duration::from_secs(60)).await;
    let elapsed = ended.elapsed();
    assert!(
        exited,
        "the transparent engine was still running 60 seconds after the agent ended"
    );
    let code = session.helper.exit_code();
    println!(
        "the transparent engine exited with code {code} {:.1} seconds after the agent ended \
         (bound {} seconds)",
        elapsed.as_secs_f64(),
        HELPER_BOUND.as_secs()
    );
    assert!(
        elapsed <= HELPER_BOUND,
        "the transparent engine exited with code {code} {:.1} seconds after the agent ended, \
         beyond the {} seconds of its grace period, shutdown deadline and netsh timeout",
        elapsed.as_secs_f64(),
        HELPER_BOUND.as_secs()
    );
    assert_exit_code(code, "after the agent ended");
    assert!(
        session.client.process.wait(Duration::from_secs(10)).await,
        "the session's shell was still running 10 seconds after the agent ended"
    );
    assert_rule_gone("after the agent ended");
}

#[ignore = "needs an elevated process and GATEINTO_TEST_WINDIVERT_DIR"]
#[tokio::test(flavor = "multi_thread")]
async fn killing_the_engine_closes_its_session_and_the_next_session_starts_a_new_one() {
    let mut harness = Harness::start().await;
    let first = harness.open_session().await;

    first.helper.terminate(1);
    assert!(
        first.helper.wait(Duration::from_secs(10)).await,
        "the transparent engine was still running 10 seconds after it was terminated"
    );
    assert!(
        first.client.process.wait(Duration::from_secs(30)).await,
        "the shell of session {} was still running 30 seconds after the engine was killed",
        first.id
    );
    harness.wait_for_no_sessions(Duration::from_secs(30)).await;
    let reason = harness.stopped_engine(Duration::from_secs(10)).await;
    println!("the agent reports the killed engine as stopped: {reason}");
    let stale = firewall_rule();
    assert_eq!(
        stale.count, 1,
        "a killed engine cannot remove its firewall rule, so it should remain until the next \
         engine replaces it:\n{stale}"
    );

    let mut second = harness.open_session().await;
    second
        .client
        .tcp(TARGET, SMALL, Duration::from_secs(30))
        .await
        .assert_echoed(SMALL);
    assert_eq!(
        harness.upstream.requests(),
        [gateway_connect(TARGET)],
        "the new engine should route the second session"
    );

    harness.cli(&["stop"]).await.assert_success();
    let code = second
        .helper
        .exited_within(HELPER_EXIT, "the stop after the restart")
        .await;
    println!("the second transparent engine exited with code {code} after the stop");
    assert_rule_gone("after the stop that followed the restart");
}

#[ignore = "started by the transparent session tests"]
#[test]
fn client() {
    let Some(base) =
        std::env::args().find_map(|arg| arg.strip_prefix(CLIENT_DIR).map(PathBuf::from))
    else {
        return;
    };
    let dir = base.join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let panicked = dir.join("panic");
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = std::fs::write(&panicked, info.to_string());
        previous(info);
    }));
    let mut next = 0u32;
    let mut idle = Instant::now();
    loop {
        let path = dir.join(format!("{next}.cmd"));
        match std::fs::read_to_string(&path) {
            Ok(command) => {
                let reply = answer(&command);
                let pending = dir.join(format!("{next}.out.tmp"));
                std::fs::write(&pending, reply).unwrap();
                std::fs::rename(&pending, dir.join(format!("{next}.out"))).unwrap();
                next += 1;
                idle = Instant::now();
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if idle.elapsed() > CLIENT_IDLE {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("reading {} failed: {error}", path.display()),
        }
    }
}

fn answer(command: &str) -> String {
    let words: Vec<&str> = command.split_whitespace().collect();
    match words.as_slice() {
        ["tcp", target, len, secs] => tcp_exchange(
            target.parse().unwrap(),
            len.parse().unwrap(),
            Duration::from_secs(secs.parse().unwrap()),
        ),
        ["udp", target, count] => udp_burst(target.parse().unwrap(), count.parse().unwrap()),
        _ => panic!("unknown client command `{command}`"),
    }
}

fn tcp_exchange(target: SocketAddr, len: usize, limit: Duration) -> String {
    let deadline = Instant::now() + limit;
    let stream = match TcpStream::connect_timeout(&target, Duration::from_secs(10)) {
        Ok(stream) => stream,
        Err(error) => {
            return format!(
                "outcome=connect-{:?} received=0 matched=false write=none",
                error.kind()
            );
        }
    };
    let expected = payload(len);
    let (sender, written) = mpsc::channel();
    let mut writer = stream.try_clone().unwrap();
    let data = expected.clone();
    std::thread::spawn(move || {
        let result = writer
            .write_all(&data)
            .and_then(|()| writer.shutdown(Shutdown::Write));
        let _ = sender.send(match result {
            Ok(()) => "done".to_owned(),
            Err(error) => format!("{:?}", error.kind()),
        });
    });
    let mut reader = stream;
    reader
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut buffer = vec![0; 64 * 1024];
    let mut received = 0;
    let mut matched = true;
    let outcome = loop {
        if Instant::now() >= deadline {
            break "deadline".to_owned();
        }
        match reader.read(&mut buffer) {
            Ok(0) => break "eof".to_owned(),
            Ok(n) => {
                let end = received + n;
                matched &= expected.get(received..end) == Some(&buffer[..n]);
                received = end;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => break format!("{:?}", error.kind()),
        }
    };
    let write = written
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| "pending".to_owned());
    let _ = reader.shutdown(Shutdown::Both);
    format!(
        "outcome={outcome} received={received} matched={} write={write}",
        matched && received == len
    )
}

fn udp_burst(target: SocketAddr, count: u32) -> String {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let sent = (0..count)
        .filter(|_| socket.send_to(&[0x5a; 32], target).is_ok())
        .count();
    format!("sent={sent}")
}

fn client_args(dir: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["--exact", CLIENT, "--ignored", "--test-threads=1"]
        .into_iter()
        .map(OsString::from)
        .collect();
    let mut dir_arg = OsString::from(CLIENT_DIR);
    dir_arg.push(dir);
    args.push(dir_arg);
    args
}

fn base() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("transparent-windows-{}", std::process::id()))
}

fn installed() -> &'static Path {
    static INSTALLED: OnceLock<PathBuf> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let source = std::env::var_os(WINDIVERT_DIR).unwrap_or_else(|| {
            panic!(
                "{WINDIVERT_DIR} is not set; fetch the pinned WinDivert files with \
                 `.github/scripts/fetch-windivert.ps1 -Arch {WINDIVERT_ARCH} -Output <dir>` and set \
                 it to that directory"
            )
        });
        let engine = base().join("engine");
        std::fs::create_dir_all(&engine).unwrap();
        let entries = std::fs::read_dir(&source).unwrap_or_else(|error| {
            panic!("reading the {WINDIVERT_DIR} directory failed: {error}")
        });
        for entry in entries {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                std::fs::copy(entry.path(), engine.join(entry.file_name())).unwrap();
            }
        }
        let executable = engine.join("gateinto.exe");
        std::fs::copy(env!("CARGO_BIN_EXE_gateinto"), &executable).unwrap();
        executable
    })
}

fn literal(text: &str) -> String {
    assert!(
        !text.contains(['\'', '\n']),
        "{text} cannot be written as a TOML literal string"
    );
    format!("'{text}'")
}

fn joined(counters: &[Counters]) -> String {
    let shown: Vec<String> = counters.iter().map(ToString::to_string).collect();
    shown.join("; ")
}

fn local_ip() -> IpAddr {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    socket.connect(UDP_TARGET).unwrap();
    let ip = socket.local_addr().unwrap().ip();
    assert!(
        !ip.is_loopback() && !ip.is_unspecified(),
        "this host has no address on its route to the documentation network"
    );
    ip
}

fn direct_dial(target: SocketAddr) -> String {
    let mut stream = match TcpStream::connect_timeout(&target, Duration::from_secs(5)) {
        Ok(stream) => stream,
        Err(error) => return format!("connect-{:?}", error.kind()),
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let _ = stream.write_all(b"GET / HTTP/1.1\r\nHost: listener\r\n\r\n");
    let mut buffer = [0; 256];
    match stream.read(&mut buffer) {
        Ok(0) => "eof".to_owned(),
        Ok(n) => format!("data-{n}"),
        Err(error) => format!("{:?}", error.kind()),
    }
}

fn assert_exit_code(code: u32, context: &str) {
    assert!(
        code == u32::from(EXIT_NORMAL) || code == u32::from(EXIT_ENGINE_FAILED),
        "the transparent engine exited with code {code} {context}, expected {EXIT_NORMAL} after \
         a woken receive or {EXIT_ENGINE_FAILED} after the shutdown watchdog"
    );
}

struct Harness {
    dir: PathBuf,
    clients: PathBuf,
    env: Vec<(&'static str, OsString)>,
    endpoint: Endpoint,
    agent: Option<std::process::Child>,
    agent_pid: u32,
    helpers: Vec<Watched>,
    preexisting: Vec<Watched>,
    seen: BTreeSet<u32>,
    upstream: UpstreamProxy,
    _serial: tokio::sync::MutexGuard<'static, ()>,
}

struct Session {
    id: u64,
    port: u16,
    helper: Watched,
    client: Client,
}

impl Harness {
    async fn start() -> Self {
        let serial = SERIAL.lock().await;
        assert!(
            elevated(),
            "the transparent session tests need an elevated process: they terminate the \
             elevated engine and check that netsh can no longer delete its firewall rule"
        );
        let n = HARNESS.fetch_add(1, Ordering::Relaxed);
        let dir = base().join(n.to_string());
        let _ = std::fs::remove_dir_all(&dir);
        let clients = dir.join("clients");
        std::fs::create_dir_all(&clients).unwrap();
        println!(
            "the test process is {}in a job",
            if in_job() { "" } else { "not " }
        );

        let ca = TestCa::new();
        let echo = echo_server().await;
        let upstream =
            UpstreamProxy::start(ca.server_config(PROXY_NAME), Behavior::TunnelTo(echo, b"")).await;
        std::fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
        let args: Vec<String> = client_args(&clients)
            .iter()
            .map(|arg| literal(&arg.to_string_lossy()))
            .collect();
        let config = dir.join("gateinto.toml");
        std::fs::write(
            &config,
            format!(
                "[gateways.main]\nhost = \"127.0.0.1\"\nport = {}\nserver_name = \"{PROXY_NAME}\"\n\
                 ca_file = \"ca.pem\"\nclient_certificate = \"off\"\n\
                 [terminal]\nshell = {}\nargs = [{}]\n",
                upstream.addr.port(),
                literal(&std::env::current_exe().unwrap().to_string_lossy()),
                args.join(", ")
            ),
        )
        .unwrap();

        let env = vec![
            (
                "GATEINTO_INSTANCE",
                OsString::from(format!("t{}-{n}", std::process::id())),
            ),
            ("LOCALAPPDATA", dir.join("local").into()),
            ("APPDATA", dir.join("roaming").into()),
            (
                "RUST_LOG",
                OsString::from("info,gateinto::transparent=debug"),
            ),
        ];
        let lookup = {
            let env = env.clone();
            move |name: &str| {
                env.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| value.clone())
            }
        };
        let endpoint = Endpoint::from_env_with(lookup, &ipc::user_sid().unwrap()).unwrap();
        // The open handles keep these PIDs from being reused by the new engine.
        let preexisting: Vec<Watched> = engines(&std::fs::canonicalize(installed()).unwrap())
            .unwrap()
            .into_iter()
            .map(|(process, _)| process)
            .collect();
        if !preexisting.is_empty() {
            println!(
                "{} transparent engine processes were running before the agent started",
                preexisting.len()
            );
        }
        let agent = std::process::Command::new(installed())
            .arg("agent")
            .arg("--config")
            .arg(&config)
            .envs(env.iter().cloned())
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(dir.join("agent.out")).unwrap())
            .stderr(std::fs::File::create(dir.join("agent.err")).unwrap())
            .spawn()
            .unwrap();
        let mut harness = Self {
            dir,
            clients,
            env,
            endpoint,
            agent_pid: agent.id(),
            agent: Some(agent),
            helpers: Vec::new(),
            preexisting,
            seen: BTreeSet::new(),
            upstream,
            _serial: serial,
        };
        harness.wait_until_ready().await;
        harness
    }

    async fn wait_until_ready(&mut self) {
        let started = Instant::now();
        loop {
            let listed =
                ipc::send_with_timeout(&self.endpoint, &Request::List, Duration::from_secs(5))
                    .await;
            if let Ok(Response::Ok(_)) = listed {
                return;
            }
            let agent = self.agent.as_mut().expect("the agent is running");
            if let Some(status) = agent.try_wait().unwrap() {
                panic!(
                    "the agent exited with {status} before it accepted requests:\n{}",
                    self.agent_log()
                );
            }
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "the agent did not accept requests within 30 seconds"
            );
            tokio::time::sleep(POLL).await;
        }
    }

    async fn open_session(&mut self) -> Session {
        let opened = self
            .cli(&[
                "session",
                "terminal",
                "--agent",
                "--gateway",
                "main",
                "--route",
                "gateway",
                "--transparent",
            ])
            .await;
        opened.assert_success();
        let lines: Vec<&str> = opened.stdout.lines().collect();
        assert!(
            lines.contains(&"mode: transparent") && lines.contains(&"route: gateway"),
            "{opened}"
        );
        let id: u64 = lines
            .iter()
            .find_map(|line| line.strip_prefix("session: "))
            .and_then(|id| id.parse().ok())
            .unwrap_or_else(|| panic!("the answer names no session: {opened}"));
        let sessions = self.sessions().await;
        assert!(
            sessions
                .iter()
                .any(|session| session.id == id && session.transparent),
            "session {id} is not listed as transparent: {sessions:?}"
        );
        assert_eq!(self.engine().await, TransparentEngine::Running);
        let helper = self.find_helper().await;
        let port = self.listener_port().await;
        let rule = firewall_rule();
        assert_eq!(rule.count, 1, "expected one firewall rule:\n{rule}");
        assert!(
            rule.lists_port(port),
            "the firewall rule does not name the listener port {port}:\n{rule}"
        );
        let client = Client::started(&self.clients, &mut self.seen).await;
        Session {
            id,
            port,
            helper,
            client,
        }
    }

    async fn find_helper(&mut self) -> Watched {
        let image = std::fs::canonicalize(installed()).unwrap();
        let started = Instant::now();
        loop {
            let found: Vec<(Watched, u32)> = engines(&image)
                .unwrap()
                .into_iter()
                .filter(|(process, _)| {
                    process.pid != self.agent_pid
                        && !self
                            .helpers
                            .iter()
                            .chain(&self.preexisting)
                            .any(|known| known.pid == process.pid)
                })
                .collect();
            if let [(helper, parent)] = found.as_slice() {
                println!(
                    "the transparent engine runs as process {}, {}",
                    helper.pid,
                    if *parent == self.agent_pid {
                        "a child of the agent"
                    } else {
                        "not a child of the agent"
                    }
                );
                self.helpers.push(helper.clone());
                return helper.clone();
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "expected one new transparent engine process, found {}",
                found.len()
            );
            tokio::time::sleep(POLL).await;
        }
    }

    async fn listener_port(&self) -> u16 {
        let started = Instant::now();
        loop {
            let ports = listening_ports(self.agent_pid);
            if let [port] = ports.as_slice() {
                return *port;
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "expected the agent to listen on one port on every address, found {ports:?}"
            );
            tokio::time::sleep(POLL).await;
        }
    }

    async fn cli(&self, args: &[&str]) -> Cli {
        let shown = format!("gateinto {}", args.join(" "));
        let output = tokio::time::timeout(
            CLI_LIMIT,
            tokio::process::Command::new(env!("CARGO_BIN_EXE_gateinto"))
                .args(args)
                .envs(self.env.iter().cloned())
                .stdin(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap_or_else(|_| {
            panic!(
                "`{shown}` did not finish within {} seconds",
                CLI_LIMIT.as_secs()
            )
        })
        .unwrap();
        Cli {
            shown,
            status: output.status,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    async fn request(&self, request: &Request) -> Response {
        ipc::send(&self.endpoint, request)
            .await
            .unwrap_or_else(|error| panic!("{request:?} failed: {error}"))
    }

    async fn engine(&self) -> TransparentEngine {
        ipc::transparent_status(self.request(&Request::Transparent).await)
            .unwrap()
            .engine
    }

    async fn sessions(&self) -> Vec<SessionInfo> {
        match self.request(&Request::List).await {
            Response::Ok(lines) => SessionInfo::parse_list(&lines).unwrap(),
            Response::Error(error) => panic!("listing the sessions failed: {error}"),
        }
    }

    async fn wait_for_no_sessions(&self, limit: Duration) {
        let started = Instant::now();
        loop {
            let sessions = self.sessions().await;
            if sessions.is_empty() {
                return;
            }
            assert!(
                started.elapsed() < limit,
                "sessions were still listed {} seconds after the engine was killed: \
                 {sessions:?}",
                limit.as_secs()
            );
            tokio::time::sleep(POLL).await;
        }
    }

    async fn stopped_engine(&self, limit: Duration) -> String {
        let started = Instant::now();
        loop {
            let engine = self.engine().await;
            if let TransparentEngine::Stopped(Some(reason)) = engine {
                return reason;
            }
            assert!(
                started.elapsed() < limit,
                "the agent did not report the killed engine as stopped with a reason within {} \
                 seconds: {engine}",
                limit.as_secs()
            );
            tokio::time::sleep(POLL).await;
        }
    }

    async fn agent_exit(&mut self, limit: Duration) -> ExitStatus {
        let started = Instant::now();
        loop {
            let agent = self.agent.as_mut().expect("the agent was not taken");
            if let Some(status) = agent.try_wait().unwrap() {
                return status;
            }
            assert!(
                started.elapsed() < limit,
                "the agent did not exit within {} seconds",
                limit.as_secs()
            );
            tokio::time::sleep(POLL).await;
        }
    }

    fn agent_log(&self) -> String {
        String::from_utf8_lossy(&std::fs::read(self.dir.join("agent.err")).unwrap_or_default())
            .into_owned()
    }

    fn counter_lines(&self) -> Vec<Counters> {
        self.agent_log()
            .lines()
            .filter(|line| line.contains(COUNTERS))
            .map(|line| {
                Counters(
                    line.split_whitespace()
                        .filter_map(|field| field.split_once('='))
                        .filter_map(|(name, value)| Some((name.to_owned(), value.parse().ok()?)))
                        .collect(),
                )
            })
            .collect()
    }

    fn refusals(&self, kind: &str) -> usize {
        self.agent_log()
            .lines()
            .filter(|line| line.contains(REFUSED))
            .filter(|line| {
                line.split_whitespace()
                    .filter_map(|field| field.strip_prefix("denial="))
                    .any(|denial| denial.trim_matches('"') == kind)
            })
            .count()
    }

    async fn wait_for_counters(
        &self,
        what: &str,
        limit: Duration,
        done: impl Fn(&Counters) -> bool,
    ) -> Counters {
        let started = Instant::now();
        loop {
            if let Some(last) = self.counter_lines().pop()
                && done(&last)
            {
                return last;
            }
            assert!(
                started.elapsed() < limit,
                "the engine counters did not show {what} within {} seconds; last report: {}",
                limit.as_secs(),
                self.counter_lines()
                    .last()
                    .map_or_else(|| "none".to_owned(), ToString::to_string)
            );
            tokio::time::sleep(POLL).await;
        }
    }

    async fn settled_counters(&self) -> Counters {
        let quiet = REPORT_INTERVAL + Duration::from_secs(2);
        let limit = Duration::from_secs(60);
        let started = Instant::now();
        let mut count = self.counter_lines().len();
        let mut since = Instant::now();
        loop {
            let lines = self.counter_lines();
            if lines.len() != count {
                count = lines.len();
                since = Instant::now();
            }
            if let Some(last) = lines.last()
                && since.elapsed() >= quiet
            {
                return last.clone();
            }
            assert!(
                started.elapsed() < limit,
                "the engine counters did not settle within {} seconds: {}",
                limit.as_secs(),
                joined(&lines)
            );
            tokio::time::sleep(POLL).await;
        }
    }

    async fn wait_for_refusals(&self, kind: &str, at_least: usize, limit: Duration) {
        let started = Instant::now();
        loop {
            let refused = self.refusals(kind);
            if refused >= at_least {
                return;
            }
            assert!(
                started.elapsed() < limit,
                "the agent logged {refused} {kind} refusals within {} seconds, expected at least \
                 {at_least}",
                limit.as_secs()
            );
            tokio::time::sleep(POLL).await;
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::process::Command::new(env!("CARGO_BIN_EXE_gateinto"))
            .arg("stop")
            .envs(self.env.iter().cloned())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Some(mut agent) = self.agent.take() {
            let started = Instant::now();
            while matches!(agent.try_wait(), Ok(None)) && started.elapsed() < HELPER_EXIT {
                std::thread::sleep(POLL);
            }
            if matches!(agent.try_wait(), Ok(None)) {
                println!("the agent did not exit after the stop; killing it");
                let _ = agent.kill();
                let _ = agent.wait();
            }
        }
        let mut swept = self.helpers.clone();
        match std::fs::canonicalize(installed()).and_then(|image| engines(&image)) {
            Ok(running) => {
                for (process, _) in running {
                    if !swept.iter().any(|known| known.pid == process.pid) {
                        println!(
                            "the transparent engine process {} was not recorded by this test",
                            process.pid
                        );
                        swept.push(process);
                    }
                }
            }
            Err(error) => println!("listing the transparent engine processes failed: {error}"),
        }
        for helper in &swept {
            if !helper.wait_blocking(HELPER_EXIT) {
                println!(
                    "the transparent engine process {} was still running; terminating it",
                    helper.pid
                );
                helper.kill(1);
                helper.wait_blocking(Duration::from_secs(10));
            }
            match helper.try_exit_code() {
                Some(code) => println!(
                    "the transparent engine process {} exited with code {code}",
                    helper.pid
                ),
                None => println!(
                    "the transparent engine process {} is still running",
                    helper.pid
                ),
            }
        }
        if let Some(last) = self.counter_lines().last() {
            println!("last engine counters: {last}");
        }
        if std::thread::panicking() {
            println!("agent log:\n{}", self.agent_log());
        }
    }
}

#[derive(Clone)]
struct Counters(BTreeMap<String, u64>);

impl Counters {
    fn get(&self, name: &str) -> u64 {
        *self
            .0
            .get(name)
            .unwrap_or_else(|| panic!("the engine counters have no {name}: {self}"))
    }
}

impl fmt::Display for Counters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown: Vec<String> = self
            .0
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        f.write_str(&shown.join(" "))
    }
}

struct Cli {
    shown: String,
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

impl Cli {
    fn assert_success(&self) {
        assert!(self.status.success(), "{self}");
    }
}

impl fmt::Display for Cli {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "`{}` exited with {}\nstdout:\n{}\nstderr:\n{}",
            self.shown, self.status, self.stdout, self.stderr
        )
    }
}

struct Client {
    dir: PathBuf,
    process: Watched,
    next: u32,
}

impl Client {
    async fn started(base: &Path, seen: &mut BTreeSet<u32>) -> Self {
        let started = Instant::now();
        loop {
            let new: Vec<u32> = std::fs::read_dir(base)
                .unwrap()
                .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
                .filter(|pid| !seen.contains(pid))
                .collect();
            match new.as_slice() {
                [] => {}
                [pid] => {
                    seen.insert(*pid);
                    let process = Watched::open(*pid)
                        .unwrap_or_else(|| panic!("the client process {pid} cannot be opened"));
                    return Self {
                        dir: base.join(pid.to_string()),
                        process,
                        next: 0,
                    };
                }
                more => panic!("expected one new client, found {}", more.len()),
            }
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "no client started within 30 seconds"
            );
            tokio::time::sleep(POLL).await;
        }
    }

    async fn tcp(&mut self, target: &str, len: usize, limit: Duration) -> Reply {
        self.ask(
            &format!("tcp {target} {len} {}", limit.as_secs()),
            limit + Duration::from_secs(20),
        )
        .await
    }

    async fn udp(&mut self, target: &str, count: u32) -> Reply {
        self.ask(&format!("udp {target} {count}"), Duration::from_secs(30))
            .await
    }

    async fn ask(&mut self, command: &str, limit: Duration) -> Reply {
        let n = self.next;
        self.next += 1;
        let pending = self.dir.join(format!("{n}.cmd.tmp"));
        std::fs::write(&pending, command).unwrap();
        std::fs::rename(&pending, self.dir.join(format!("{n}.cmd"))).unwrap();
        let out = self.dir.join(format!("{n}.out"));
        let started = Instant::now();
        loop {
            if let Ok(text) = std::fs::read_to_string(&out) {
                return Reply::parse(command, &text);
            }
            if self.process.exited() {
                if let Ok(text) = std::fs::read_to_string(&out) {
                    return Reply::parse(command, &text);
                }
                panic!(
                    "the client exited with code {} before answering `{command}`; its panic: {}",
                    self.process.exit_code(),
                    std::fs::read_to_string(self.dir.join("panic"))
                        .unwrap_or_else(|_| "none".to_owned())
                );
            }
            assert!(
                started.elapsed() < limit,
                "the client did not answer `{command}` within {} seconds",
                limit.as_secs()
            );
            tokio::time::sleep(POLL).await;
        }
    }
}

struct Reply {
    command: String,
    fields: BTreeMap<String, String>,
}

impl Reply {
    fn parse(command: &str, text: &str) -> Self {
        Self {
            command: command.to_owned(),
            fields: text
                .split_whitespace()
                .filter_map(|field| field.split_once('='))
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
        }
    }

    fn field(&self, name: &str) -> &str {
        self.fields
            .get(name)
            .unwrap_or_else(|| panic!("{self} has no {name}"))
    }

    fn assert_echoed(&self, len: usize) {
        assert!(
            self.field("outcome") == "eof"
                && self.field("received") == len.to_string()
                && self.field("matched") == "true"
                && self.field("write") == "done",
            "expected the {len} bytes sent to come back before the end of the stream: {self}"
        );
    }
}

impl fmt::Display for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown: Vec<String> = self
            .fields
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        write!(f, "`{}` answered {}", self.command, shown.join(" "))
    }
}

#[derive(Clone)]
struct Watched {
    pid: u32,
    handle: Arc<OwnedHandle>,
}

impl Watched {
    fn open(pid: u32) -> Option<Self> {
        let rights = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        [rights | PROCESS_TERMINATE, rights]
            .into_iter()
            .find_map(|access| {
                let handle = unsafe { OpenProcess(access, 0, pid) };
                (!handle.is_null()).then(|| Self {
                    pid,
                    handle: Arc::new(unsafe { OwnedHandle::from_raw_handle(handle) }),
                })
            })
    }

    fn image(&self) -> Option<PathBuf> {
        let mut buffer = vec![0u16; 32768];
        let mut size = u32::try_from(buffer.len()).unwrap();
        let queried = unsafe {
            QueryFullProcessImageNameW(
                self.handle.as_raw_handle(),
                PROCESS_NAME_WIN32,
                buffer.as_mut_ptr(),
                &mut size,
            )
        };
        (queried != 0).then(|| PathBuf::from(OsString::from_wide(&buffer[..size as usize])))
    }

    fn wait_blocking(&self, limit: Duration) -> bool {
        let millis = u32::try_from(limit.as_millis())
            .unwrap_or(u32::MAX)
            .min(INFINITE - 1);
        match unsafe { WaitForSingleObject(self.handle.as_raw_handle(), millis) } {
            WAIT_OBJECT_0 => true,
            WAIT_TIMEOUT => false,
            other => panic!(
                "waiting for process {} returned {other}: {}",
                self.pid,
                io::Error::last_os_error()
            ),
        }
    }

    async fn wait(&self, limit: Duration) -> bool {
        let process = self.clone();
        tokio::task::spawn_blocking(move || process.wait_blocking(limit))
            .await
            .unwrap()
    }

    async fn exited_within(&self, limit: Duration, after: &str) -> u32 {
        assert!(
            self.wait(limit).await,
            "the transparent engine was still running {} seconds after {after}",
            limit.as_secs()
        );
        let code = self.exit_code();
        assert_exit_code(code, &format!("after {after}"));
        code
    }

    fn exited(&self) -> bool {
        self.wait_blocking(Duration::ZERO)
    }

    fn try_exit_code(&self) -> Option<u32> {
        let mut code = 0;
        let read = unsafe { GetExitCodeProcess(self.handle.as_raw_handle(), &mut code) };
        (read != 0 && self.exited()).then_some(code)
    }

    fn exit_code(&self) -> u32 {
        assert!(self.exited(), "process {} has not exited", self.pid);
        self.try_exit_code().unwrap_or_else(|| {
            panic!(
                "reading the exit code of process {} failed: {}",
                self.pid,
                io::Error::last_os_error()
            )
        })
    }

    fn kill(&self, code: u32) -> bool {
        unsafe { TerminateProcess(self.handle.as_raw_handle(), code) != 0 }
    }

    fn terminate(&self, code: u32) {
        assert!(
            self.kill(code),
            "terminating process {} failed: {}",
            self.pid,
            io::Error::last_os_error()
        );
    }
}

struct Listed {
    pid: u32,
    parent: u32,
    name: String,
}

fn engines(image: &Path) -> io::Result<Vec<(Watched, u32)>> {
    Ok(processes()?
        .into_iter()
        .filter(|listed| listed.name.eq_ignore_ascii_case("gateinto.exe"))
        .filter_map(|listed| {
            let process = Watched::open(listed.pid)?;
            let same = process
                .image()
                .and_then(|path| std::fs::canonicalize(path).ok())
                .is_some_and(|path| path == image);
            (same && !process.exited()).then_some((process, listed.parent))
        })
        .collect())
}

fn processes() -> io::Result<Vec<Listed>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap(),
        ..PROCESSENTRY32W::default()
    };
    let mut listed = Vec::new();
    let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } != 0;
    while more {
        let end = entry
            .szExeFile
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(entry.szExeFile.len());
        listed.push(Listed {
            pid: entry.th32ProcessID,
            parent: entry.th32ParentProcessID,
            name: String::from_utf16_lossy(&entry.szExeFile[..end]),
        });
        more = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } != 0;
    }
    Ok(listed)
}

fn listening_ports(pid: u32) -> Vec<u16> {
    let mut buffer = vec![0u64; 512];
    for _ in 0..8 {
        let mut size = u32::try_from(buffer.len() * size_of::<u64>()).unwrap();
        let result = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        match result {
            NO_ERROR => {
                return listener_rows(&buffer, size as usize)
                    .into_iter()
                    .filter(|row| row.dwOwningPid == pid && row.dwLocalAddr == 0)
                    .map(|row| u16::from_be(row.dwLocalPort as u16))
                    .collect();
            }
            ERROR_INSUFFICIENT_BUFFER => {
                buffer.resize((size as usize).div_ceil(size_of::<u64>()), 0);
            }
            error => panic!(
                "reading the TCP listener table failed: {}",
                io::Error::from_raw_os_error(error as i32)
            ),
        }
    }
    panic!("the TCP listener table kept growing");
}

fn listener_rows(buffer: &[u64], size: usize) -> Vec<MIB_TCPROW_OWNER_PID> {
    let bytes =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), size_of_val(buffer)) };
    let bytes = &bytes[..size.min(bytes.len())];
    let count = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize;
    let first = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let stride = size_of::<MIB_TCPROW_OWNER_PID>();
    (0..count)
        .map(|index| first + index * stride)
        .map(|at| {
            let row = bytes
                .get(at..at + stride)
                .expect("the TCP listener table holds every row it counts");
            unsafe { std::ptr::read_unaligned(row.as_ptr().cast::<MIB_TCPROW_OWNER_PID>()) }
        })
        .collect()
}

fn elevated() -> bool {
    let mut token = std::ptr::null_mut();
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    assert_ne!(
        opened,
        0,
        "opening the test process token failed: {}",
        io::Error::last_os_error()
    );
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0;
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap(),
            &mut len,
        )
    };
    assert_ne!(
        read,
        0,
        "reading the elevation of the test process failed: {}",
        io::Error::last_os_error()
    );
    elevation.TokenIsElevated != 0
}

fn in_job() -> bool {
    let mut inside = 0;
    let checked = unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut inside) };
    assert_ne!(
        checked,
        0,
        "checking whether the test process is in a job failed: {}",
        io::Error::last_os_error()
    );
    inside != 0
}

struct Rule {
    count: usize,
    shown: String,
}

impl Rule {
    fn lists_port(&self, port: u16) -> bool {
        self.shown
            .lines()
            .filter_map(|line| line.split_once(':'))
            .any(|(name, value)| name.trim() == "LocalPort" && value.trim() == port.to_string())
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.shown)
    }
}

fn netsh(args: &str) -> std::process::Output {
    let root = std::env::var_os("SystemRoot").expect("SystemRoot is set");
    std::process::Command::new(Path::new(&root).join("System32").join("netsh.exe"))
        .raw_arg(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn firewall_profile() -> String {
    let output = netsh("advfirewall show currentprofile");
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn offload() -> String {
    let root = std::env::var_os("SystemRoot").expect("SystemRoot is set");
    let shell = Path::new(&root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    match std::process::Command::new(shell)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetAdapterLso | Format-Table -AutoSize Name, V1IPv4Enabled, IPv4Enabled",
        ])
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
        Err(error) => format!("Get-NetAdapterLso could not be started: {error}"),
    }
}

fn firewall_rule() -> Rule {
    let output = netsh(&format!("advfirewall firewall show rule name={RULE_NAME}"));
    let shown = String::from_utf8_lossy(&output.stdout).into_owned();
    let count = shown
        .lines()
        .filter(|line| line.trim_end().ends_with(RULE_NAME))
        .count();
    assert_eq!(
        output.status.success(),
        count > 0,
        "netsh exited with {} but listed {count} rules named {RULE_NAME}:\n{shown}",
        output.status
    );
    Rule { count, shown }
}

fn assert_rule_gone(context: &str) {
    let rule = firewall_rule();
    assert_eq!(
        rule.count, 0,
        "the firewall rule {RULE_NAME} remained {context}:\n{rule}"
    );
    let deleted = netsh(firewall::delete_rule().as_str());
    assert!(
        !deleted.status.success(),
        "netsh deleted a firewall rule named {RULE_NAME} {context}, so one remained"
    );
}
