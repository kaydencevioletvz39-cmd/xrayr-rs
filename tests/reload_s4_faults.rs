#![cfg(feature = "test-utils")]
//! S4 deterministic clock/OS-probe/classifier checks. Controlled RPC double is explicitly a
//! separate fixture and never enters the official-only S4Transaction.
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use xrayr::reload::s4::*;

#[tokio::test]
async fn manual_clock_live_window_199_not_met_200_met_without_wall_sleep() {
    let clock = Arc::new(ManualClock::new());
    let waiter = { let c = clock.clone(); tokio::spawn(async move { c.sleep(Duration::from_millis(200)).await; c.now() }) };
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(!waiter.is_finished(), "0ms must not satisfy 200ms live window");
    clock.advance(Duration::from_millis(199));
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(!waiter.is_finished(), "199ms must remain Stabilizing/not live-confirmed");
    clock.advance(Duration::from_millis(1));
    let at = tokio::time::timeout(Duration::from_millis(500), waiter).await.expect("ManualClock wakes exact boundary").unwrap();
    assert_eq!(at, Duration::from_millis(200));
    assert_eq!(clock.now(), Duration::from_millis(200));
}

#[tokio::test]
async fn manual_clock_independent_deadlines_and_zero_sleep() {
    let clock = ManualClock::new();
    clock.advance(Duration::from_millis(50));
    assert_eq!(clock.now(), Duration::from_millis(50));
    tokio::time::timeout(Duration::from_millis(100), clock.sleep(Duration::ZERO)).await.expect("zero sleep completes");
    let c = clock;
    let not_yet = tokio::time::timeout(Duration::from_millis(15), c.sleep(Duration::from_secs(5))).await;
    assert!(not_yet.is_err(), "T_ready/T_exit/T_cleanup style longer deadline cannot elapse on real wall sleep");
}

#[test]
fn real_windows_netstat_reports_current_pid_owner_and_release() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let pid = std::process::id();
    let views = managed_port_views(&[port]).unwrap();
    assert_eq!(views.len(), 1);
    assert!(views[0].tcp_pids.contains(&pid), "real OS ownership reports this test process pid={pid}: {views:?}");
    assert!(ownership_ready(pid, &[port]).unwrap());
    assert!(!all_ports_released(&[port]).unwrap());
    drop(l);
    let mut released = false;
    for _ in 0..100 {
        if all_ports_released(&[port]).unwrap() {
            released = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(released, "after listener close real OS shows TCP/UDP owners empty");
    assert!(!ownership_ready(pid, &[port]).unwrap());
}

#[tokio::test]
async fn explicitly_labelled_bad_rpc_double_is_not_version_valid_official_never_used() {
    // Not a gRPC server and not an official Xray: only proves the classifier rejects a plain HTTP
    // error/permission-style reply instead of using legacy is_ready's broad "any non-transport
    // error means ready" behavior. Official E2E separately exercises the positive path.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        let _ = s.shutdown().await;
    });
    let valid = version_rpc_valid(port, Duration::from_millis(350)).await;
    let _ = server.await;
    assert!(!valid, "controlled bad RPC double must be classified not-ready");
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    assert!(!version_rpc_valid(dead_port, Duration::from_millis(150)).await, "closed API port is not ready");
}
