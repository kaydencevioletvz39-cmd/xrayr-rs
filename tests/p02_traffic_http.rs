//! P0-2 slice 1: traffic report POSTs must be single-attempt. The generic `Http::send`
//! retry helper used by every other panel request must keep its existing 4-attempt behaviour.
//! Loopback TCP only; no real panel is contacted.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use xrayr::api::{build_api, Http, UserTraffic};
use xrayr::config::ApiConfig;

#[derive(Clone, Copy)]
enum ServerMode {
    CloseImmediately,
    HangUntilClientTimeout,
}

async fn counting_server(mode: ServerMode) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let count_task = count.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            count_task.fetch_add(1, Ordering::SeqCst);
            match mode {
                ServerMode::CloseImmediately => drop(stream),
                ServerMode::HangUntilClientTimeout => {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(15)).await;
                        drop(stream);
                    });
                }
            }
        }
    });
    (addr, count)
}

fn cfg_for(addr: SocketAddr) -> ApiConfig {
    ApiConfig {
        api_host: format!("http://{}", addr),
        node_id: 41,
        key: "k".to_string(),
        node_type: "V2ray".to_string(),
        timeout: 1,
        ..Default::default()
    }
}

fn sample_traffic() -> Vec<UserTraffic> {
    vec![UserTraffic {
        uid: 1,
        email: "u@example.test".to_string(),
        upload: 10,
        download: 20,
    }]
}

// Seven distinct Rust clients; the V2Board client is also registered under its NewV2board/Xboard aliases.
const CLIENTS: [&str; 9] = [
    "SSpanel",
    "V2board",
    "NewV2board",
    "Xboard",
    "PMpanel",
    "Proxypanel",
    "V2RaySocks",
    "GoV2Panel",
    "BunPanel",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_user_traffic_is_single_attempt_when_server_closes() {
    for panel in CLIENTS {
        let (addr, count) = counting_server(ServerMode::CloseImmediately).await;
        let api = build_api(panel, cfg_for(addr)).expect("supported panel");
        let result = api.report_user_traffic(&sample_traffic()).await;
        assert!(result.is_err(), "{panel}: closed connection must be reported as failure");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(count.load(Ordering::SeqCst), 1, "{panel}: report POST was retried by the transport layer");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_user_traffic_is_single_attempt_on_timeout() {
    for panel in CLIENTS {
        let (addr, count) = counting_server(ServerMode::HangUntilClientTimeout).await;
        let api = build_api(panel, cfg_for(addr)).expect("supported panel");
        let started = std::time::Instant::now();
        let result = api.report_user_traffic(&sample_traffic()).await;
        assert!(result.is_err(), "{panel}: timeout must be reported as failure");
        assert!(started.elapsed() >= Duration::from_millis(850), "{panel}: expected a real timeout, got {:?}", started.elapsed());
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(count.load(Ordering::SeqCst), 1, "{panel}: report POST was retried after timeout");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generic_http_send_keeps_its_four_attempt_retry() {
    let (addr, count) = counting_server(ServerMode::CloseImmediately).await;
    let http = Http::new(1);
    let req = http.client.get(format!("http://{}/generic-retrying-request", addr));
    let result = http.send(req).await;
    assert!(result.is_err(), "generic send should exhaust retries and fail");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(count.load(Ordering::SeqCst), 4, "generic Http::send must keep its existing 4 attempts");
}
