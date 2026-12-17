//! User-sync reconciliation tests: a scripted gRPC kernel mock plus a fake
//! panel API drive the real `Controller` desired/applied/pending state machine.

use async_trait::async_trait;
use bytes::Bytes;
use h2::server;
use prost::Message;
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use xrayr::api::{
    Api, ApiResult, ClientInfo, DetectResult, NodeInfo, NodeStatus, OnlineUser, UserInfo, UserSyncHealth, UserTraffic,
};
use xrayr::config::{ApiConfig, ControllerConfig};
use xrayr::service::controller::Controller;
use xrayr::service::user_sync::PendingAction;
use xrayr::xray::grpc::XrayClient;
use xrayr::xray::proto::*;

// ---------------------------------------------------------------------------
// Scripted kernel mock
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Reply {
    Ok,
    Err(u32, String),
}

#[derive(Default)]
struct KernelState {
    live: HashSet<String>,
    calls: Vec<String>,
    add_script: VecDeque<Reply>,
    remove_script: VecDeque<Reply>,
    stat_script: VecDeque<Reply>,
}

fn user(uid: i64, email: &str, passwd: &str) -> UserInfo {
    UserInfo {
        uid,
        email: email.into(),
        uuid: format!("uuid-{uid}"),
        passwd: passwd.into(),
        ..Default::default()
    }
}

fn percent_encode(message: &str) -> String {
    let mut out = String::new();
    for b in message.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn grpc_frame<M: Message>(msg: &M) -> Vec<u8> {
    let data = msg.encode_to_vec();
    let mut out = Vec::with_capacity(data.len() + 5);
    out.push(0);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&data);
    out
}

async fn start_kernel() -> (u16, Arc<Mutex<KernelState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state: Arc<Mutex<KernelState>> = Arc::new(Mutex::new(KernelState::default()));
    let state_clone = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let state = state_clone.clone();
            tokio::spawn(async move {
                let Ok(mut conn) = server::handshake(stream).await else { return };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let state = state.clone();
                    tokio::spawn(async move {
                        let path = req.uri().path().to_string();
                        let mut body = req.into_body();
                        let mut buf: Vec<u8> = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            buf.extend_from_slice(&chunk);
                            let _ = body.flow_control().release_capacity(chunk.len());
                        }
                        let payload: &[u8] = if buf.len() >= 5 { &buf[5..] } else { &[] };
                        let mut reply = Reply::Ok;
                        let mut response_bytes: Vec<u8> = Vec::new();
                        match path.as_str() {
                            "/xray.app.proxyman.command.HandlerService/AlterInbound" => {
                                let req = AlterInboundRequest::decode(payload).unwrap();
                                let op = req.operation.unwrap();
                                let mut st = state.lock().unwrap();
                                if op.r#type == TYPE_ADD_USER {
                                    let add = AddUserOperation::decode(op.value.as_slice()).unwrap();
                                    let u = add.user.unwrap();
                                    st.calls.push(format!("add:{}", u.email));
                                    let scripted = st.add_script.pop_front();
                                    match scripted {
                                        Some(Reply::Err(code, msg)) => reply = Reply::Err(code, msg),
                                        _ => {
                                            st.live.insert(u.email.clone());
                                        }
                                    }
                                } else if op.r#type == TYPE_REMOVE_USER {
                                    let rm = RemoveUserOperation::decode(op.value.as_slice()).unwrap();
                                    st.calls.push(format!("remove:{}", rm.email));
                                    let scripted = st.remove_script.pop_front();
                                    match scripted {
                                        Some(Reply::Err(code, msg)) => reply = Reply::Err(code, msg),
                                        _ => {
                                            st.live.remove(&rm.email);
                                        }
                                    }
                                }
                                response_bytes = grpc_frame(&AlterInboundResponse {});
                            }
                            "/xray.app.stats.command.StatsService/GetStats" => {
                                let req = GetStatsRequest::decode(payload).unwrap();
                                let mut st = state.lock().unwrap();
                                match st.stat_script.pop_front() {
                                    Some(Reply::Err(code, msg)) => reply = Reply::Err(code, msg),
                                    _ => {
                                        response_bytes = grpc_frame(&GetStatsResponse {
                                            stat: Some(Stat { name: req.name, value: 0 }),
                                        });
                                    }
                                }
                            }
                            _ => response_bytes = Vec::new(),
                        }
                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let Ok(mut send) = respond.send_response(resp, false) else { return };
                        if !response_bytes.is_empty() {
                            let _ = send.send_data(Bytes::from(response_bytes), false);
                        }
                        let mut trailers = http::HeaderMap::new();
                        match reply {
                            Reply::Ok => {
                                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                            }
                            Reply::Err(code, msg) => {
                                trailers.insert("grpc-status", http::HeaderValue::from_str(&code.to_string()).unwrap());
                                trailers.insert("grpc-message", http::HeaderValue::from_str(&percent_encode(&msg)).unwrap());
                            }
                        }
                        let _ = send.send_trailers(trailers);
                    });
                }
            });
        }
    });
    (port, state)
}

// ---------------------------------------------------------------------------
// Fake panel API (SSpanel-like: records status reports)
// ---------------------------------------------------------------------------

struct FakeApi {
    node_type: String,
    users: Mutex<Vec<UserInfo>>,
    statuses: Mutex<Vec<(NodeStatus, Option<UserSyncHealth>)>>,
}

impl FakeApi {
    fn new(node_type: &str, users: Vec<UserInfo>) -> Arc<Self> {
        Arc::new(Self {
            node_type: node_type.into(),
            users: Mutex::new(users),
            statuses: Mutex::new(Vec::new()),
        })
    }
    fn set_users(&self, users: Vec<UserInfo>) {
        *self.users.lock().unwrap() = users;
    }
}

#[async_trait]
impl Api for FakeApi {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> {
        Ok(NodeInfo {
            node_type: self.node_type.clone(),
            node_id: 1,
            port: 443,
            cypher_method: if self.node_type == "Shadowsocks" {
                "2022-blake3-aes-256-gcm".into()
            } else {
                String::new()
            },
            transport_protocol: "tcp".into(),
            ..Default::default()
        })
    }
    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> {
        Ok(self.users.lock().unwrap().clone())
    }
    async fn report_node_status(&self, status: &NodeStatus) -> ApiResult<()> {
        self.statuses.lock().unwrap().push((status.clone(), None));
        Ok(())
    }
    async fn report_node_status_with_sync(&self, status: &NodeStatus, sync: &UserSyncHealth) -> ApiResult<()> {
        self.statuses.lock().unwrap().push((status.clone(), Some(sync.clone())));
        Ok(())
    }
    async fn report_node_online_users(&self, _online: &[OnlineUser]) -> ApiResult<()> {
        Ok(())
    }
    async fn report_user_traffic(&self, _traffic: &[UserTraffic]) -> ApiResult<()> {
        Ok(())
    }
    fn describe(&self) -> ClientInfo {
        ClientInfo {
            api_host: "http://127.0.0.1".into(),
            node_id: 1,
            key: "k".into(),
            node_type: self.node_type.clone(),
        }
    }
    async fn get_node_rule(&self) -> ApiResult<Vec<xrayr::api::DetectRule>> {
        Ok(Vec::new())
    }
    async fn report_illegal(&self, _results: &[DetectResult]) -> ApiResult<()> {
        Ok(())
    }
    fn debug(&self) {}
}

fn controller(api: Arc<FakeApi>) -> Arc<Controller> {
    controller_as("SSpanel", api)
}

fn controller_as(panel_type: &str, api: Arc<FakeApi>) -> Arc<Controller> {
    Controller::new(
        panel_type.into(),
        api,
        ControllerConfig {
            update_periodic: 10,
            ..Default::default()
        },
    )
}

const TAG: &str = "Vless_0.0.0.0_443";

fn ktag(uid: i64, email: &str) -> String {
    format!("{}|{}|{}", TAG, email, uid)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn add_failure_stays_pending_is_retried_and_recovers_without_panel_change() {
    let (port, kernel) = start_kernel().await;
    let client = XrayClient::new(port, Duration::from_secs(2)).unwrap();
    let u1 = user(1, "alice@example.com", "pw");
    let api = FakeApi::new("Vless", vec![u1.clone()]);
    let ctrl = controller(api.clone());
    ctrl.initialize().await.unwrap();
    // initialize only records desired state.
    assert!(ctrl.current_users().is_empty());

    // First Add: transport failure (outcome unknown).
    kernel
        .lock()
        .unwrap()
        .add_script
        .push_back(Reply::Err(14, "transport error: connection reset".into()));
    let r = ctrl.reconcile_users(&client, 100).await.unwrap();
    assert!(r.applied_records.is_empty());
    assert_eq!(r.failed.len(), 1);
    let h = ctrl.sync_health_at(100);
    assert!(!h.ok, "{:?}", h);
    assert_eq!((h.desired, h.applied, h.pending_adds, h.pending_removes), (1, 0, 1, 0));
    assert_eq!(h.pending_users.len(), 1);
    assert_eq!(h.pending_users[0].uid, 1);
    assert_eq!(h.pending_users[0].error_kind, "transport");
    assert_eq!(h.pending_users[0].attempts, 1);
    assert_eq!(h.pending_users[0].next_retry_at, 110);
    assert!(ctrl.current_users().is_empty(), "failed Add must not enter applied ledger");
    assert!(!kernel.lock().unwrap().live.contains(&ktag(1, "alice@example.com")));

    // Before next_retry_at: nothing is sent.
    let calls_before = kernel.lock().unwrap().calls.len();
    ctrl.reconcile_users(&client, 105).await.unwrap();
    assert_eq!(kernel.lock().unwrap().calls.len(), calls_before);

    // Due again: the uncertain Add is compensated by RemoveUser (already
    // absent -> NotFound is treated as desired state), then Add succeeds.
    kernel
        .lock()
        .unwrap()
        .remove_script
        .push_back(Reply::Err(5, format!("user \"{}\" not found in inbound \"{}\"", ktag(1, "alice@example.com"), TAG)));
    let r = ctrl.reconcile_users(&client, 110).await.unwrap();
    assert_eq!(r.applied_records.len(), 1);
    assert!(r.failed.is_empty());
    let calls = kernel.lock().unwrap().calls.clone();
    assert_eq!(
        calls,
        vec![
            format!("add:{}", ktag(1, "alice@example.com")),
            format!("remove:{}", ktag(1, "alice@example.com")),
            format!("add:{}", ktag(1, "alice@example.com")),
        ]
    );
    assert_eq!(ctrl.current_users(), vec![u1.clone()]);
    let h = ctrl.sync_health_at(110);
    assert!(h.ok, "{:?}", h);
    assert_eq!((h.desired, h.applied, h.pending), (1, 1, 0));
    assert!(h.pending_users.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permanent_add_rejection_is_visible_and_backed_off() {
    let (port, kernel) = start_kernel().await;
    let client = XrayClient::new(port, Duration::from_secs(2)).unwrap();
    let u1 = user(1, "alice@example.com", "pw");
    let api = FakeApi::new("Vless", vec![u1]);
    let ctrl = controller(api);
    ctrl.initialize().await.unwrap();
    kernel
        .lock()
        .unwrap()
        .add_script
        .push_back(Reply::Err(3, "invalid flow".into()));
    let r = ctrl.reconcile_users(&client, 100).await.unwrap();
    assert!(r.applied_records.is_empty());
    let h = ctrl.sync_health_at(100);
    assert!(!h.ok);
    assert_eq!(h.pending_adds, 1);
    assert_eq!(h.permanent_failures, 1);
    assert_eq!(h.pending_users[0].permanent, true);
    assert_eq!(h.pending_users[0].error_kind, "invalid_argument");
    // Still rejected on the next due pass: attempts grows and the backoff
    // doubles (10s, then 20s, ... up to the 300s cap).
    kernel
        .lock()
        .unwrap()
        .add_script
        .push_back(Reply::Err(3, "invalid flow again".into()));
    ctrl.reconcile_users(&client, 110).await.unwrap();
    let h = ctrl.sync_health_at(110);
    assert_eq!(h.pending_users[0].attempts, 2);
    assert_eq!(h.pending_users[0].next_retry_at, 130);
    assert!(ctrl.current_users().is_empty());
    // Not due at 129: no RPC.
    let calls_before = kernel.lock().unwrap().calls.len();
    ctrl.reconcile_users(&client, 129).await.unwrap();
    assert_eq!(kernel.lock().unwrap().calls.len(), calls_before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_failure_keeps_applied_user_visible_until_confirmed() {
    let (port, kernel) = start_kernel().await;
    let client = XrayClient::new(port, Duration::from_secs(2)).unwrap();
    let u1 = user(1, "alice@example.com", "pw1");
    let u2 = user(2, "bob@example.com", "pw2");
    let api = FakeApi::new("Vless", vec![u1.clone(), u2.clone()]);
    let ctrl = controller(api.clone());
    ctrl.initialize().await.unwrap();
    let r = ctrl.reconcile_users(&client, 100).await.unwrap();
    assert_eq!(r.applied_records.len(), 2);
    assert_eq!(ctrl.current_users(), vec![u1.clone(), u2.clone()]);

    // Panel revokes u1; the first RemoveUser is explicitly rejected.
    api.set_users(vec![u2.clone()]);
    ctrl.set_desired_users(vec![u2.clone()]);
    kernel
        .lock()
        .unwrap()
        .remove_script
        .push_back(Reply::Err(13, "remove failed".into()));
    let r = ctrl.reconcile_users(&client, 110).await.unwrap();
    assert!(r.removed_records.is_empty());
    assert_eq!(r.failed.len(), 1);
    assert_eq!(r.failed[0].1, PendingAction::Remove);
    // Still applied: it can still connect, so traffic accounting must keep it.
    assert_eq!(ctrl.current_users(), vec![u1.clone(), u2.clone()]);
    assert!(kernel.lock().unwrap().live.contains(&ktag(1, "alice@example.com")));
    let h = ctrl.sync_health_at(110);
    assert!(!h.ok);
    assert_eq!((h.desired, h.applied, h.pending_removes), (1, 2, 1));
    assert_eq!(h.pending_users[0].action, "remove");
    assert_eq!(h.pending_users[0].uid, 1);

    // Backoff then success: now it leaves applied.
    ctrl.reconcile_users(&client, 115).await.unwrap();
    assert_eq!(ctrl.current_users(), vec![u1.clone(), u2.clone()]);
    let r = ctrl.reconcile_users(&client, 120).await.unwrap();
    assert_eq!(r.removed_records, vec![u1.clone()]);
    assert_eq!(ctrl.current_users(), vec![u2.clone()]);
    assert!(!kernel.lock().unwrap().live.contains(&ktag(1, "alice@example.com")));
    let h = ctrl.sync_health_at(120);
    assert!(h.ok);
    assert_eq!(h.pending, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_replaces_credential_and_invalid_key_never_removes_old_user() {
    let (port, kernel) = start_kernel().await;
    let client = XrayClient::new(port, Duration::from_secs(2)).unwrap();
    let node_type = "Shadowsocks";
    let tag = "Shadowsocks_0.0.0.0_443";
    // V2board SS2022 user keys must be at least 32 chars (truncated to 32).
    let good = "0123456789abcdef0123456789abcdef0123456789";
    let u1 = user(1, "alice@example.com", good);
    let api = FakeApi::new(node_type, vec![u1.clone()]);
    let ctrl = controller_as("V2board", api.clone());
    ctrl.initialize().await.unwrap();
    let r = ctrl.reconcile_users(&client, 100).await.unwrap();
    assert_eq!(r.applied_records.len(), 1);
    assert_eq!(ctrl.current_users(), vec![u1.clone()]);

    // Speed/credential change = replace: old removed, new added.
    let new_passwd = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF";
    let updated = user(1, "alice@example.com", new_passwd);
    api.set_users(vec![updated.clone()]);
    ctrl.set_desired_users(vec![updated.clone()]);
    let r = ctrl.reconcile_users(&client, 110).await.unwrap();
    assert_eq!(r.removed_records.len(), 1);
    assert_eq!(r.applied_records, vec![updated.clone()]);
    assert_eq!(ctrl.current_users(), vec![updated.clone()]);
    assert!(ctrl.sync_health_at(110).ok);

    // Invalid short key: construction fails, old credential must NOT be removed.
    let bad = user(1, "alice@example.com", "short");
    api.set_users(vec![bad.clone()]);
    ctrl.set_desired_users(vec![bad.clone()]);
    let calls_before = kernel.lock().unwrap().calls.len();
    let r = ctrl.reconcile_users(&client, 120).await.unwrap();
    assert!(r.removed_records.is_empty());
    assert!(r.applied_records.is_empty());
    assert_eq!(r.failed.len(), 1);
    assert_eq!(r.failed[0].2, "invalid_user");
    assert_eq!(kernel.lock().unwrap().calls.len(), calls_before, "no RPC may be sent for an unbuildable record");
    assert_eq!(ctrl.current_users(), vec![updated.clone()]);
    assert!(kernel.lock().unwrap().live.contains(&format!("{}|alice@example.com|1", tag)));
    let h = ctrl.sync_health_at(120);
    assert!(!h.ok);
    assert_eq!(h.pending_updates, 1);
    assert_eq!(h.permanent_failures, 1);
    assert_eq!(h.pending_users[0].error_kind, "invalid_user");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transport_failure_aborts_remaining_rpcs_and_other_users_stay_visible_as_deferred() {
    let (port, kernel) = start_kernel().await;
    let client = XrayClient::new(port, Duration::from_secs(2)).unwrap();
    let u1 = user(1, "alice@example.com", "pw1");
    let u2 = user(2, "bob@example.com", "pw2");
    let api = FakeApi::new("Vless", vec![u1.clone(), u2.clone()]);
    let ctrl = controller(api);
    ctrl.initialize().await.unwrap();
    kernel
        .lock()
        .unwrap()
        .add_script
        .push_back(Reply::Err(14, "transport error: h2 protocol error".into()));
    let r = ctrl.reconcile_users(&client, 100).await.unwrap();
    assert!(r.applied_records.is_empty());
    let calls = kernel.lock().unwrap().calls.clone();
    assert_eq!(calls, vec![format!("add:{}", ktag(1, "alice@example.com"))], "must stop after transport failure");
    let h = ctrl.sync_health_at(100);
    assert!(!h.ok);
    assert_eq!((h.desired, h.applied, h.pending_adds), (2, 0, 2));
    assert_eq!(h.pending_users.len(), 2);
    assert!(h.pending_users.iter().any(|p| p.uid == 2 && p.error_kind == "deferred"));
    assert!(ctrl.current_users().is_empty());

    // Recovery: next due pass adds both (first had uncertain outcome -> Remove then Add).
    let r = ctrl.reconcile_users(&client, 110).await.unwrap();
    assert_eq!(r.applied_records.len(), 2);
    assert_eq!(ctrl.current_users().len(), 2);
    assert!(ctrl.sync_health_at(110).ok);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_inbound_is_not_treated_as_user_absent() {
    let (port, kernel) = start_kernel().await;
    let client = XrayClient::new(port, Duration::from_secs(2)).unwrap();
    let u1 = user(1, "alice@example.com", "pw1");
    let api = FakeApi::new("Vless", vec![u1.clone()]);
    let ctrl = controller(api.clone());
    ctrl.initialize().await.unwrap();
    ctrl.reconcile_users(&client, 100).await.unwrap();
    api.set_users(vec![]);
    ctrl.set_desired_users(vec![]);
    // Wrong-inbound style error: must remain pending and keep the user applied.
    kernel
        .lock()
        .unwrap()
        .remove_script
        .push_back(Reply::Err(5, format!("inbound \"{}\" not found", TAG)));
    let r = ctrl.reconcile_users(&client, 110).await.unwrap();
    assert!(r.removed_records.is_empty());
    assert_eq!(ctrl.current_users(), vec![u1]);
    let h = ctrl.sync_health_at(110);
    assert!(!h.ok);
    assert_eq!(h.pending_removes, 1);
}

// Keeps ApiConfig referenced so the import documents the panel config surface.
#[test]
fn report_sync_health_defaults_off() {
    let cfg = ApiConfig::default();
    assert!(!cfg.report_sync_health);
}
