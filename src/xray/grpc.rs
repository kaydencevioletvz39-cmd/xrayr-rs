//! Minimal gRPC client for the local Xray-core API (HandlerService / StatsService / LoggerService).
//!
//! Xray-core v1.8.20 has no dedicated AddUser/RemoveUser RPCs; dynamic users are managed through
//! `HandlerService.AlterInbound` with an `AddUserOperation` / `RemoveUserOperation` typed message.

use super::proto::*;
use http::uri::PathAndQuery;
use prost::Message;
use std::time::Duration;
use tonic::client::Grpc;
use tonic::codec::ProstCodec;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status};

const PATH_ALTER_INBOUND: &str = "/xray.app.proxyman.command.HandlerService/AlterInbound";
const PATH_GET_STATS: &str = "/xray.app.stats.command.StatsService/GetStats";
const PATH_RESTART_LOGGER: &str = "/xray.app.log.command.LoggerService/RestartLogger";

/// Result of one **non-destructive** `StatsService.GetStats(reset=false)` read against the pinned
/// Xray-core v1.8.20 StatsService. A missing counter, a transport failure and an application error are
/// different facts and must never be folded into a numeric zero here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatRead {
    /// The counter exists and currently holds this value (including a legitimate zero or a negative
    /// value; the traffic layer treats negatives as counter anomalies instead of bytes).
    Value(i64),
    /// Xray v1.8.20 positively reported that this exact counter is not registered:
    /// gRPC code `Unknown` and message exactly `<name> not found.` or
    /// `app/stats/command: <name> not found.`. Any other "not found" text is not classified as Missing.
    Missing,
    /// The transport/connection outcome is unknown (unavailable, deadline exceeded, cancelled/aborted,
    /// or the observed `Unknown: transport error` / HTTP2 protocol failure). The read may or may not
    /// have reached the server; the caller must keep its old watermark and retry later.
    TransportAmbiguous(String),
    /// Any other negative answer or malformed response. It proves nothing about the counter value.
    OtherError(String),
}

/// Classify a failed GetStats RPC for the pinned Xray-core v1.8.20 behaviour.
fn classify_get_stat_error(name: &str, status: Status) -> StatRead {
    let code = status.code();
    let message = status.message();
    // Pinned v1.8.20: `errors.New(request.Name, " not found.")` surfaced through the gRPC status
    // message with the fixed errorgen prefix. Match the whole message for *this* counter only.
    let bare = format!("{} not found.", name);
    let prefixed = format!("app/stats/command: {}", bare);
    if code == tonic::Code::Unknown && (message == bare || message == prefixed) {
        return StatRead::Missing;
    }
    let lower = message.to_ascii_lowercase();
    let unknown_transport = code == tonic::Code::Unknown
        && (lower == "transport error" || lower.starts_with("transport error:") || lower.starts_with("h2 protocol error"));
    if matches!(
        code,
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled | tonic::Code::Aborted
    ) || unknown_transport
    {
        return StatRead::TransportAmbiguous(format!("{:?}: {}", code, message));
    }
    StatRead::OtherError(format!("{:?}: {}", code, message))
}

#[derive(Clone)]
pub struct XrayClient {
    channel: Channel,
    timeout: Duration,
}

impl XrayClient {
    pub fn new(port: u16, timeout: Duration) -> Result<Self, String> {
        let endpoint = Endpoint::from_shared(format!("http://127.0.0.1:{}", port))
            .map_err(|e| format!("invalid xray api endpoint: {}", e))?
            .connect_timeout(timeout)
            .timeout(timeout)
            .tcp_nodelay(true);
        let channel = endpoint.connect_lazy();
        Ok(Self { channel, timeout })
    }

    async fn unary<Req, Resp>(&self, path: &'static str, req: Req) -> Result<Resp, Status>
    where
        Req: Message + Default + 'static,
        Resp: Message + Default + 'static,
    {
        let mut grpc = Grpc::new(self.channel.clone());
        grpc.ready()
            .await
            .map_err(|e| Status::unavailable(format!("xray api not ready: {}", e)))?;
        let codec = ProstCodec::<Req, Resp>::default();
        let mut request = Request::new(req);
        request.set_timeout(self.timeout);
        let resp = grpc.unary(request, PathAndQuery::from_static(path), codec).await?;
        Ok(resp.into_inner())
    }

    async fn alter_inbound(&self, tag: &str, operation: TypedMessage) -> Result<(), String> {
        let req = AlterInboundRequest {
            tag: tag.to_string(),
            operation: Some(operation),
        };
        let _: AlterInboundResponse = self
            .unary(PATH_ALTER_INBOUND, req)
            .await
            .map_err(|s| format!("AlterInbound({}) failed: {}", tag, s.message()))?;
        Ok(())
    }

    pub async fn add_user(&self, inbound_tag: &str, user: User) -> Result<(), String> {
        let op = AddUserOperation { user: Some(user) };
        self.alter_inbound(
            inbound_tag,
            TypedMessage {
                r#type: TYPE_ADD_USER.to_string(),
                value: op.encode_to_vec(),
            },
        )
        .await
    }

    pub async fn remove_user(&self, inbound_tag: &str, email: &str) -> Result<(), String> {
        let op = RemoveUserOperation {
            email: email.to_string(),
        };
        self.alter_inbound(
            inbound_tag,
            TypedMessage {
                r#type: TYPE_REMOVE_USER.to_string(),
                value: op.encode_to_vec(),
            },
        )
        .await
    }

    /// Read a stats counter **without resetting it**. This is the only counter-reading method exposed
    /// to billing code: there is intentionally no `reset` parameter, so every GetStats request sent by
    /// this client uses `reset=false` (the internal readiness probe below does the same).
    pub async fn read_stat(&self, name: &str) -> StatRead {
        let req = GetStatsRequest {
            name: name.to_string(),
            reset: false,
        };
        match self.unary::<_, GetStatsResponse>(PATH_GET_STATS, req).await {
            Ok(resp) => match resp.stat {
                Some(stat) if stat.name == name => StatRead::Value(stat.value),
                Some(stat) => StatRead::OtherError(format!(
                    "malformed GetStats response for {}: stat name mismatch ({})",
                    name, stat.name
                )),
                None => StatRead::OtherError(format!("malformed GetStats response for {}: stat missing", name)),
            },
            Err(status) => classify_get_stat_error(name, status),
        }
    }

    pub async fn restart_logger(&self) -> Result<(), String> {
        let _: RestartLoggerResponse = self
            .unary(PATH_RESTART_LOGGER, RestartLoggerRequest {})
            .await
            .map_err(|s| format!("RestartLogger failed: {}", s.message()))?;
        Ok(())
    }

    /// Probe whether the API server is reachable and serving gRPC.
    pub async fn is_ready(&self) -> bool {
        let req = GetStatsRequest {
            name: "__xrayr_probe__".to_string(),
            reset: false,
        };
        match self.unary::<_, GetStatsResponse>(PATH_GET_STATS, req).await {
            Ok(_) => true,
            // NotFound means the server answered -> ready. Only transport errors mean not ready.
            Err(status) => status.code() != tonic::Code::Unavailable && status.code() != tonic::Code::DeadlineExceeded,
        }
    }
}
