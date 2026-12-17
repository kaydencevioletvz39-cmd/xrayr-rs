//! Minimal gRPC client for the local Xray-core API (HandlerService / StatsService / LoggerService).
//!
//! Xray-core v1.8.20 has no dedicated AddUser/RemoveUser RPCs; dynamic users are managed through
//! `HandlerService.AlterInbound` with an `AddUserOperation` / `RemoveUserOperation` typed message.

use super::proto::*;
use http::uri::PathAndQuery;
use prost::Message;
use std::fmt;
use std::time::Duration;
use tonic::client::Grpc;
use tonic::codec::ProstCodec;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status};

const PATH_ALTER_INBOUND: &str = "/xray.app.proxyman.command.HandlerService/AlterInbound";
const PATH_GET_STATS: &str = "/xray.app.stats.command.StatsService/GetStats";
const PATH_RESTART_LOGGER: &str = "/xray.app.log.command.LoggerService/RestartLogger";

/// A failed `AlterInbound` call with the gRPC status preserved. The user-sync
/// reconciler needs to distinguish "the kernel definitively rejected this
/// operation" from "the RPC may have been applied but the reply was lost".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelOpError {
    /// `None` when the local API channel was never ready.
    pub code: Option<tonic::Code>,
    pub message: String,
    /// Transport-level failure: outcome of a mutating RPC is unknown.
    pub transport: bool,
}

impl KernelOpError {
    fn from_status(status: Status) -> Self {
        let code = status.code();
        let message = status.message().to_string();
        let lower = message.to_ascii_lowercase();
        // tonic surfaces some connection failures as `Unknown` with a
        // transport message instead of `Unavailable`.
        let looks_transport = lower.contains("transport error")
            || lower.contains("h2 protocol error")
            || lower.contains("error trying to connect")
            || lower.contains("connection reset")
            || lower.contains("connection refused")
            || lower.contains("broken pipe")
            || lower.contains("channel closed");
        let transport = matches!(
            code,
            tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled
        ) || (matches!(code, tonic::Code::Unknown) && looks_transport);
        Self {
            code: Some(code),
            message,
            transport,
        }
    }

    /// Stable, low-cardinality classification that is safe to expose in health
    /// reports (no credentials or user identifiers).
    pub fn kind(&self) -> &'static str {
        if self.transport {
            return "transport";
        }
        match self.code {
            None => "transport",
            Some(tonic::Code::NotFound) => "not_found",
            Some(tonic::Code::AlreadyExists) => "already_exists",
            Some(tonic::Code::InvalidArgument) => "invalid_argument",
            Some(tonic::Code::Unimplemented) => "unimplemented",
            Some(tonic::Code::PermissionDenied) => "permission_denied",
            Some(tonic::Code::Unauthenticated) => "unauthenticated",
            Some(tonic::Code::FailedPrecondition) => "failed_precondition",
            Some(tonic::Code::ResourceExhausted) => "resource_exhausted",
            Some(tonic::Code::OutOfRange) => "out_of_range",
            Some(tonic::Code::Internal) => "internal",
            Some(tonic::Code::Aborted) => "aborted",
            _ => "unknown",
        }
    }
}

impl fmt::Display for KernelOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Keep the historical message shape used by `add_user`/`remove_user`.
        write!(f, "{}", self.message)
    }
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

    async fn alter_inbound_checked(
        &self,
        tag: &str,
        operation: TypedMessage,
    ) -> Result<(), KernelOpError> {
        let req = AlterInboundRequest {
            tag: tag.to_string(),
            operation: Some(operation),
        };
        let _: AlterInboundResponse = self.unary(PATH_ALTER_INBOUND, req).await.map_err(|s| {
            let mut e = KernelOpError::from_status(s);
            e.message = format!("AlterInbound({}) failed: {}", tag, e.message);
            e
        })?;
        Ok(())
    }

    pub async fn add_user_checked(&self, inbound_tag: &str, user: User) -> Result<(), KernelOpError> {
        let op = AddUserOperation { user: Some(user) };
        self.alter_inbound_checked(
            inbound_tag,
            TypedMessage {
                r#type: TYPE_ADD_USER.to_string(),
                value: op.encode_to_vec(),
            },
        )
        .await
    }

    pub async fn remove_user_checked(
        &self,
        inbound_tag: &str,
        email: &str,
    ) -> Result<(), KernelOpError> {
        let op = RemoveUserOperation {
            email: email.to_string(),
        };
        self.alter_inbound_checked(
            inbound_tag,
            TypedMessage {
                r#type: TYPE_REMOVE_USER.to_string(),
                value: op.encode_to_vec(),
            },
        )
        .await
    }

    pub async fn add_user(&self, inbound_tag: &str, user: User) -> Result<(), String> {
        self.add_user_checked(inbound_tag, user).await.map_err(|e| e.to_string())
    }

    pub async fn remove_user(&self, inbound_tag: &str, email: &str) -> Result<(), String> {
        self.remove_user_checked(inbound_tag, email).await.map_err(|e| e.to_string())
    }

    /// Read (and optionally reset) a stats counter. Returns 0 when the counter does not exist yet.
    pub async fn get_stat(&self, name: &str, reset: bool) -> Result<i64, String> {
        let req = GetStatsRequest {
            name: name.to_string(),
            reset,
        };
        match self.unary::<_, GetStatsResponse>(PATH_GET_STATS, req).await {
            Ok(resp) => Ok(resp.stat.map(|s| s.value).unwrap_or(0)),
            Err(status) => {
                let msg = status.message().to_string();
                // Xray returns NotFound when a counter has never been created (user has no traffic yet).
                if status.code() == tonic::Code::NotFound || msg.contains("not found") {
                    Ok(0)
                } else {
                    Err(format!("GetStats({}) failed: {}", name, msg))
                }
            }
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
