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
