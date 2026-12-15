//! Hand-written prost messages matching Xray-core v1.8.20 gRPC APIs.
//!
//! Sources (Xray-core v1.8.20):
//! - app/proxyman/command/command.proto
//! - app/stats/command/command.proto
//! - app/log/command/config.proto
//! - common/protocol/user.proto, common/serial/typed_message.proto
//! - proxy/{vmess,vless,trojan,shadowsocks,shadowsocks_2022} protos
//!
//! Messages are encoded with prost directly, so no protoc / build.rs is needed.

/// `xray.common.serial.TypedMessage`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TypedMessage {
    #[prost(string, tag = "1")]
    pub r#type: String,
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// `xray.common.protocol.User`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct User {
    #[prost(uint32, tag = "1")]
    pub level: u32,
    #[prost(string, tag = "2")]
    pub email: String,
    #[prost(message, optional, tag = "3")]
    pub account: Option<TypedMessage>,
}

/// `xray.app.proxyman.command.AddUserOperation`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AddUserOperation {
    #[prost(message, optional, tag = "1")]
    pub user: Option<User>,
}

/// `xray.app.proxyman.command.RemoveUserOperation`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RemoveUserOperation {
    #[prost(string, tag = "1")]
    pub email: String,
}

/// `xray.app.proxyman.command.AlterInboundRequest`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AlterInboundRequest {
    #[prost(string, tag = "1")]
    pub tag: String,
    #[prost(message, optional, tag = "2")]
    pub operation: Option<TypedMessage>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AlterInboundResponse {}

/// `xray.app.stats.command.GetStatsRequest`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetStatsRequest {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(bool, tag = "2")]
    pub reset: bool,
}

/// `xray.app.stats.command.Stat`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Stat {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(int64, tag = "2")]
    pub value: i64,
}

/// `xray.app.stats.command.GetStatsResponse`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetStatsResponse {
    #[prost(message, optional, tag = "1")]
    pub stat: Option<Stat>,
}

/// `xray.app.log.command.RestartLoggerRequest`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RestartLoggerRequest {}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RestartLoggerResponse {}

// --- protocol accounts -----------------------------------------------------

/// `xray.proxy.vmess.Account` (Xray-core 1.8.x removed alterId)
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct VmessAccount {
    #[prost(string, tag = "1")]
    pub id: String,
}

/// `xray.proxy.vless.Account`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct VlessAccount {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub flow: String,
    #[prost(string, tag = "3")]
    pub encryption: String,
}

/// `xray.proxy.trojan.Account`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TrojanAccount {
    #[prost(string, tag = "1")]
    pub password: String,
}

/// `xray.proxy.shadowsocks.Account`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ShadowsocksAccount {
    #[prost(string, tag = "1")]
    pub password: String,
    #[prost(int32, tag = "2")]
    pub cipher_type: i32,
    #[prost(bool, tag = "3")]
    pub iv_check: bool,
}

/// `xray.proxy.shadowsocks_2022.User`
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Shadowsocks2022User {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub email: String,
    #[prost(int32, tag = "3")]
    pub level: i32,
}

// TypedMessage type URLs used by Xray-core.
pub const TYPE_ADD_USER: &str = "xray.app.proxyman.command.AddUserOperation";
pub const TYPE_REMOVE_USER: &str = "xray.app.proxyman.command.RemoveUserOperation";
pub const TYPE_VMESS_ACCOUNT: &str = "xray.proxy.vmess.Account";
pub const TYPE_VLESS_ACCOUNT: &str = "xray.proxy.vless.Account";
pub const TYPE_TROJAN_ACCOUNT: &str = "xray.proxy.trojan.Account";
pub const TYPE_SHADOWSOCKS_ACCOUNT: &str = "xray.proxy.shadowsocks.Account";
pub const TYPE_SHADOWSOCKS_2022_USER: &str = "xray.proxy.shadowsocks_2022.User";

// CipherType enum values from proxy/shadowsocks/config.proto (v1.8.20).
pub const CIPHER_UNKNOWN: i32 = 0;
pub const CIPHER_AES_128_GCM: i32 = 5;
pub const CIPHER_AES_256_GCM: i32 = 6;
pub const CIPHER_CHACHA20_POLY1305: i32 = 7;
pub const CIPHER_XCHACHA20_POLY1305: i32 = 8;
pub const CIPHER_NONE: i32 = 9;
