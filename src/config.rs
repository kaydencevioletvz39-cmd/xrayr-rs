//! Configuration model for XrayR-rs.
//!
//! The upstream Go project uses viper + mapstructure which matches YAML keys
//! case-insensitively. We reproduce that behaviour by lower-casing every
//! mapping key of the YAML document before deserializing into structs whose
//! fields are renamed to their all-lowercase Go counterparts.

use serde::{Deserialize, Serialize};
use serde_yaml::Value as Yaml;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Recursively lower-case all mapping keys so that `ListenIP`, `listenip`
/// and `ListenIp` are treated the same, like mapstructure does.
pub fn normalize_keys(v: Yaml) -> Yaml {
    match v {
        Yaml::Mapping(map) => {
            let mut out = serde_yaml::Mapping::new();
            for (k, val) in map {
                let key = match k {
                    Yaml::String(s) => Yaml::String(s.to_lowercase()),
                    other => other,
                };
                out.insert(key, normalize_keys(val));
            }
            Yaml::Mapping(out)
        }
        Yaml::Sequence(seq) => Yaml::Sequence(seq.into_iter().map(normalize_keys).collect()),
        other => other,
    }
}


// ---------------------------------------------------------------------------
// Weakly-typed YAML helpers (viper/mapstructure with WeaklyTypedInput: true
// converts numbers/bools to strings and strings to numbers/bools).
// ---------------------------------------------------------------------------

fn yaml_scalar_to_string(v: &Yaml) -> Option<String> {
    match v {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Bool(b) => Some(b.to_string()),
        Yaml::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub fn de_opt_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let v = Option::<Yaml>::deserialize(d)?;
    match v {
        None | Some(Yaml::Null) => Ok(None),
        Some(v) => yaml_scalar_to_string(&v)
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom(format!("expected string, got {:?}", v))),
    }
}

pub fn de_opt_bool<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    let v = Option::<Yaml>::deserialize(d)?;
    match v {
        None | Some(Yaml::Null) => Ok(None),
        Some(Yaml::Bool(b)) => Ok(Some(b)),
        Some(Yaml::Number(n)) => Ok(Some(n.as_i64().unwrap_or(0) != 0)),
        Some(Yaml::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(Some(true)),
            "false" | "0" | "no" | "off" | "" => Ok(Some(false)),
            _ => Err(serde::de::Error::custom(format!("expected bool, got {:?}", s))),
        },
        Some(other) => Err(serde::de::Error::custom(format!("expected bool, got {:?}", other))),
    }
}

pub fn de_bool_default<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(de_opt_bool(d)?.unwrap_or(false))
}

pub fn de_opt_u64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let v = Option::<Yaml>::deserialize(d)?;
    match v {
        None | Some(Yaml::Null) => Ok(None),
        Some(Yaml::Number(n)) => Ok(n.as_u64().or_else(|| n.as_f64().map(|f| f as u64))),
        Some(Yaml::String(s)) => s
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|e| serde::de::Error::custom(format!("expected integer, got {:?}: {}", s, e))),
        Some(Yaml::Bool(b)) => Ok(Some(b as u64)),
        Some(other) => Err(serde::de::Error::custom(format!("expected integer, got {:?}", other))),
    }
}

pub fn de_opt_i64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    let v = Option::<Yaml>::deserialize(d)?;
    match v {
        None | Some(Yaml::Null) => Ok(None),
        Some(Yaml::Number(n)) => Ok(n.as_i64().or_else(|| n.as_f64().map(|f| f as i64))),
        Some(Yaml::String(s)) => s
            .trim()
            .parse::<i64>()
            .map(Some)
            .map_err(|e| serde::de::Error::custom(format!("expected integer, got {:?}: {}", s, e))),
        Some(Yaml::Bool(b)) => Ok(Some(b as i64)),
        Some(other) => Err(serde::de::Error::custom(format!("expected integer, got {:?}", other))),
    }
}

pub fn de_opt_f64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
    let v = Option::<Yaml>::deserialize(d)?;
    match v {
        None | Some(Yaml::Null) => Ok(None),
        Some(Yaml::Number(n)) => Ok(n.as_f64()),
        Some(Yaml::String(s)) => s
            .trim()
            .parse::<f64>()
            .map(Some)
            .map_err(|e| serde::de::Error::custom(format!("expected number, got {:?}: {}", s, e))),
        Some(other) => Err(serde::de::Error::custom(format!("expected number, got {:?}", other))),
    }
}

pub fn de_string_map<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    let v = Option::<Yaml>::deserialize(d)?;
    match v {
        None | Some(Yaml::Null) => Ok(None),
        Some(Yaml::Mapping(m)) => {
            let mut out = BTreeMap::new();
            for (k, val) in m {
                let key = yaml_scalar_to_string(&k)
                    .ok_or_else(|| serde::de::Error::custom(format!("expected string key, got {:?}", k)))?;
                out.insert(key, yaml_scalar_to_string(&val).unwrap_or_default());
            }
            Ok(Some(out))
        }
        Some(other) => Err(serde::de::Error::custom(format!("expected mapping, got {:?}", other))),
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawPanelConfig {
    #[serde(default)]
    pub log: Option<LogConfig>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub dnsconfigpath: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub routeconfigpath: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub inboundconfigpath: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub outboundconfigpath: Option<String>,
    #[serde(default)]
    pub connectionconfig: Option<RawConnectionConfig>,
    #[serde(default)]
    pub nodes: Vec<RawNodeConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LogConfig {
    #[serde(default, deserialize_with = "de_opt_string")]
    pub level: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub accesspath: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub errorpath: Option<String>,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: Some("none".into()),
            accesspath: None,
            errorpath: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawConnectionConfig {
    #[serde(default)]
    pub handshake: Option<u32>,
    #[serde(default)]
    pub connidle: Option<u32>,
    #[serde(default)]
    pub uplinkonly: Option<u32>,
    #[serde(default)]
    pub downlinkonly: Option<u32>,
    #[serde(default)]
    pub buffersize: Option<i32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionConfig {
    pub handshake: u32,
    pub conn_idle: u32,
    pub uplink_only: u32,
    pub downlink_only: u32,
    pub buffer_size: i32,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            handshake: 4,
            conn_idle: 30,
            uplink_only: 2,
            downlink_only: 4,
            buffer_size: 64,
        }
    }
}

impl ConnectionConfig {
    pub fn merge(&self, raw: &Option<RawConnectionConfig>) -> Self {
        let mut c = self.clone();
        if let Some(r) = raw {
            if let Some(v) = r.handshake {
                c.handshake = v;
            }
            if let Some(v) = r.connidle {
                c.conn_idle = v;
            }
            if let Some(v) = r.uplinkonly {
                c.uplink_only = v;
            }
            if let Some(v) = r.downlinkonly {
                c.downlink_only = v;
            }
            if let Some(v) = r.buffersize {
                c.buffer_size = v;
            }
        }
        c
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawNodeConfig {
    #[serde(default, deserialize_with = "de_opt_string")]
    pub paneltype: Option<String>,
    #[serde(default)]
    pub apiconfig: Option<RawApiConfig>,
    #[serde(default)]
    pub controllerconfig: Option<RawControllerConfig>,
}

/// Raw API config, mirrors `api.Config` in Go.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawApiConfig {
    #[serde(default, deserialize_with = "de_opt_string")]
    pub apihost: Option<String>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub nodeid: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub apikey: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub nodetype: Option<String>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub enablevless: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub vlessflow: Option<String>,
    #[serde(default, deserialize_with = "de_opt_u64")]
    pub timeout: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_f64")]
    pub speedlimit: Option<f64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub devicelimit: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub rulelistpath: Option<String>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub disablecustomconfig: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub reportsynchealth: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawControllerConfig {
    #[serde(default, deserialize_with = "de_opt_string")]
    pub listenip: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub sendip: Option<String>,
    #[serde(default, deserialize_with = "de_opt_u64")]
    pub updateperiodic: Option<u64>,
    #[serde(default)]
    pub certconfig: Option<RawCertConfig>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub enabledns: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub dnstype: Option<String>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub disableuploadtraffic: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub disablegetrule: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub enableproxyprotocol: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub enablefallback: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub disableivcheck: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub disablesniffing: Option<bool>,
    #[serde(default)]
    pub autospeedlimitconfig: Option<RawAutoSpeedLimitConfig>,
    #[serde(default)]
    pub globaldevicelimitconfig: Option<RawGlobalDeviceLimitConfig>,
    #[serde(default)]
    pub fallbackconfigs: Option<Vec<RawFallBackConfig>>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub disablelocalrealityconfig: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub enablereality: Option<bool>,
    #[serde(default)]
    pub realityconfigs: Option<RawRealityConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawCertConfig {
    #[serde(default, deserialize_with = "de_opt_string")]
    pub certmode: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub certdomain: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub certfile: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub keyfile: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub provider: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub email: Option<String>,
    #[serde(default, deserialize_with = "de_string_map")]
    pub dnsenv: Option<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub rejectunknownsni: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawAutoSpeedLimitConfig {
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub limit: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub warntimes: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub limitspeed: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub limitduration: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawGlobalDeviceLimitConfig {
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub enable: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub redisnetwork: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub redisaddr: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub redisusername: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub redispassword: Option<String>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub redisdb: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_u64")]
    pub timeout: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_u64")]
    pub expiry: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawFallBackConfig {
    #[serde(default, rename = "sni", deserialize_with = "de_opt_string")]
    pub sni: Option<String>,
    #[serde(default, rename = "alpn", deserialize_with = "de_opt_string")]
    pub alpn: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub path: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub dest: Option<String>,
    #[serde(default, deserialize_with = "de_opt_u64")]
    pub proxyprotocolver: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawRealityConfig {
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub show: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub dest: Option<String>,
    #[serde(default, deserialize_with = "de_opt_u64")]
    pub proxyprotocolver: Option<u64>,
    #[serde(default)]
    pub servernames: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub privatekey: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub minclientver: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub maxclientver: Option<String>,
    #[serde(default, deserialize_with = "de_opt_u64")]
    pub maxtimediff: Option<u64>,
    #[serde(default)]
    pub shortids: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// Resolved (defaults applied) configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ApiConfig {
    pub api_host: String,
    pub node_id: i64,
    pub key: String,
    pub node_type: String,
    pub enable_vless: bool,
    pub vless_flow: String,
    pub timeout: u64,
    pub speed_limit: f64,
    pub device_limit: i64,
    pub rule_list_path: String,
    pub disable_custom_config: bool,
    /// Xboard only: push user-sync health via `POST /api/v2/server/report`.
    /// Off by default so no new HTTP traffic is generated unless enabled.
    pub report_sync_health: bool,
}

impl ApiConfig {
    pub fn from_raw(raw: &RawApiConfig) -> Self {
        Self {
            api_host: raw.apihost.clone().unwrap_or_default().trim_end_matches('/').to_string(),
            node_id: raw.nodeid.unwrap_or(0),
            key: raw.apikey.clone().unwrap_or_default(),
            node_type: raw.nodetype.clone().unwrap_or_default(),
            enable_vless: raw.enablevless.unwrap_or(false),
            vless_flow: raw.vlessflow.clone().unwrap_or_default(),
            timeout: raw.timeout.unwrap_or(0),
            speed_limit: raw.speedlimit.unwrap_or(0.0),
            device_limit: raw.devicelimit.unwrap_or(0),
            rule_list_path: raw.rulelistpath.clone().unwrap_or_default(),
            disable_custom_config: raw.disablecustomconfig.unwrap_or(false),
            report_sync_health: raw.reportsynchealth.unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CertConfig {
    pub cert_mode: String,
    pub cert_domain: String,
    pub cert_file: String,
    pub key_file: String,
    pub provider: String,
    pub email: String,
    pub dns_env: BTreeMap<String, String>,
    pub reject_unknown_sni: bool,
}

impl CertConfig {
    pub fn from_raw(raw: &Option<RawCertConfig>) -> Self {
        match raw {
            None => Self::default(),
            Some(r) => Self {
                cert_mode: r.certmode.clone().unwrap_or_default(),
                cert_domain: r.certdomain.clone().unwrap_or_default(),
                cert_file: r.certfile.clone().unwrap_or_default(),
                key_file: r.keyfile.clone().unwrap_or_default(),
                provider: r.provider.clone().unwrap_or_default(),
                email: r.email.clone().unwrap_or_default(),
                dns_env: r.dnsenv.clone().unwrap_or_default(),
                reject_unknown_sni: r.rejectunknownsni.unwrap_or(false),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AutoSpeedLimitConfig {
    pub limit: i64,
    pub warn_times: i64,
    pub limit_speed: i64,
    pub limit_duration: i64,
}

impl AutoSpeedLimitConfig {
    pub fn from_raw(raw: &Option<RawAutoSpeedLimitConfig>) -> Self {
        match raw {
            None => Self::default(),
            Some(r) => Self {
                limit: r.limit.unwrap_or(0),
                warn_times: r.warntimes.unwrap_or(0),
                limit_speed: r.limitspeed.unwrap_or(0),
                limit_duration: r.limitduration.unwrap_or(0),
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct GlobalDeviceLimitConfig {
    pub enable: bool,
    pub redis_network: String,
    pub redis_addr: String,
    pub redis_username: String,
    pub redis_password: String,
    pub redis_db: i64,
    pub timeout: u64,
    pub expiry: u64,
}

impl Default for GlobalDeviceLimitConfig {
    fn default() -> Self {
        Self {
            enable: false,
            redis_network: "tcp".into(),
            redis_addr: String::new(),
            redis_username: String::new(),
            redis_password: String::new(),
            redis_db: 0,
            timeout: 5,
            expiry: 60,
        }
    }
}

impl GlobalDeviceLimitConfig {
    pub fn from_raw(raw: &Option<RawGlobalDeviceLimitConfig>) -> Self {
        let mut c = Self::default();
        if let Some(r) = raw {
            if let Some(v) = r.enable {
                c.enable = v;
            }
            if let Some(v) = &r.redisnetwork {
                if !v.is_empty() {
                    c.redis_network = v.clone();
                }
            }
            if let Some(v) = &r.redisaddr {
                c.redis_addr = v.clone();
            }
            if let Some(v) = &r.redisusername {
                c.redis_username = v.clone();
            }
            if let Some(v) = &r.redispassword {
                c.redis_password = v.clone();
            }
            if let Some(v) = r.redisdb {
                c.redis_db = v;
            }
            if let Some(v) = r.timeout {
                if v > 0 {
                    c.timeout = v;
                }
            }
            if let Some(v) = r.expiry {
                if v > 0 {
                    c.expiry = v;
                }
            }
        }
        c
    }
}

#[derive(Debug, Clone, Default)]
pub struct FallBackConfig {
    pub sni: String,
    pub alpn: String,
    pub path: String,
    pub dest: String,
    pub proxy_protocol_ver: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RealityConfig {
    pub show: bool,
    pub dest: String,
    pub proxy_protocol_ver: u64,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub min_client_ver: String,
    pub max_client_ver: String,
    pub max_time_diff: u64,
    pub short_ids: Vec<String>,
}

impl RealityConfig {
    pub fn from_raw(raw: &Option<RawRealityConfig>) -> Option<Self> {
        raw.as_ref().map(|r| Self {
            show: r.show.unwrap_or(false),
            dest: r.dest.clone().unwrap_or_default(),
            proxy_protocol_ver: r.proxyprotocolver.unwrap_or(0),
            server_names: r.servernames.clone().unwrap_or_default(),
            private_key: r.privatekey.clone().unwrap_or_default(),
            min_client_ver: r.minclientver.clone().unwrap_or_default(),
            max_client_ver: r.maxclientver.clone().unwrap_or_default(),
            max_time_diff: r.maxtimediff.unwrap_or(0),
            short_ids: r.shortids.clone().unwrap_or_default(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct ControllerConfig {
    pub listen_ip: String,
    pub send_ip: String,
    pub update_periodic: u64,
    pub cert_config: CertConfig,
    pub enable_dns: bool,
    pub dns_type: String,
    pub disable_upload_traffic: bool,
    pub disable_get_rule: bool,
    pub enable_proxy_protocol: bool,
    pub enable_fallback: bool,
    pub disable_iv_check: bool,
    pub disable_sniffing: bool,
    pub auto_speed_limit: AutoSpeedLimitConfig,
    pub global_device_limit: GlobalDeviceLimitConfig,
    pub fall_back_configs: Vec<FallBackConfig>,
    pub disable_local_reality_config: bool,
    pub enable_reality: bool,
    pub reality_configs: Option<RealityConfig>,
}

impl Default for ControllerConfig {
    fn default() -> Self {
        Self {
            listen_ip: "0.0.0.0".into(),
            send_ip: "0.0.0.0".into(),
            update_periodic: 60,
            cert_config: CertConfig::default(),
            enable_dns: false,
            dns_type: "AsIs".into(),
            disable_upload_traffic: false,
            disable_get_rule: false,
            enable_proxy_protocol: false,
            enable_fallback: false,
            disable_iv_check: false,
            disable_sniffing: false,
            auto_speed_limit: AutoSpeedLimitConfig::default(),
            global_device_limit: GlobalDeviceLimitConfig::default(),
            fall_back_configs: Vec::new(),
            disable_local_reality_config: false,
            enable_reality: false,
            reality_configs: None,
        }
    }
}

impl ControllerConfig {
    pub fn merge(&self, raw: &Option<RawControllerConfig>) -> Self {
        let mut c = self.clone();
        let Some(r) = raw else { return c };
        if let Some(v) = &r.listenip {
            if !v.is_empty() {
                c.listen_ip = v.clone();
            }
        }
        if let Some(v) = &r.sendip {
            if !v.is_empty() {
                c.send_ip = v.clone();
            }
        }
        if let Some(v) = r.updateperiodic {
            if v > 0 {
                c.update_periodic = v;
            }
        }
        if r.certconfig.is_some() {
            c.cert_config = CertConfig::from_raw(&r.certconfig);
        }
        if let Some(v) = r.enabledns {
            c.enable_dns = v;
        }
        if let Some(v) = &r.dnstype {
            if !v.is_empty() {
                c.dns_type = v.clone();
            }
        }
        if let Some(v) = r.disableuploadtraffic {
            c.disable_upload_traffic = v;
        }
        if let Some(v) = r.disablegetrule {
            c.disable_get_rule = v;
        }
        if let Some(v) = r.enableproxyprotocol {
            c.enable_proxy_protocol = v;
        }
        if let Some(v) = r.enablefallback {
            c.enable_fallback = v;
        }
        if let Some(v) = r.disableivcheck {
            c.disable_iv_check = v;
        }
        if let Some(v) = r.disablesniffing {
            c.disable_sniffing = v;
        }
        if r.autospeedlimitconfig.is_some() {
            c.auto_speed_limit = AutoSpeedLimitConfig::from_raw(&r.autospeedlimitconfig);
        }
        if r.globaldevicelimitconfig.is_some() {
            c.global_device_limit = GlobalDeviceLimitConfig::from_raw(&r.globaldevicelimitconfig);
        }
        if let Some(list) = &r.fallbackconfigs {
            c.fall_back_configs = list
                .iter()
                .map(|f| FallBackConfig {
                    sni: f.sni.clone().unwrap_or_default(),
                    alpn: f.alpn.clone().unwrap_or_default(),
                    path: f.path.clone().unwrap_or_default(),
                    dest: f.dest.clone().unwrap_or_default(),
                    proxy_protocol_ver: f.proxyprotocolver.unwrap_or(0),
                })
                .collect();
        }
        if let Some(v) = r.disablelocalrealityconfig {
            c.disable_local_reality_config = v;
        }
        if let Some(v) = r.enablereality {
            c.enable_reality = v;
        }
        if r.realityconfigs.is_some() {
            c.reality_configs = RealityConfig::from_raw(&r.realityconfigs);
        }
        c
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedNodeConfig {
    pub panel_type: String,
    pub api_config: ApiConfig,
    pub controller_config: ControllerConfig,
}

#[derive(Debug, Clone)]
pub struct PanelConfig {
    pub log: LogConfig,
    pub dns_config_path: String,
    pub route_config_path: String,
    pub inbound_config_path: String,
    pub outbound_config_path: String,
    pub connection: ConnectionConfig,
    pub nodes: Vec<ResolvedNodeConfig>,
    /// Directory containing the loaded config file (used as XRAY_LOCATION_CONFIG / asset path).
    pub config_dir: PathBuf,
    /// Path of the loaded config file itself.
    pub config_file: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("read config file {0} failed: {1}")]
    Io(String, String),
    #[error("parse config file {0} failed: {1}")]
    Parse(String, String),
    #[error("invalid config: {0}")]
    Invalid(String),
}

impl PanelConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::Io(path.display().to_string(), e.to_string()))?;
        Self::from_yaml_str(&text, path)
    }

    pub fn from_yaml_str(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let value: Yaml = serde_yaml::from_str(text)
            .map_err(|e| ConfigError::Parse(path.display().to_string(), e.to_string()))?;
        let normalized = normalize_keys(value);
        let raw: RawPanelConfig = serde_yaml::from_value(normalized)
            .map_err(|e| ConfigError::Parse(path.display().to_string(), e.to_string()))?;
        let config_file = path.to_path_buf();
        let config_dir = config_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        Ok(Self::from_raw(raw, config_dir, config_file))
    }

    pub fn from_raw(raw: RawPanelConfig, config_dir: PathBuf, config_file: PathBuf) -> Self {
        let log = match raw.log {
            None => LogConfig::default(),
            Some(l) => LogConfig {
                level: Some(l.level.unwrap_or_else(|| "none".into())),
                accesspath: l.accesspath,
                errorpath: l.errorpath,
            },
        };
        let connection = ConnectionConfig::default().merge(&raw.connectionconfig);
        let nodes = raw
            .nodes
            .iter()
            .map(|n| ResolvedNodeConfig {
                panel_type: n.paneltype.clone().unwrap_or_default(),
                api_config: ApiConfig::from_raw(n.apiconfig.as_ref().unwrap_or(&RawApiConfig::default())),
                controller_config: ControllerConfig::default().merge(&n.controllerconfig),
            })
            .collect();
        Self {
            log,
            dns_config_path: raw.dnsconfigpath.unwrap_or_default(),
            route_config_path: raw.routeconfigpath.unwrap_or_default(),
            inbound_config_path: raw.inboundconfigpath.unwrap_or_default(),
            outbound_config_path: raw.outboundconfigpath.unwrap_or_default(),
            connection,
            nodes,
            config_dir,
            config_file,
        }
    }

    pub fn log_level(&self) -> &str {
        self.log.level.as_deref().unwrap_or("none")
    }

    pub fn access_log_path(&self) -> Option<&str> {
        self.log.accesspath.as_deref().filter(|s| !s.is_empty())
    }

    pub fn error_log_path(&self) -> Option<&str> {
        self.log.errorpath.as_deref().filter(|s| !s.is_empty())
    }

    /// Resolve a possibly relative path against the config directory.
    pub fn resolve_path(&self, p: &str) -> PathBuf {
        let path = Path::new(p);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.config_dir.join(path)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_case_insensitively_and_apply_defaults() {
        let yaml = r#"
Log:
  Level: warning
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      ApiHost: "http://127.0.0.1:667/"
      ApiKey: "123"
      NodeID: 41
      NodeType: V2ray
      SpeedLimit: 10.5
    ControllerConfig:
      UpdatePeriodic: 30
      ConnectionConfig:
        Handshake: 9
"#;
        let cfg = PanelConfig::from_yaml_str(yaml, Path::new("config/config.yml")).unwrap();
        assert_eq!(cfg.log_level(), "warning");
        assert_eq!(cfg.nodes.len(), 1);
        let n = &cfg.nodes[0];
        assert_eq!(n.panel_type, "SSpanel");
        assert_eq!(n.api_config.api_host, "http://127.0.0.1:667");
        assert_eq!(n.api_config.node_id, 41);
        assert_eq!(n.api_config.speed_limit, 10.5);
        assert_eq!(n.controller_config.update_periodic, 30);
        assert_eq!(n.controller_config.listen_ip, "0.0.0.0");
        assert_eq!(n.controller_config.send_ip, "0.0.0.0");
        assert_eq!(n.controller_config.dns_type, "AsIs");
        assert_eq!(cfg.connection.handshake, 4);
        assert_eq!(cfg.connection.buffer_size, 64);
    }

    #[test]
    fn connection_merge_overrides_only_given_fields() {
        let raw = RawConnectionConfig {
            handshake: Some(9),
            ..Default::default()
        };
        let c = ConnectionConfig::default().merge(&Some(raw));
        assert_eq!(c.handshake, 9);
        assert_eq!(c.conn_idle, 30);
        assert_eq!(c.uplink_only, 2);
        assert_eq!(c.downlink_only, 4);
    }

    #[test]
    fn example_config_parses() {
        let text = include_str!("../config/config.yml.example");
        let cfg = PanelConfig::from_yaml_str(text, Path::new("config/config.yml")).unwrap();
        assert_eq!(cfg.nodes.len(), 1);
        let n = &cfg.nodes[0];
        assert_eq!(n.panel_type, "SSpanel");
        assert_eq!(n.api_config.api_host, "http://127.0.0.1:667");
        assert_eq!(n.api_config.node_id, 41);
        assert_eq!(n.api_config.node_type, "V2ray");
        assert_eq!(n.controller_config.update_periodic, 60);
        assert_eq!(n.controller_config.listen_ip, "0.0.0.0");
        assert_eq!(n.controller_config.cert_config.cert_mode, "dns");
        assert_eq!(n.controller_config.cert_config.provider, "alidns");
        assert_eq!(n.controller_config.fall_back_configs.len(), 1);
        assert_eq!(n.controller_config.fall_back_configs[0].dest, "80");
        assert_eq!(
            n.controller_config.reality_configs.as_ref().unwrap().dest,
            "www.amazon.com:443"
        );
        assert_eq!(n.controller_config.global_device_limit.redis_addr, "127.0.0.1:6379");
        assert_eq!(cfg.log_level(), "warning");
    }

    #[test]
    fn weakly_typed_scalars_are_accepted() {
        let yaml = r#"
Log:
  Level: warning
  AccessPath: 123
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      ApiHost: "http://127.0.0.1:667"
      ApiKey: 123
      NodeID: "41"
      NodeType: V2ray
      EnableVless: "true"
      SpeedLimit: "10.5"
      DeviceLimit: "2"
      Timeout: "7"
    ControllerConfig:
      UpdatePeriodic: "30"
      EnableDNS: 1
      FallBackConfigs:
        - Dest: 80
          ProxyProtocolVer: "1"
      CertConfig:
        CertMode: file
        DNSEnv:
          ALICLOUD_ACCESS_KEY: 12345
"#;
        let cfg = PanelConfig::from_yaml_str(yaml, Path::new("c.yml")).unwrap();
        assert_eq!(cfg.access_log_path(), Some("123"));
        let n = &cfg.nodes[0];
        assert_eq!(n.api_config.key, "123");
        assert_eq!(n.api_config.node_id, 41);
        assert!(n.api_config.enable_vless);
        assert_eq!(n.api_config.speed_limit, 10.5);
        assert_eq!(n.api_config.device_limit, 2);
        assert_eq!(n.api_config.timeout, 7);
        assert_eq!(n.controller_config.update_periodic, 30);
        assert!(n.controller_config.enable_dns);
        assert_eq!(n.controller_config.fall_back_configs[0].dest, "80");
        assert_eq!(n.controller_config.fall_back_configs[0].proxy_protocol_ver, 1);
        // YAML keys are lower-cased during normalization; lookups are case-insensitive.
        assert_eq!(
            n.controller_config
                .cert_config
                .dns_env
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("ALICLOUD_ACCESS_KEY"))
                .map(|(_, v)| v.as_str()),
            Some("12345")
        );
    }

    #[test]
    fn lowercase_yaml_keys_also_work() {
        let yaml = r#"
log:
  level: debug
nodes:
  - paneltype: "NewV2board"
    apiconfig:
      apihost: "http://example.com"
      nodeid: 7
      nodetype: V2ray
      enablevless: true
    controllerconfig:
      updateperiodic: 15
      globaldevicelimitconfig:
        enable: true
        redisaddr: 127.0.0.1:6379
"#;
        let cfg = PanelConfig::from_yaml_str(yaml, Path::new("c.yml")).unwrap();
        assert_eq!(cfg.log_level(), "debug");
        let n = &cfg.nodes[0];
        assert!(n.api_config.enable_vless);
        assert_eq!(n.controller_config.update_periodic, 15);
        assert!(n.controller_config.global_device_limit.enable);
        assert_eq!(n.controller_config.global_device_limit.redis_addr, "127.0.0.1:6379");
    }

    #[test]
    fn report_sync_health_is_opt_in_and_case_insensitive() {
        let base = r#"
Nodes:
  - PanelType: "Xboard"
    ApiConfig:
      ApiHost: "http://127.0.0.1:667"
      ApiKey: "k"
      NodeID: 7
      NodeType: V2ray
"#;
        let off = PanelConfig::from_yaml_str(base, Path::new("config/config.yml")).unwrap();
        assert!(!off.nodes[0].api_config.report_sync_health, "must default to off");
        let on_yaml = format!("{}      ReportSyncHealth: true\n", base);
        let on = PanelConfig::from_yaml_str(&on_yaml, Path::new("config/config.yml")).unwrap();
        assert!(on.nodes[0].api_config.report_sync_health);
        let off_yaml = format!("{}      ReportSyncHealth: false\n", base);
        let off2 = PanelConfig::from_yaml_str(&off_yaml, Path::new("config/config.yml")).unwrap();
        assert!(!off2.nodes[0].api_config.report_sync_health);
    }}
