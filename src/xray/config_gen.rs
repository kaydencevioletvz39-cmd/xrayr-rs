//! Full Xray-core `config.json` generation.
//!
//! The Go project embeds xray-core and mutates it in-process (AddInbound / AddOutbound /
//! AddUser). The Rust rewrite supervises an external `xray` binary, so every node is rendered
//! into one static config; users are still added/removed dynamically over gRPC.

use crate::api::{NodeInfo, UserInfo};
use crate::config::{ControllerConfig, PanelConfig};
use crate::xray::inbound::build_inbound;
use crate::xray::outbound::build_outbound;
use crate::xray::user::{build_user_tag, check_shadowsocks_password, is_ss2022};
use crate::xray::KernelKind;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone)]
pub struct NodeSpec {
    pub tag: String,
    pub node: NodeInfo,
    pub panel_type: String,
    pub controller: ControllerConfig,
    pub cert_files: Option<(String, String)>,
    /// Panel users of this node. Only used by kernels without a gRPC user API (X-Rust), which
    /// need the complete client list inside `config.json`.
    pub users: Vec<UserInfo>,
}

pub fn dokodemo_tag(tag: &str) -> String {
    format!("dokodemo-door_{}+1", tag)
}

fn read_json_file(path: &std::path::Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {} failed: {}", path.display(), e))?;
    serde_json::from_str(&text).map_err(|e| format!("unmarshal {} failed: {}", path.display(), e))
}

pub fn build_config(
    panel: &PanelConfig,
    specs: &[NodeSpec],
    api_port: u16,
    access_log: &str,
    kernel: KernelKind,
) -> Result<Value, String> {
    let xrust = kernel == KernelKind::Xrust;
    if xrust {
        for spec in specs {
            validate_xrust_node(spec)?;
        }
    }

    let mut inbounds: Vec<Value> = Vec::new();
    let mut outbounds: Vec<Value> = Vec::new();

    // Local API inbound (dokodemo-door serving the gRPC API on 127.0.0.1:<api_port>).
    // Both Xray-core and X-Rust (>= 0.1.1) serve HandlerService/StatsService/LoggerService here.
    inbounds.push(json!({
        "tag": "api",
        "listen": "127.0.0.1",
        "port": api_port,
        "protocol": "dokodemo-door",
        "settings": { "address": "127.0.0.1" },
    }));

    for spec in specs {
        if spec.node.node_type == "Shadowsocks-Plugin" {
            // A regular Shadowsocks inbound on 127.0.0.1:<port> plus a dokodemo-door inbound on
            // <port>+1 carrying the real transport/TLS that forwards to the SS inbound.
            let mut fake = spec.node.clone();
            fake.transport_protocol = "tcp".into();
            fake.enable_tls = false;
            inbounds.push(build_inbound(&spec.controller, &fake, &spec.tag, None)?);
            outbounds.push(build_outbound(&spec.controller, &fake, &spec.tag));

            let mut dokodemo = spec.node.clone();
            dokodemo.port = spec.node.port + 1;
            dokodemo.node_type = "dokodemo-door".into();
            let dtag = dokodemo_tag(&spec.tag);
            inbounds.push(build_inbound(&spec.controller, &dokodemo, &dtag, spec.cert_files.clone())?);
            outbounds.push(build_outbound(&spec.controller, &dokodemo, &dtag));
        } else {
            let mut inbound = build_inbound(&spec.controller, &spec.node, &spec.tag, spec.cert_files.clone())?;
            if xrust {
                apply_xrust_users(spec, &mut inbound)?;
            }
            inbounds.push(inbound);
            outbounds.push(build_outbound(&spec.controller, &spec.node, &spec.tag));
        }
    }

    // Custom inbound config (raw JSON array appended as-is).
    if !panel.inbound_config_path.is_empty() {
        let path = panel.resolve_path(&panel.inbound_config_path);
        let custom = read_json_file(&path)?;
        let arr = custom
            .as_array()
            .ok_or_else(|| format!("custom inbound config {} must be a JSON array", path.display()))?;
        inbounds.extend(arr.iter().cloned());
    }

    // Custom outbound config (raw JSON array appended as-is).
    if !panel.outbound_config_path.is_empty() {
        let path = panel.resolve_path(&panel.outbound_config_path);
        let custom = read_json_file(&path)?;
        let arr = custom
            .as_array()
            .ok_or_else(|| format!("custom outbound config {} must be a JSON array", path.display()))?;
        outbounds.extend(arr.iter().cloned());
    }

    // Routing: api rule first, then user rules from route.json.
    let mut routing = if !panel.route_config_path.is_empty() {
        let path = panel.resolve_path(&panel.route_config_path);
        let v = read_json_file(&path)?;
        v.as_object().cloned().ok_or_else(|| format!("route config {} must be a JSON object", path.display()))?
    } else {
        Map::new()
    };
    let mut rules: Vec<Value> = vec![json!({
        "type": "field",
        "inboundTag": ["api"],
        "outboundTag": "api",
    })];
    if let Some(existing) = routing.remove("rules") {
        if let Some(arr) = existing.as_array() {
            rules.extend(arr.iter().cloned());
        }
    }
    if xrust {
        // X-Rust only matches domain/ip/port/network/inboundTag and rejects rules that
        // reference unknown outbounds. It also ignores matchers it does not know (protocol,
        // source, user, ...), which would turn such a rule into a catch-all: drop them.
        let known: std::collections::HashSet<String> = outbounds
            .iter()
            .filter_map(|o| o.get("tag").and_then(|t| t.as_str()).map(|s| s.to_string()))
            .chain(std::iter::once("api".to_string()))
            .collect();
        let before = rules.len();
        rules.retain(|r| xrust_rule_supported(r, &known));
        if rules.len() != before {
            tracing::warn!(
                "X-Rust kernel: dropped {} routing rule(s) with matchers or outbound tags X-Rust cannot honour",
                before - rules.len()
            );
        }
    }
    routing.insert("rules".into(), Value::Array(rules));

    let mut root = Map::new();
    root.insert(
        "log".into(),
        json!({
            "loglevel": panel.log_level(),
            "access": access_log,
            "error": panel.error_log_path().unwrap_or(""),
        }),
    );
    root.insert(
        "api".into(),
        json!({
            "tag": "api",
            "services": ["HandlerService", "StatsService", "LoggerService"],
        }),
    );
    root.insert("stats".into(), json!({}));
    root.insert(
        "policy".into(),
        json!({
            "levels": {
                "0": {
                    "handshake": panel.connection.handshake,
                    "connIdle": panel.connection.conn_idle,
                    "uplinkOnly": panel.connection.uplink_only,
                    "downlinkOnly": panel.connection.downlink_only,
                    "bufferSize": panel.connection.buffer_size,
                    "statsUserUplink": true,
                    "statsUserDownlink": true,
                }
            }
        }),
    );
    if !panel.dns_config_path.is_empty() {
        let path = panel.resolve_path(&panel.dns_config_path);
        let dns = read_json_file(&path)?;
        root.insert("dns".into(), dns);
    }
    root.insert("inbounds".into(), Value::Array(inbounds));
    root.insert("outbounds".into(), Value::Array(outbounds));
    root.insert("routing".into(), Value::Object(routing));
    Ok(Value::Object(root))
}

/// Shadowsocks methods that X-Rust can serve in multi-user mode (AEAD-2017);
/// SS2022 is handled separately.
fn xrust_ss_multi_supported(method: &str) -> bool {
    matches!(
        method,
        "aes-128-gcm"
            | "aes-256-gcm"
            | "chacha20-poly1305"
            | "chacha20-ietf-poly1305"
            | "xchacha20-poly1305"
            | "xchacha20-ietf-poly1305"
    )
}

/// Whether a routing rule survives the X-Rust subset (see `src/router.rs` of X-Rust):
/// only domain/ip/port/network/inboundTag matchers, and the outbound tag must exist.
fn xrust_rule_supported(rule: &Value, known_outbounds: &std::collections::HashSet<String>) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    const ALLOWED: &[&str] = &["type", "domain", "ip", "port", "network", "inboundTag", "outboundTag"];
    if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
        return false;
    }
    let has_matcher = ["domain", "ip", "port", "network", "inboundTag"].iter().any(|k| {
        obj.get(*k).map_or(false, |v| match v {
            Value::Array(a) => !a.is_empty(),
            Value::String(s) => !s.is_empty(),
            Value::Null => false,
            _ => true,
        })
    });
    if !has_matcher {
        return false;
    }
    match obj.get("outboundTag").and_then(|v| v.as_str()) {
        Some(tag) => known_outbounds.contains(tag),
        None => false,
    }
}

/// Reject node features that X-Rust (<https://github.com/kaydencevioletvz39-cmd/X-Rust>) cannot
/// serve, instead of starting a kernel that silently drops them.
fn validate_xrust_node(spec: &NodeSpec) -> Result<(), String> {
    let n = &spec.node;
    let id = format!("node {} ({})", n.node_id, spec.tag);
    match n.node_type.as_str() {
        "V2ray" | "Vmess" | "Vless" | "Trojan" | "Shadowsocks" => {}
        other => {
            return Err(format!(
                "X-Rust does not support node type {} ({}): supported types are Vmess / Vless / Trojan / Shadowsocks",
                other, id
            ))
        }
    }
    if n.enable_reality {
        // X-Rust implements REALITY (X25519 / X25519MLKEM768, shortIds, serverNames, maxTimeDiff)
        // but not the `xver` PROXY-protocol variants.
        let xver = n.reality_config.as_ref().map(|r| r.proxy_protocol_ver).unwrap_or(0);
        if xver != 0 {
            return Err(format!(
                "X-Rust does not support REALITY xver {} ({}): set Xver to 0 for this node",
                xver, id
            ));
        }
    }
    let transport = crate::xray::inbound::transport_protocol_build(&n.transport_protocol)
        .map_err(|e| format!("{} ({})", e, id))?;
    if transport == "tcp" && n.header.as_ref().map_or(false, |h| !h.is_null()) {
        return Err(format!(
            "X-Rust does not support the TCP HTTP header obfuscation ({})",
            id
        ));
    }
    if spec.controller.enable_proxy_protocol || n.accept_proxy_protocol {
        return Err(format!(
            "X-Rust does not support PROXY protocol ({}): disable EnableProxyProtocol for this node",
            id
        ));
    }
    if spec.users.is_empty() {
        return Err(format!(
            "X-Rust requires at least one user per node ({}): the panel returned an empty user list",
            id
        ));
    }
    if n.node_type == "Shadowsocks" {
        let method = n.cypher_method.to_lowercase();
        if method.is_empty() {
            return Err(format!("X-Rust: Shadowsocks node {} has no cipher", id));
        }
        // X-Rust, like Xray-core, only implements SS2022 multi-user for the
        // AES BLAKE3 methods. XrayR-rs always bakes the panel users into
        // `clients` for X-Rust, so a ChaCha20 SS2022 node would fail
        // `x-rust check` at startup with an opaque kernel error. Reject it
        // here with an actionable message instead of writing an invalid
        // config that can never start.
        if method == "2022-blake3-chacha20-poly1305" {
            return Err(format!(
                "X-Rust does not support Shadowsocks 2022 multi-user with cipher {} ({}): use 2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm or the Xray-core kernel",
                method, id
            ));
        }
        if !is_ss2022(&method) && !xrust_ss_multi_supported(&method) && spec.users.len() > 1 {
            return Err(format!(
                "X-Rust supports only one user with Shadowsocks cipher {} ({}): use AEAD-2017 / SS2022 or the Xray-core kernel",
                method, id
            ));
        }
    }
    Ok(())
}

/// Bake the initial panel users into the inbound settings. X-Rust rejects VLESS/VMess/Trojan
/// inbounds without a single client at startup, so the client list must be part of `config.json`;
/// further user changes go through gRPC `AlterInbound` (see `xray::user::build_users`).
fn apply_xrust_users(spec: &NodeSpec, inbound: &mut Value) -> Result<(), String> {
    let node = &spec.node;
    let tag = &spec.tag;
    let users = &spec.users;
    let obj = inbound
        .as_object_mut()
        .ok_or_else(|| format!("inbound of node {} is not an object", tag))?;
    // X-Rust only knows the "ws" spelling, Xray-core emits "websocket".
    if let Some(ss) = obj.get_mut("streamSettings").and_then(|v| v.as_object_mut()) {
        if ss.get("network").and_then(|v| v.as_str()) == Some("websocket") {
            ss.insert("network".into(), json!("ws"));
        }
    }
    // X-Rust does not sniff traffic.
    obj.remove("sniffing");

    let settings = obj
        .get_mut("settings")
        .and_then(|v| v.as_object_mut())
        .ok_or_else(|| format!("inbound settings of node {} is not an object", tag))?;
    match node.node_type.as_str() {
        "V2ray" | "Vmess" | "Vless" => {
            let vless = node.enable_vless || node.node_type == "Vless";
            let clients: Vec<Value> = users
                .iter()
                .map(|u| {
                    let mut c = Map::new();
                    c.insert("id".into(), json!(u.uuid));
                    c.insert("email".into(), json!(build_user_tag(tag, u)));
                    if vless && !node.vless_flow.is_empty() {
                        c.insert("flow".into(), json!(node.vless_flow));
                    }
                    Value::Object(c)
                })
                .collect();
            settings.insert("clients".into(), Value::Array(clients));
        }
        "Trojan" => {
            let clients: Vec<Value> = users
                .iter()
                .map(|u| json!({ "password": u.uuid, "email": build_user_tag(tag, u) }))
                .collect();
            settings.insert("clients".into(), Value::Array(clients));
        }
        "Shadowsocks" => {
            let method = node.cypher_method.to_lowercase();
            if is_ss2022(&method) {
                let mut clients = Vec::with_capacity(users.len());
                for u in users {
                    let key = check_shadowsocks_password(&spec.panel_type, &u.passwd, &method)?;
                    clients.push(json!({ "password": key, "email": build_user_tag(tag, u) }));
                }
                settings.insert("clients".into(), Value::Array(clients));
            } else if xrust_ss_multi_supported(&method) {
                let clients: Vec<Value> = users
                    .iter()
                    .map(|u| {
                        json!({
                            "method": method,
                            "password": u.passwd,
                            "email": build_user_tag(tag, u),
                        })
                    })
                    .collect();
                settings.insert("clients".into(), Value::Array(clients));
                settings.remove("password");
                settings.remove("level");
                settings.remove("email");
            } else {
                let user = users
                    .first()
                    .ok_or_else(|| format!("X-Rust needs at least one user for node {}", tag))?;
                settings.insert("password".into(), json!(user.passwd));
                // X-Rust exposes the single-user password as a user-table entry
                // when `email` is present, so XrayR-rs can remove/update it live
                // through `RemoveUser`/`AddUser`.
                settings.insert("email".into(), json!(build_user_tag(tag, user)));
                settings.remove("clients");
            }
        }
        other => return Err(format!("X-Rust does not support node type {}", other)),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn panel() -> PanelConfig {
        let yaml = r#"
Log:
  Level: warning
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      ApiHost: "http://127.0.0.1:667"
      ApiKey: "123"
      NodeID: 41
      NodeType: V2ray
"#;
        PanelConfig::from_yaml_str(yaml, &PathBuf::from("config/config.yml")).unwrap()
    }

    #[test]
    fn config_has_api_stats_policy_and_nodes() {
        let p = panel();
        let mut node = NodeInfo {
            node_type: "V2ray".into(),
            node_id: 41,
            port: 443,
            transport_protocol: "ws".into(),
            host: "a.com".into(),
            path: "/ws".into(),
            ..Default::default()
        };
        node.enable_tls = false;
        let specs = vec![NodeSpec {
            tag: "V2ray_0.0.0.0_443".into(),
            node,
            panel_type: "SSpanel".into(),
            controller: ControllerConfig::default(),
            cert_files: None,
            users: Vec::new(),
        }];
        let cfg = build_config(&p, &specs, 10085, "access.log", KernelKind::Xray).unwrap();
        assert_eq!(cfg["log"]["loglevel"], "warning");
        assert_eq!(cfg["log"]["access"], "access.log");
        assert_eq!(cfg["api"]["tag"], "api");
        assert!(cfg["api"]["services"].as_array().unwrap().contains(&json!("HandlerService")));
        assert_eq!(cfg["stats"], json!({}));
        assert_eq!(cfg["policy"]["levels"]["0"]["handshake"], 4);
        assert_eq!(cfg["policy"]["levels"]["0"]["statsUserUplink"], true);
        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[0]["tag"], "api");
        assert_eq!(inbounds[1]["tag"], "V2ray_0.0.0.0_443");
        assert_eq!(inbounds[1]["protocol"], "vmess");
        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outbounds[0]["tag"], "V2ray_0.0.0.0_443");
        assert_eq!(cfg["routing"]["rules"][0]["inboundTag"][0], "api");
        assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "api");
    }

    #[test]
    fn ss_plugin_creates_two_inbounds() {
        let p = panel();
        let node = NodeInfo {
            node_type: "Shadowsocks-Plugin".into(),
            port: 10000,
            transport_protocol: "ws".into(),
            path: "/x".into(),
            host: "h".into(),
            cypher_method: "aes-128-gcm".into(),
            ..Default::default()
        };
        let specs = vec![NodeSpec {
            tag: "Shadowsocks-Plugin_0.0.0.0_10000".into(),
            node,
            panel_type: "SSpanel".into(),
            controller: ControllerConfig::default(),
            cert_files: None,
            users: Vec::new(),
        }];
        let cfg = build_config(&p, &specs, 10085, "access.log", KernelKind::Xray).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 3);
        assert_eq!(inbounds[1]["listen"], "127.0.0.1");
        assert_eq!(inbounds[1]["port"], 10000);
        assert_eq!(inbounds[2]["port"], 10001);
        assert_eq!(inbounds[2]["protocol"], "dokodemo-door");
        assert_eq!(inbounds[2]["tag"], "dokodemo-door_Shadowsocks-Plugin_0.0.0.0_10000+1");
        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outbounds[1]["settings"]["redirect"], "127.0.0.1:10000");
    }

    fn user(uid: i64, uuid: &str, passwd: &str) -> super::UserInfo {
        super::UserInfo {
            uid,
            email: "u@example.com".into(),
            uuid: uuid.into(),
            passwd: passwd.into(),
            ..Default::default()
        }
    }

    #[test]
    fn xrust_config_keeps_api_stats_and_bakes_users() {
        let p = panel();
        let node = NodeInfo {
            node_type: "V2ray".into(),
            node_id: 41,
            port: 443,
            transport_protocol: "ws".into(),
            host: "a.com".into(),
            path: "/ws".into(),
            ..Default::default()
        };
        let specs = vec![NodeSpec {
            tag: "V2ray_0.0.0.0_443".into(),
            node,
            panel_type: "V2board".into(),
            controller: ControllerConfig::default(),
            cert_files: None,
            users: vec![user(1, "11111111-1111-1111-1111-111111111111", "pw")],
        }];
        let cfg = build_config(&p, &specs, 10085, "access.log", KernelKind::Xrust).unwrap();
        // X-Rust >= 0.1.1 serves the gRPC API, stats and an Xray-compatible access log.
        assert_eq!(cfg["api"]["tag"], "api");
        assert!(cfg["api"]["services"].as_array().unwrap().contains(&json!("HandlerService")));
        assert_eq!(cfg["stats"], json!({}));
        assert_eq!(cfg["policy"]["levels"]["0"]["statsUserUplink"], true);
        assert_eq!(cfg["log"]["access"], "access.log");
        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[0]["tag"], "api");
        assert_eq!(inbounds[0]["protocol"], "dokodemo-door");
        assert_eq!(inbounds[1]["tag"], "V2ray_0.0.0.0_443");
        assert_eq!(inbounds[1]["streamSettings"]["network"], "ws");
        assert!(inbounds[1].get("sniffing").is_none());
        assert_eq!(inbounds[1]["settings"]["clients"][0]["id"], "11111111-1111-1111-1111-111111111111");
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "api");
        assert_eq!(rules[0]["inboundTag"][0], "api");
    }

    #[test]
    fn xrust_node_feature_validation() {
        let p = panel();
        let base = || NodeSpec {
            tag: "Vless_0.0.0.0_443".into(),
            node: NodeInfo {
                node_type: "Vless".into(),
                node_id: 1,
                port: 443,
                transport_protocol: "ws".into(),
                ..Default::default()
            },
            panel_type: "V2board".into(),
            controller: ControllerConfig::default(),
            cert_files: None,
            users: vec![user(1, "u", "p")],
        };

        // REALITY (xver 0) and XTLS Vision are supported by X-Rust now.
        let mut s = base();
        s.node.enable_reality = true;
        s.node.vless_flow = "xtls-rprx-vision".into();
        s.node.transport_protocol = "tcp".into();
        assert!(build_config(&p, &[s], 10085, "a.log", KernelKind::Xrust).is_ok());

        // REALITY xver (PROXY protocol) is not implemented by X-Rust.
        let mut s = base();
        s.node.enable_reality = true;
        s.node.reality_config = Some(crate::api::RealityConfig { proxy_protocol_ver: 2, ..Default::default() });
        let err = build_config(&p, &[s], 10085, "a.log", KernelKind::Xrust).unwrap_err();
        assert!(err.contains("xver"), "{}", err);

        // h2 is supported by X-Rust.
        let mut s = base();
        s.node.transport_protocol = "h2".into();
        assert!(build_config(&p, &[s], 10085, "a.log", KernelKind::Xrust).is_ok());

        // Still unsupported: PROXY protocol, TCP HTTP header obfuscation, empty user list.
        let mut s = base();
        s.controller.enable_proxy_protocol = true;
        let err = build_config(&p, &[s], 10085, "a.log", KernelKind::Xrust).unwrap_err();
        assert!(err.contains("PROXY protocol"), "{}", err);

        let mut s = base();
        s.node.transport_protocol = "tcp".into();
        s.node.header = Some(json!({"type": "http"}));
        let err = build_config(&p, &[s], 10085, "a.log", KernelKind::Xrust).unwrap_err();
        assert!(err.contains("TCP HTTP header"), "{}", err);

        let mut s = base();
        s.users.clear();
        let err = build_config(&p, &[s], 10085, "a.log", KernelKind::Xrust).unwrap_err();
        assert!(err.contains("at least one user"), "{}", err);

        // Shadowsocks legacy cipher with multiple users and Shadowsocks-Plugin are still rejected.
        let mut s = base();
        s.node.node_type = "Shadowsocks".into();
        s.node.cypher_method = "aes-256-cfb".into();
        s.node.transport_protocol = "tcp".into();
        s.users.push(user(2, "u2", "p2"));
        let err = build_config(&p, &[s], 10085, "a.log", KernelKind::Xrust).unwrap_err();
        assert!(err.contains("only one user"), "{}", err);

        let mut s = base();
        s.node.node_type = "Shadowsocks-Plugin".into();
        s.node.cypher_method = "aes-256-gcm".into();
        s.node.transport_protocol = "ws".into();
        let err = build_config(&p, &[s], 10085, "a.log", KernelKind::Xrust).unwrap_err();
        assert!(err.contains("node type"), "{}", err);
    }

    #[test]
    fn xrust_shadowsocks_bakes_clients() {
        let p = panel();
        let node = NodeInfo {
            node_type: "Shadowsocks".into(),
            node_id: 7,
            port: 8388,
            cypher_method: "aes-256-gcm".into(),
            transport_protocol: "tcp".into(),
            ..Default::default()
        };
        let specs = vec![NodeSpec {
            tag: "Shadowsocks_0.0.0.0_8388".into(),
            node,
            panel_type: "V2board".into(),
            controller: ControllerConfig::default(),
            cert_files: None,
            users: vec![user(1, "u1", "pw1"), user(2, "u2", "pw2")],
        }];
        let cfg = build_config(&p, &specs, 10085, "a.log", KernelKind::Xrust).unwrap();
        let s = &cfg["inbounds"][1]["settings"];
        assert_eq!(s["method"], "aes-256-gcm");
        assert!(s.get("password").is_none());
        assert_eq!(s["clients"][0]["method"], "aes-256-gcm");
        assert_eq!(s["clients"][0]["password"], "pw1");
        assert_eq!(s["clients"][1]["password"], "pw2");

        // SS2022: master PSK stays in `password`, each client gets base64 of the truncated user key.
        let node22 = NodeInfo {
            node_type: "Shadowsocks".into(),
            node_id: 8,
            port: 8389,
            cypher_method: "2022-blake3-aes-128-gcm".into(),
            server_key: "MASTER".into(),
            transport_protocol: "tcp".into(),
            ..Default::default()
        };
        let specs22 = vec![NodeSpec {
            tag: "Shadowsocks_0.0.0.0_8389".into(),
            node: node22,
            panel_type: "V2board".into(),
            controller: ControllerConfig::default(),
            cert_files: None,
            users: vec![user(1, "0123456789abcdef", "0123456789abcdef")],
        }];
        let cfg = build_config(&p, &specs22, 10085, "a.log", KernelKind::Xrust).unwrap();
        let s = &cfg["inbounds"][1]["settings"];
        assert_eq!(s["password"], "MASTER");
        assert!(s["clients"][0].get("method").is_none());
        assert_eq!(s["clients"][0]["password"], "MDEyMzQ1Njc4OWFiY2RlZg==");
    }

    #[test]
    fn xrust_filters_routing_rules() {
        let dir = std::env::temp_dir().join(format!("xrayr-xrust-route-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let route_path = dir.join("route.json");
        let node_tag = "V2ray_0.0.0.0_443";
        std::fs::write(
            &route_path,
            json!({
                "rules": [
                    // unknown matcher (`protocol`) would become a catch-all in X-Rust -> dropped
                    {"type": "field", "protocol": ["bittorrent"], "outboundTag": node_tag},
                    // unknown outbound tag -> dropped
                    {"type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "block"},
                    // supported rule -> kept
                    {"type": "field", "domain": ["domain:example.com"], "outboundTag": node_tag}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let mut p = panel();
        p.route_config_path = route_path.display().to_string();
        let specs = vec![NodeSpec {
            tag: node_tag.into(),
            node: NodeInfo {
                node_type: "V2ray".into(),
                node_id: 1,
                port: 443,
                transport_protocol: "ws".into(),
                ..Default::default()
            },
            panel_type: "V2board".into(),
            controller: ControllerConfig::default(),
            cert_files: None,
            users: vec![user(1, "11111111-1111-1111-1111-111111111111", "pw")],
        }];
        let cfg = build_config(&p, &specs, 10085, "a.log", KernelKind::Xrust).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["outboundTag"], "api");
        assert_eq!(rules[1]["domain"][0], "domain:example.com");
        // Xray-core keeps every rule untouched.
        let cfg_xray = build_config(&p, &specs, 10085, "a.log", KernelKind::Xray).unwrap();
        assert_eq!(cfg_xray["routing"]["rules"].as_array().unwrap().len(), 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn xrust_rejects_ss2022_chacha_multiuser_but_keeps_xray_core() {
        let p = panel();
        let node = NodeInfo {
            node_type: "Shadowsocks".into(),
            node_id: 12,
            port: 8388,
            cypher_method: "2022-blake3-chacha20-poly1305".into(),
            server_key: "MASTER".into(),
            transport_protocol: "tcp".into(),
            ..Default::default()
        };
        let spec = NodeSpec {
            tag: "Shadowsocks_0.0.0.0_8388".into(),
            node,
            panel_type: "V2board".into(),
            controller: ControllerConfig::default(),
            cert_files: None,
            users: vec![user(1, "0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef")],
        };
        // X-Rust only supports AES BLAKE3 methods for SS2022 multi-user.
        let err = build_config(&p, &[spec.clone()], 10085, "a.log", KernelKind::Xrust).unwrap_err();
        assert!(err.contains("2022-blake3-chacha20-poly1305"), "{}", err);
        assert!(err.contains("aes-128-gcm"), "{}", err);
        // Xray-core still accepts the same node unchanged.
        assert!(build_config(&p, &[spec], 10085, "a.log", KernelKind::Xray).is_ok());
    }

    #[test]
    fn xrust_single_user_classic_shadowsocks_keeps_email_for_remove_user() {
        let p = panel();
        let node = NodeInfo {
            node_type: "Shadowsocks".into(),
            node_id: 13,
            port: 8388,
            cypher_method: "aes-256-cfb".into(),
            transport_protocol: "tcp".into(),
            ..Default::default()
        };
        let spec = NodeSpec {
            tag: "Shadowsocks_0.0.0.0_8388".into(),
            node,
            panel_type: "V2board".into(),
            controller: ControllerConfig::default(),
            cert_files: None,
            users: vec![user(1, "u1", "single-password")],
        };
        let cfg = build_config(&p, &[spec], 10085, "a.log", KernelKind::Xrust).unwrap();
        let s = &cfg["inbounds"][1]["settings"];
        assert_eq!(s["method"], "aes-256-cfb");
        assert_eq!(s["password"], "single-password");
        assert!(s.get("clients").is_none());
        assert_eq!(s["email"], "Shadowsocks_0.0.0.0_8388|u@example.com|1");
    }
}
