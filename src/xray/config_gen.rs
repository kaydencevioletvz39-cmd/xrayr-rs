//! Full Xray-core `config.json` generation.
//!
//! The Go project embeds xray-core and mutates it in-process (AddInbound / AddOutbound /
//! AddUser). The Rust rewrite supervises an external `xray` binary, so every node is rendered
//! into one static config; users are still added/removed dynamically over gRPC.

use crate::api::NodeInfo;
use crate::config::{ControllerConfig, PanelConfig};
use crate::xray::inbound::build_inbound;
use crate::xray::outbound::build_outbound;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone)]
pub struct NodeSpec {
    pub tag: String,
    pub node: NodeInfo,
    pub controller: ControllerConfig,
    pub cert_files: Option<(String, String)>,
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
) -> Result<Value, String> {
    let mut inbounds: Vec<Value> = Vec::new();
    let mut outbounds: Vec<Value> = Vec::new();

    // Local API inbound (dokodemo-door routed to the api outbound tag "api").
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
            inbounds.push(build_inbound(&spec.controller, &spec.node, &spec.tag, spec.cert_files.clone())?);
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
            controller: ControllerConfig::default(),
            cert_files: None,
        }];
        let cfg = build_config(&p, &specs, 10085, "access.log").unwrap();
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
            controller: ControllerConfig::default(),
            cert_files: None,
        }];
        let cfg = build_config(&p, &specs, 10085, "access.log").unwrap();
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
}
