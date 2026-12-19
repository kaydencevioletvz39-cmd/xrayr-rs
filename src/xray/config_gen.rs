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
    // P1-12: every freshly built effective/candidate/S6 config passes this single boundary.
    // Explicit `none` is never rewritten to the default, but it must not silently degrade the
    // official access-log-driven capabilities either. Restart/rollback reuse is warned separately
    // by the reload executor, so this stays one warning per built config, never per connection.
    crate::config::warn_if_access_log_disabled(panel.log_level(), "xray_config_build");
    let mut inbounds: Vec<Value> = Vec::new();
    let mut outbounds: Vec<Value> = Vec::new();
    // Forced routes for internally generated inbounds. They are emitted before any user rule so
    // a user catch-all cannot hijack the Shadowsocks-Plugin forwarding path.
    let mut forced_rules: Vec<Value> = Vec::new();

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
            let mut dokodemo_inbound = build_inbound(&spec.controller, &dokodemo, &dtag, spec.cert_files.clone())?;
            // Official Xray-core's inbound mux server intercepts any connection whose destination
            // is the "v1.mux.cool" sentinel *before* routing runs (common/mux/server.go Dispatch).
            // The forwarding inbound is not a mux listener, so replace the builder's sentinel with
            // a normal address; the freedom outbound's `settings.redirect` below rewrites the
            // target to 127.0.0.1:<inner SS port> anyway.
            if let Some(settings) = dokodemo_inbound.get_mut("settings").and_then(Value::as_object_mut) {
                settings.insert("address".into(), json!("127.0.0.1"));
            }
            inbounds.push(dokodemo_inbound);
            outbounds.push(build_outbound(&spec.controller, &dokodemo, &dtag));
            // The outer dokodemo-door inbound must go to its own freedom outbound, which is the
            // only one carrying `settings.redirect` to the internal Shadowsocks inbound.
            forced_rules.push(json!({
                "type": "field",
                "inboundTag": [dtag],
                "outboundTag": dtag,
            }));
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

    // Routing: api rule first, then forced SS-Plugin redirect rules, then user rules from route.json.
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
    rules.extend(forced_rules);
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

    #[test]
    fn ss_plugin_forced_rules_precede_user_rules_and_preserve_normal_nodes() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "xrayr-config-gen-route-order-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("route.json"),
            r#"{
                "domainStrategy": "AsIs",
                "rules": [
                    { "type": "field", "network": "tcp,udp", "outboundTag": "user-direct" },
                    { "type": "field", "inboundTag": ["keep-me"], "outboundTag": "user-direct" }
                ]
            }"#,
        )
        .unwrap();
        let raw = crate::config::RawPanelConfig {
            routeconfigpath: Some("route.json".into()),
            ..Default::default()
        };
        let p = PanelConfig::from_raw(raw, dir.clone(), dir.join("config.yml"));

        let mut normal = NodeInfo {
            node_type: "V2ray".into(),
            port: 443,
            transport_protocol: "tcp".into(),
            ..Default::default()
        };
        normal.enable_tls = false;
        let plugin_node = |port: u32| NodeInfo {
            node_type: "Shadowsocks-Plugin".into(),
            port,
            transport_protocol: "tcp".into(),
            cypher_method: "aes-128-gcm".into(),
            ..Default::default()
        };
        let specs = vec![
            NodeSpec {
                tag: "V2ray_0.0.0.0_443".into(),
                node: normal,
                controller: ControllerConfig::default(),
                cert_files: None,
            },
            NodeSpec {
                tag: "Shadowsocks-Plugin_0.0.0.0_10000".into(),
                node: plugin_node(10000),
                controller: ControllerConfig::default(),
                cert_files: None,
            },
            NodeSpec {
                tag: "Shadowsocks-Plugin_0.0.0.0_20000".into(),
                node: plugin_node(20000),
                controller: ControllerConfig::default(),
                cert_files: None,
            },
        ];

        let cfg = build_config(&p, &specs, 10085, "access.log").unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let tag_a = dokodemo_tag("Shadowsocks-Plugin_0.0.0.0_10000");
        let tag_b = dokodemo_tag("Shadowsocks-Plugin_0.0.0.0_20000");
        assert_eq!(tag_a, "dokodemo-door_Shadowsocks-Plugin_0.0.0.0_10000+1");
        assert_eq!(tag_b, "dokodemo-door_Shadowsocks-Plugin_0.0.0.0_20000+1");

        // api rule, then one forced redirect rule per SS-Plugin node in spec order, then the
        // untouched user rules (including the catch-all) from route.json.
        assert_eq!(rules.len(), 5, "rules: {rules:?}");
        assert_eq!(rules[0]["inboundTag"], json!(["api"]));
        assert_eq!(rules[0]["outboundTag"], json!("api"));
        assert_eq!(rules[1], json!({"type": "field", "inboundTag": [tag_a.clone()], "outboundTag": tag_a.clone()}));
        assert_eq!(rules[2], json!({"type": "field", "inboundTag": [tag_b.clone()], "outboundTag": tag_b.clone()}));
        assert_eq!(rules[3], json!({"type": "field", "network": "tcp,udp", "outboundTag": "user-direct"}));
        assert_eq!(rules[4], json!({"type": "field", "inboundTag": ["keep-me"], "outboundTag": "user-direct"}));

        // Regular nodes keep their original output: no forced rule is emitted for them.
        assert!(!rules.iter().any(|r| r["inboundTag"] == json!(["V2ray_0.0.0.0_443"])));
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let redirect_of = |tag: &str| {
            outbounds
                .iter()
                .find(|o| o["tag"] == json!(tag))
                .and_then(|o| o["settings"]["redirect"].as_str().map(str::to_string))
        };
        assert_eq!(redirect_of(&tag_a).as_deref(), Some("127.0.0.1:10000"));
        assert_eq!(redirect_of(&tag_b).as_deref(), Some("127.0.0.1:20000"));
        assert_eq!(redirect_of("V2ray_0.0.0.0_443"), None);
        // The generated outer forwarding inbound must not keep the v1.mux.cool sentinel, which
        // official Xray-core intercepts before routing; normal inbounds are untouched.
        let inbounds = cfg["inbounds"].as_array().unwrap();
        let inbound_by_tag = |tag: &str| inbounds.iter().find(|i| i["tag"] == json!(tag)).unwrap();
        assert_eq!(inbound_by_tag(&tag_a)["protocol"], json!("dokodemo-door"));
        assert_eq!(inbound_by_tag(&tag_a)["settings"]["address"], json!("127.0.0.1"));
        assert_eq!(inbound_by_tag(&tag_b)["settings"]["address"], json!("127.0.0.1"));
        assert_eq!(inbound_by_tag(&tag_a)["port"], json!(10001));
        assert_eq!(inbound_by_tag(&tag_b)["port"], json!(20001));
        assert_eq!(
            inbound_by_tag("V2ray_0.0.0.0_443")["settings"],
            json!({}),
            "regular vmess inbound settings must be unchanged"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- P1-12: generated official Xray log level / explicit-none degradation WARN ----

    #[derive(Clone)]
    struct P12Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    struct P12Writer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for P12Capture {
        type Writer = P12Writer;
        fn make_writer(&'a self) -> Self::Writer {
            P12Writer(self.0.clone())
        }
    }
    impl std::io::Write for P12Writer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn capture_build_logs(emit: impl FnOnce()) -> String {
        use tracing_subscriber::layer::SubscriberExt as _;
        let bytes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_ansi(false)
                .with_writer(P12Capture(bytes.clone())),
        );
        tracing::subscriber::with_default(subscriber, emit);
        let captured = bytes.lock().unwrap().clone();
        String::from_utf8(captured).unwrap_or_default()
    }

    fn p12_panel(log_yaml: &str) -> PanelConfig {
        let yaml = format!("{log_yaml}Nodes: []\n");
        PanelConfig::from_yaml_str(&yaml, &PathBuf::from("config/config.yml")).unwrap()
    }

    #[test]
    fn p12_build_config_uses_effective_trimmed_level_and_keeps_access_path() {
        // (Log YAML fragment, expected raw config.json log.loglevel)
        let cases = [
            ("", "warning"),
            ("Log:\n", "warning"),
            ("Log:\n  AccessPath: custom-access.log\n", "warning"),
            ("Log:\n  Level: null\n", "warning"),
            ("Log:\n  Level: \"\"\n", "warning"),
            ("Log:\n  Level: \"   \"\n", "warning"),
            ("Log:\n  Level: \"  WaRnInG  \"\n", "warning"),
            ("Log:\n  Level: warning\n", "warning"),
            ("Log:\n  Level: \"  WARN  \"\n", "warn"),
            ("Log:\n  Level: \"  INFO  \"\n", "info"),
            ("Log:\n  Level: \"  DEBUG  \"\n", "debug"),
            ("Log:\n  Level: \"  ERROR  \"\n", "error"),
            ("Log:\n  Level: \"  NoNe  \"\n", "none"),
            // Unknown non-empty spellings use the same safe fallback official v1.8.20 already applied.
            ("Log:\n  Level: verbose\n", "warning"),
            ("Log:\n  Level: \" off \"\n", "warning"),
        ];
        for (log_yaml, expected) in cases {
            let p = p12_panel(log_yaml);
            let logs = capture_build_logs(|| {
                let cfg = build_config(&p, &[], 10085, "resolved/access.log").unwrap();
                assert_eq!(cfg["log"]["loglevel"], expected, "yaml={log_yaml:?}");
                assert_eq!(cfg["log"]["access"], "resolved/access.log", "yaml={log_yaml:?}");
                assert_eq!(cfg["log"]["error"], "", "yaml={log_yaml:?}");
                // The generated access path is independent of the level: explicit none keeps the
                // configured path (never silently rewritten), while the WARN below makes the loss visible.
                assert!(cfg["log"]["access"].as_str().is_some_and(|s| !s.is_empty()), "yaml={log_yaml:?}");
            });
            if expected == "none" {
                assert!(logs.contains("WARN"), "explicit none must emit WARN: {logs}");
                assert_eq!(
                    logs.matches("official Xray access log disabled by explicit Log.Level=none").count(),
                    1,
                    "exactly one warning per built config: {logs}"
                );
            } else {
                assert!(!logs.contains("official Xray access log disabled"), "only explicit none warns: yaml={log_yaml:?} logs={logs}");
            }
        }
    }

    #[test]
    fn p12_explicit_none_warning_is_fixed_secret_free_and_lists_degraded_capabilities() {
        let p = p12_panel("Log:\n  Level: \"  NoNe  \"\n  AccessPath: access.log\n");
        let logs = capture_build_logs(|| {
            let cfg = build_config(&p, &[], 10085, "D:/synthetic/access.log").unwrap();
            // Explicit none is preserved, never silently rewritten to the default warning.
            assert_eq!(cfg["log"]["loglevel"], "none");
            assert_eq!(cfg["log"]["access"], "D:/synthetic/access.log");
        });
        eprintln!("P12_CAPTURED_WARN_BEGIN\n{logs}P12_CAPTURED_WARN_END");
        for needle in [
            "WARN",
            "event=\"xray_access_log_disabled_explicit_none\"",
            "reason=\"log_level_explicit_none\"",
            "context=\"xray_config_build\"",
            "official Xray access log disabled by explicit Log.Level=none",
            "device limits (local and global)",
            "online-user statistics/reports",
            "access-driven audit/rule detection and illegal-behavior reporting",
            "access-event speed limiting/accounting",
            "Set Log.Level to warning (or another enabled level)",
        ] {
            assert!(logs.contains(needle), "missing {needle:?} in captured warning: {logs}");
        }
        assert_eq!(logs.matches("WARN").count(), 1, "one warning per build, not per connection: {logs}");
        // The fixed warning contains only static capability text and safe context; none of the
        // configured path or any other configuration scalar is echoed by the warning itself.
        let warning_lines: Vec<&str> = logs.lines().filter(|l| l.contains("official Xray access log disabled")).collect();
        assert_eq!(warning_lines.len(), 1);
        assert!(!warning_lines[0].contains("D:/synthetic/access.log"), "warning must not echo config paths: {warning_lines:?}");
    }
}
