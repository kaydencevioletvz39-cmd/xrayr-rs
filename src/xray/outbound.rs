//! Outbound config builder. Port of `service/controller/outboundbuilder.go`.

use crate::api::NodeInfo;
use crate::config::ControllerConfig;
use serde_json::{json, Map, Value};

/// Build the freedom outbound matching an inbound tag. The dispatcher of the Go fork routes by
/// inbound tag to the outbound with the same tag; in a static config we simply rely on the
/// default (first) outbound while also emitting one freedom outbound per node for parity and for
/// routing rules that reference node tags.
pub fn build_outbound(config: &ControllerConfig, node: &NodeInfo, tag: &str) -> Value {
    let domain_strategy = if config.enable_dns {
        if !config.dns_type.is_empty() {
            config.dns_type.clone()
        } else {
            "UseIP".to_string()
        }
    } else {
        "Asis".to_string()
    };
    let mut settings = Map::new();
    settings.insert("domainStrategy".into(), json!(domain_strategy));
    if node.node_type == "dokodemo-door" {
        let port = node.port.saturating_sub(1);
        settings.insert("redirect".into(), json!(format!("127.0.0.1:{}", port)));
    }
    json!({
        "protocol": "freedom",
        "tag": tag,
        "sendThrough": config.send_ip,
        "settings": Value::Object(settings),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freedom_outbound_defaults() {
        let cfg = ControllerConfig::default();
        let mut n = NodeInfo::default();
        n.node_type = "V2ray".into();
        let v = build_outbound(&cfg, &n, "tag");
        assert_eq!(v["protocol"], "freedom");
        assert_eq!(v["sendThrough"], "0.0.0.0");
        assert_eq!(v["settings"]["domainStrategy"], "Asis");

        let mut cfg2 = ControllerConfig::default();
        cfg2.enable_dns = true;
        cfg2.dns_type = "UseIPv4".into();
        let v = build_outbound(&cfg2, &n, "tag");
        assert_eq!(v["settings"]["domainStrategy"], "UseIPv4");

        n.node_type = "dokodemo-door".into();
        n.port = 10001;
        let v = build_outbound(&cfg, &n, "dokodemo");
        assert_eq!(v["settings"]["redirect"], "127.0.0.1:10000");
    }
}
