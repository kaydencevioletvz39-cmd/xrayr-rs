//! Inbound config builder. Port of `service/controller/inboundbuilder.go`.

use crate::api::NodeInfo;
use crate::config::{CertConfig, ControllerConfig, FallBackConfig, RealityConfig};
use crate::xray::user::{
    canonical_ss2022_method, cipher_from_string, is_ss2022, ss2022_key_len, ss2022_multi_user_supported,
    unsupported_shadowsocks_method_code, validate_ss2022_protocol_key, Ss2022Error,
};
use crate::xray::proto::CIPHER_UNKNOWN;
use base64::Engine;
use rand::RngCore;
use serde_json::{json, Map, Value};

/// Map the panel's transport name to the Xray `network` value.
pub fn transport_protocol_build(p: &str) -> Result<&'static str, String> {
    match p.to_lowercase().as_str() {
        "tcp" => Ok("tcp"),
        "kcp" | "mkcp" => Ok("mkcp"),
        "ws" | "websocket" => Ok("websocket"),
        "h2" | "http" => Ok("http"),
        "ds" | "domainsocket" => Ok("domainsocket"),
        "quic" => Ok("quic"),
        "grpc" | "gun" => Ok("grpc"),
        "httpupgrade" => Ok("httpupgrade"),
        // Xboard labels this transport "xhttp"; Xray-core 1.8.x calls it "splithttp".
        "splithttp" | "xhttp" => Ok("splithttp"),
        other => Err(format!("Config: unknown transport protocol: {}", other)),
    }
}

fn build_fallbacks(configs: &[FallBackConfig]) -> Result<Vec<Value>, String> {
    if configs.is_empty() {
        return Err("you must provide FallBackConfigs".into());
    }
    let mut out = Vec::with_capacity(configs.len());
    for c in configs {
        if c.dest.is_empty() {
            return Err("dest is required for fallback failed".into());
        }
        out.push(json!({
            "name": c.sni,
            "alpn": c.alpn,
            "path": c.path,
            "dest": Value::String(c.dest.clone()),
            "xver": c.proxy_protocol_ver,
        }));
    }
    Ok(out)
}

fn random_bytes() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

fn reality_settings(show: bool, r: &RealityConfig) -> Value {
    json!({
        "show": show,
        "dest": r.dest,
        "xver": r.proxy_protocol_ver,
        "serverNames": r.server_names,
        "privateKey": r.private_key,
        "minClientVer": r.min_client_ver,
        "maxClientVer": r.max_client_ver,
        "maxTimeDiff": r.max_time_diff,
        "shortIds": r.short_ids,
    })
}

fn reality_from_api(r: &crate::api::RealityConfig) -> RealityConfig {
    RealityConfig {
        show: false,
        dest: r.dest.clone(),
        proxy_protocol_ver: r.proxy_protocol_ver,
        server_names: r.server_names.clone(),
        private_key: r.private_key.clone(),
        min_client_ver: r.min_client_ver.clone(),
        max_client_ver: r.max_client_ver.clone(),
        max_time_diff: r.max_time_diff,
        short_ids: r.short_ids.clone(),
    }
}

/// Build a single inbound JSON object for a node.
///
/// `cert_files` is `Some((cert_path, key_path))` when TLS is enabled and the certificate
/// has already been resolved (file / ACME) by the cert manager.
pub fn build_inbound(
    config: &ControllerConfig,
    node: &NodeInfo,
    tag: &str,
    cert_files: Option<(String, String)>,
) -> Result<Value, String> {
    let mut inbound = Map::new();

    // Listen address
    if node.node_type == "Shadowsocks-Plugin" {
        inbound.insert("listen".into(), json!("127.0.0.1"));
    } else if !config.listen_ip.is_empty() {
        inbound.insert("listen".into(), json!(config.listen_ip));
    }
    inbound.insert("port".into(), json!(node.port));
    inbound.insert("tag".into(), json!(tag));
    inbound.insert(
        "sniffing".into(),
        json!({
            "enabled": !config.disable_sniffing,
            "destOverride": ["http", "tls", "quic", "fakedns"],
        }),
    );

    // Protocol & settings
    let proxy_protocol = config.enable_proxy_protocol || node.accept_proxy_protocol;
    let (protocol, settings) = match node.node_type.as_str() {
        "V2ray" | "Vmess" | "Vless" => {
            if node.enable_vless || (node.node_type == "Vless" && node.node_type != "Vmess") {
                let mut s = Map::new();
                s.insert("decryption".into(), json!("none"));
                if config.enable_fallback {
                    let fallbacks = build_fallbacks(&config.fall_back_configs)?;
                    s.insert("fallbacks".into(), Value::Array(fallbacks));
                }
                ("vless", Value::Object(s))
            } else {
                ("vmess", json!({}))
            }
        }
        "Trojan" => {
            let mut s = Map::new();
            s.insert("clients".into(), json!([]));
            if config.enable_fallback {
                let fallbacks = build_fallbacks(&config.fall_back_configs)?;
                s.insert("fallbacks".into(), Value::Array(fallbacks));
            }
            ("trojan", Value::Object(s))
        }
        "Shadowsocks" | "Shadowsocks-Plugin" => {
            // P1-9 preflight. Official v1.8.20 accepts only canonical lowercase method names, while
            // panels may use mixed ASCII case. Normalize SS2022 names to that canonical spelling
            // (ASCII only, no aliases); classic known ciphers keep their historical lowercase form.
            let cipher = match canonical_ss2022_method(&node.cypher_method) {
                Some(canonical) => canonical.to_string(),
                None => node.cypher_method.to_ascii_lowercase(),
            };
            if canonical_ss2022_method(&node.cypher_method).is_none() && cipher_from_string(&cipher) == CIPHER_UNKNOWN {
                // Never emit an unknown cipher as if it were classic Shadowsocks. The error carries
                // only a fixed category, never the raw/untrusted method text.
                return Err(format!(
                    "{}: unsupported Shadowsocks method for node type {}",
                    unsupported_shadowsocks_method_code(&node.cypher_method),
                    node.node_type
                ));
            }
            let mut s = Map::new();
            s.insert("method".into(), json!(cipher.clone()));
            s.insert("network".into(), json!("tcp,udp"));
            s.insert("ivCheck".into(), json!(!config.disable_iv_check));
            if is_ss2022(&cipher) {
                // XrayR always builds an SS2022 inbound as a multi-user service (dynamic AddUser via
                // gRPC). Fixed official v1.8.20 rejects ChaCha20 in that mode, so fail generation
                // closed with actionable advice instead of producing a config the kernel refuses or
                // a node that starts but cannot carry the desired users.
                if !ss2022_multi_user_supported(&cipher) {
                    let err = Ss2022Error::MultiUserUnsupported;
                    return Err(format!("{}: {} (node type {})", err.code(), err.guidance(), node.node_type));
                }
                // Validate the node's server PSK with the same strict canonical-base64/exact-length/
                // placeholder rules as user PSKs. Missing, malformed, wrong-length, padded-example or
                // zero/repeated keys never reach the official parser. The validated canonical string
                // is emitted unchanged (no re-encoding to a different credential).
                validate_ss2022_protocol_key(&node.server_key, &cipher).map_err(|err| {
                    format!("{}: invalid SS2022 server_key for node type {} ({})", err.code(), node.node_type, err.guidance())
                })?;
                // Multi-user server PSK in `password`; one random placeholder client is required by
                // the dynamic service. Its decoded size is exactly the method's key size (16 bytes
                // for AES-128-GCM, 32 for AES-256-GCM); never rely on official truncation/leniency.
                let key_len = ss2022_key_len(&cipher).expect("validated canonical SS2022 method has a key length");
                let b = random_bytes();
                s.insert("password".into(), json!(node.server_key));
                s.insert(
                    "clients".into(),
                    json!([{
                        "method": "",
                        "password": base64::engine::general_purpose::STANDARD.encode(&b[..key_len]),
                        "level": 0,
                        "email": "",
                    }]),
                );
            } else {
                // Classic shadowsocks: a random password ensures the default single user is unusable;
                // real users are added later through the gRPC API with their own cipher.
                let b = random_bytes();
                s.insert("password".into(), json!(hex::encode(b)));
                s.insert("level".into(), json!(0));
                s.insert("email".into(), json!(""));
            }
            ("shadowsocks", Value::Object(s))
        }
        "dokodemo-door" => (
            "dokodemo-door",
            json!({
                "address": "v1.mux.cool",
                "network": ["tcp", "udp"],
            }),
        ),
        other => {
            return Err(format!(
                "unsupported node type: {}, Only support: V2ray, Trojan, Shadowsocks, and Shadowsocks-Plugin",
                other
            ))
        }
    };
    inbound.insert("protocol".into(), json!(protocol));
    inbound.insert("settings".into(), settings);

    // Stream settings
    let network = transport_protocol_build(&node.transport_protocol)?;
    let mut stream = Map::new();
    stream.insert("network".into(), json!(network));

    match network {
        "tcp" => {
            let mut tcp = Map::new();
            tcp.insert("acceptProxyProtocol".into(), json!(proxy_protocol));
            if let Some(h) = &node.header {
                if !h.is_null() {
                    tcp.insert("header".into(), h.clone());
                }
            }
            stream.insert("tcpSettings".into(), Value::Object(tcp));
        }
        "websocket" => {
            stream.insert(
                "wsSettings".into(),
                json!({
                    "acceptProxyProtocol": proxy_protocol,
                    "host": node.host,
                    "path": node.path,
                    "headers": { "Host": node.host },
                }),
            );
        }
        "http" => {
            let mut http = Map::new();
            http.insert("host".into(), json!([node.host]));
            http.insert("path".into(), json!(node.path));
            http.insert("method".into(), json!(node.method));
            if let Some(h) = &node.http_headers {
                if !h.is_null() {
                    http.insert("headers".into(), h.clone());
                }
            }
            stream.insert("httpSettings".into(), Value::Object(http));
        }
        "grpc" => {
            stream.insert(
                "grpcSettings".into(),
                json!({
                    "serviceName": node.service_name,
                    "authority": node.authority,
                }),
            );
        }
        "quic" => {
            let mut quic = Map::new();
            if let Some(h) = &node.header {
                if !h.is_null() {
                    quic.insert("header".into(), h.clone());
                }
            }
            quic.insert("security".into(), json!(node.security));
            quic.insert("key".into(), json!(node.key));
            stream.insert("quicSettings".into(), Value::Object(quic));
        }
        "httpupgrade" => {
            stream.insert(
                "httpupgradeSettings".into(),
                json!({
                    "headers": node.headers,
                    "path": node.path,
                    "host": node.host,
                    "acceptProxyProtocol": proxy_protocol,
                }),
            );
        }
        "splithttp" => {
            stream.insert(
                "splithttpSettings".into(),
                json!({
                    "path": node.path,
                    "host": node.host,
                }),
            );
        }
        _ => {}
    }

    // TLS / REALITY
    let mut is_reality = false;
    if config.disable_local_reality_config {
        if let (Some(r), true) = (&node.reality_config, node.enable_reality) {
            is_reality = true;
            stream.insert("security".into(), json!("reality"));
            let rc = reality_from_api(r);
            let show = config.reality_configs.as_ref().map(|c| c.show).unwrap_or(false);
            stream.insert("realitySettings".into(), reality_settings(show, &rc));
        }
    } else if config.enable_reality && config.reality_configs.is_some() {
        is_reality = true;
        stream.insert("security".into(), json!("reality"));
        let rc = config.reality_configs.as_ref().unwrap();
        stream.insert("realitySettings".into(), reality_settings(rc.show, rc));
    }

    let cert_config: &CertConfig = &config.cert_config;
    if !is_reality && node.enable_tls && cert_config.cert_mode != "none" {
        stream.insert("security".into(), json!("tls"));
        let (cert_file, key_file) = match cert_files {
            Some((c, k)) => (c, k),
            None => return Err("TLS is enabled but certificate files were not resolved".into()),
        };
        stream.insert(
            "tlsSettings".into(),
            json!({
                "rejectUnknownSni": cert_config.reject_unknown_sni,
                "certificates": [{
                    "certificateFile": cert_file,
                    "keyFile": key_file,
                    "ocspStapling": 3600,
                }],
            }),
        );
    }

    if network != "tcp" && network != "websocket" && proxy_protocol {
        stream.insert("sockopt".into(), json!({ "acceptProxyProtocol": true }));
    }

    inbound.insert("streamSettings".into(), Value::Object(stream));
    Ok(Value::Object(inbound))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(ty: &str) -> NodeInfo {
        NodeInfo {
            node_type: ty.into(),
            port: 443,
            transport_protocol: "tcp".into(),
            ..Default::default()
        }
    }

    #[test]
    fn vmess_ws_tls_inbound() {
        let mut cfg = ControllerConfig::default();
        cfg.cert_config.cert_mode = "file".into();
        let mut n = node("V2ray");
        n.transport_protocol = "ws".into();
        n.host = "example.com".into();
        n.path = "/ws".into();
        n.enable_tls = true;
        let v = build_inbound(&cfg, &n, "V2ray_0.0.0.0_443", Some(("/c.pem".into(), "/k.pem".into()))).unwrap();
        assert_eq!(v["listen"], "0.0.0.0");
        assert_eq!(v["port"], 443);
        assert_eq!(v["protocol"], "vmess");
        assert_eq!(v["streamSettings"]["network"], "websocket");
        assert_eq!(v["streamSettings"]["security"], "tls");
        assert_eq!(v["streamSettings"]["wsSettings"]["headers"]["Host"], "example.com");
        assert_eq!(v["streamSettings"]["tlsSettings"]["certificates"][0]["certificateFile"], "/c.pem");
        assert_eq!(v["streamSettings"]["tlsSettings"]["certificates"][0]["ocspStapling"], 3600);
        assert_eq!(v["sniffing"]["enabled"], true);
    }

    #[test]
    fn vless_reality_local_config() {
        let mut cfg = ControllerConfig::default();
        cfg.enable_reality = true;
        cfg.reality_configs = Some(RealityConfig {
            show: true,
            dest: "www.amazon.com:443".into(),
            proxy_protocol_ver: 0,
            server_names: vec!["www.amazon.com".into()],
            private_key: "PRIV".into(),
            min_client_ver: String::new(),
            max_client_ver: String::new(),
            max_time_diff: 0,
            short_ids: vec!["".into(), "0123456789abcdef".into()],
        });
        let mut n = node("Vless");
        n.enable_vless = true;
        n.vless_flow = "xtls-rprx-vision".into();
        let v = build_inbound(&cfg, &n, "tag", None).unwrap();
        assert_eq!(v["protocol"], "vless");
        assert_eq!(v["settings"]["decryption"], "none");
        assert_eq!(v["streamSettings"]["security"], "reality");
        assert_eq!(v["streamSettings"]["realitySettings"]["dest"], "www.amazon.com:443");
        assert_eq!(v["streamSettings"]["realitySettings"]["shortIds"][1], "0123456789abcdef");
    }

    #[test]
    fn trojan_fallbacks_and_grpc() {
        let mut cfg = ControllerConfig::default();
        cfg.enable_fallback = true;
        cfg.fall_back_configs = vec![FallBackConfig {
            sni: String::new(),
            alpn: String::new(),
            path: String::new(),
            dest: "80".into(),
            proxy_protocol_ver: 0,
        }];
        cfg.cert_config.cert_mode = "file".into();
        let mut n = node("Trojan");
        n.enable_tls = true;
        n.transport_protocol = "grpc".into();
        n.service_name = "grpcsvc".into();
        let v = build_inbound(&cfg, &n, "tag", Some(("c".into(), "k".into()))).unwrap();
        assert_eq!(v["protocol"], "trojan");
        assert_eq!(v["settings"]["fallbacks"][0]["dest"], "80");
        assert_eq!(v["streamSettings"]["network"], "grpc");
        assert_eq!(v["streamSettings"]["grpcSettings"]["serviceName"], "grpcsvc");
    }

    #[test]
    fn shadowsocks_random_password_and_ss2022_clients() {
        let cfg = ControllerConfig::default();
        let mut n = node("Shadowsocks");
        n.cypher_method = "aes-256-gcm".into();
        let v = build_inbound(&cfg, &n, "tag", None).unwrap();
        assert_eq!(v["protocol"], "shadowsocks");
        assert_eq!(v["settings"]["method"], "aes-256-gcm");
        assert_eq!(v["settings"]["password"].as_str().unwrap().len(), 64);
        assert_eq!(v["settings"]["ivCheck"], true);

        n.cypher_method = "2022-blake3-aes-256-gcm".into();
        // P1-9: the old "SERVERKEY" fixture was a placeholder that only failed later inside the
        // official binary. Generation now accepts only a canonical exact-length protocol PSK.
        let valid_key = "MjQ5MjBkZWNmODNmNjk2MGI4MGY3MzdhMjhlZWFmYzE="; // 32 decoded bytes (Xboard md5-prefix form)
        n.server_key = valid_key.into();
        let v = build_inbound(&cfg, &n, "tag", None).unwrap();
        assert_eq!(v["settings"]["password"], valid_key);
        assert_eq!(v["settings"]["clients"][0]["method"], "");
        assert_eq!(v["settings"]["clients"][0]["password"].as_str().unwrap().len(), 44);
        // Placeholder/malformed server keys are rejected at generation with a safe fixed reason.
        n.server_key = "SERVERKEY".into();
        let err = build_inbound(&cfg, &n, "tag", None).unwrap_err();
        assert!(err.contains("ss2022_key_not_canonical_base64") && !err.contains("SERVERKEY"), "{err}");
        // AES-128 placeholder is a canonical 16-byte random key (24 base64 chars), never 32 bytes
        // relying on official leniency.
        n.cypher_method = "2022-blake3-aes-128-gcm".into();
        n.server_key = "MjQ5MjBkZWNmODNmNjk2MA==".into(); // 16 decoded bytes
        let v = build_inbound(&cfg, &n, "tag", None).unwrap();
        assert_eq!(v["settings"]["password"], n.server_key);
        assert_eq!(v["settings"]["clients"][0]["password"].as_str().unwrap().len(), 24);
        // Official v1.8.20 multi-user does not support ChaCha20; generation rejects with advice.
        n.cypher_method = "2022-blake3-chacha20-poly1305".into();
        let err = build_inbound(&cfg, &n, "tag", None).unwrap_err();
        assert!(err.contains("multi_user_use_aes_128_or_256_gcm"), "{err}");
        assert!(!err.contains(&n.server_key), "error leaked server key: {err}");
    }

    #[test]
    fn ss_plugin_listens_localhost() {
        let cfg = ControllerConfig::default();
        let mut n = node("Shadowsocks-Plugin");
        n.cypher_method = "aes-128-gcm".into();
        let v = build_inbound(&cfg, &n, "tag", None).unwrap();
        assert_eq!(v["listen"], "127.0.0.1");
    }

    #[test]
    fn dokodemo_inbound() {
        let cfg = ControllerConfig::default();
        let n = node("dokodemo-door");
        let v = build_inbound(&cfg, &n, "tag", None).unwrap();
        assert_eq!(v["protocol"], "dokodemo-door");
        assert_eq!(v["settings"]["address"], "v1.mux.cool");
        assert_eq!(v["settings"]["network"][1], "udp");
    }

    #[test]
    fn xhttp_transport_maps_to_splithttp() {
        assert_eq!(transport_protocol_build("xhttp").unwrap(), "splithttp");
        assert_eq!(transport_protocol_build("splithttp").unwrap(), "splithttp");
    }

    #[test]
    fn node_proxy_protocol_flag_enables_accept_proxy_protocol() {
        let cfg = ControllerConfig::default();
        let mut n = node("V2ray");
        n.accept_proxy_protocol = true;

        n.transport_protocol = "ws".into();
        let v = build_inbound(&cfg, &n, "tag", None).unwrap();
        assert_eq!(v["streamSettings"]["wsSettings"]["acceptProxyProtocol"], true);

        n.transport_protocol = "tcp".into();
        let v = build_inbound(&cfg, &n, "tag", None).unwrap();
        assert_eq!(v["streamSettings"]["tcpSettings"]["acceptProxyProtocol"], true);
    }
}
