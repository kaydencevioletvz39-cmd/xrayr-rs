//! P1-9 contract tests: Shadowsocks-2022 UTF-8/key/method validation and fail-closed account building.
//!
//! These tests call only the public builders used by the controller and config generator. They were
//! first run unchanged against the frozen pre-fix binary/source to record RED evidence.

use base64::Engine;
use xrayr::api::{NodeInfo, UserInfo};
use xrayr::config::ControllerConfig;
use xrayr::xray::inbound::build_inbound;
use xrayr::xray::user::{bind_kernel_aliases, build_users, check_shadowsocks_password, cipher_from_string, is_ss2022};
use xrayr::xray::proto::{
    Shadowsocks2022User, User, CIPHER_AES_128_GCM, CIPHER_AES_256_GCM, CIPHER_UNKNOWN,
};
use prost::Message;

const TEST_KEY: &str = "9f4c2a7e1b8d6035c6a0e9f2d7b1438a5c2e6f019d4b7a3c8e1f5062b9d4a7c3";
const M128: &str = "2022-blake3-aes-128-gcm";
const M256: &str = "2022-blake3-aes-256-gcm";
const CHACHA: &str = "2022-blake3-chacha20-poly1305";
const U1: &str = "7f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15";
const U2: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Real Xboard formula: user_key = base64(substr(uuid, 0, N)) over the raw panel UUID bytes.
fn xboard_user_key(uuid: &str, n: usize) -> String {
    b64(&uuid.as_bytes()[..n])
}

/// Real Xboard server key formula: base64(substr(md5(created_at), 0, N)).
/// Independently precomputed: hashlib.md5(b"1700000000").hexdigest()
/// == "24920decf83f6960b80f737a28eeafc1"; ASCII hex prefix -> standard base64.
fn xboard_server_key(n: usize) -> String {
    match n {
        16 => "MjQ5MjBkZWNmODNmNjk2MA==".to_string(),
        32 => "MjQ5MjBkZWNmODNmNjk2MGI4MGY3MzdhMjhlZWFmYzE=".to_string(),
        _ => panic!("unsupported fixture size"),
    }
}

fn user(uid: i64, uuid: &str, passwd: &str, method: &str) -> UserInfo {
    let mut u = UserInfo {
        uid,
        email: format!("{uuid}@synthetic.invalid"),
        uuid: uuid.into(),
        passwd: passwd.into(),
        method: method.into(),
        ..Default::default()
    };
    bind_kernel_aliases("SSpanel", 41, TEST_KEY, std::slice::from_mut(&mut u)).unwrap();
    u
}

fn ss_node(node_type: &str, method: &str, server_key: &str) -> NodeInfo {
    NodeInfo {
        node_type: node_type.into(),
        node_id: 419,
        port: 443,
        transport_protocol: "tcp".into(),
        cypher_method: method.into(),
        server_key: server_key.into(),
        ..Default::default()
    }
}

fn decode_ss2022_user(user: &User) -> Shadowsocks2022User {
    let acc = user.account.as_ref().expect("account");
    assert_eq!(acc.r#type, xrayr::xray::proto::TYPE_SHADOWSOCKS_2022_USER);
    Shadowsocks2022User::decode(acc.value.as_slice()).unwrap()
}

#[test]
fn xboard_fixture_matches_upstream_source_formula() {
    // Cross-checked independently with Python hashlib.md5(b"1700000000").hexdigest().
    let hex = "24920decf83f6960b80f737a28eeafc1";
    assert_eq!(xboard_server_key(16), b64(&hex.as_bytes()[..16]));
    assert_eq!(xboard_server_key(16), "MjQ5MjBkZWNmODNmNjk2MA==");
    assert_eq!(xboard_server_key(32), "MjQ5MjBkZWNmODNmNjk2MGI4MGY3MzdhMjhlZWFmYzE=");
    assert_eq!(xboard_user_key(U1, 16), "N2YwZTZhMTEtOGMyZC00ZQ==");
    assert_eq!(xboard_user_key(U1, 32), "N2YwZTZhMTEtOGMyZC00ZTdiLTlhMzEtN2Q0YzJiOGU=");
}

#[test]
fn multibyte_utf8_credentials_are_rejected_without_panicking_or_slicing() {
    // Each pair exercises a byte length >= the protocol key length while a naive &str[..N] is not a
    // character boundary. The ASCII-prefix case is a valid boundary but still not a protocol key.
    let hostile = [
        ("密码密码密码密码密码密码", M256),       // 12 x 3 bytes = 36; offset 32 splits a code point
        ("密码密码密码密码密码密码密码密码", M128), // 24 x? -> 8 code points = 24 bytes; offset 16 splits
        ("a密b码c密d码e密f码g密h码i密j码k", M256),  // mixed widths, invalid offset 32
        ("abcdefghijklmnop密", M128),               // offset 16 is a boundary, but the key is not a key
        ("🔑🔑🔑🔑🔑🔑🔑🔑🔑", M256),                   // 4-byte code points = 36 bytes
    ];
    for (pw, method) in hostile {
        for panel in ["Xboard", "NewV2board", "v2board", "SSpanel", "V2raysocks"] {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                check_shadowsocks_password(panel, pw, method)
            }));
            let result = outcome.unwrap_or_else(|_| panic!("byte slicing panicked for panel={panel} method={method}"));
            let err = match result {
                Ok(v) => panic!("non-ASCII credential was accepted for panel={panel} method={method}: {v}"),
                Err(e) => e.to_string(),
            };
            assert!(!err.contains(pw), "error echoed raw credential: {err}");
            assert!(err.contains("ss2022_"), "error is not a fixed reason code: {err}");
        }
    }
}

#[test]
fn ss2022_method_is_ascii_case_insensitive_only_and_has_no_aliases() {
    for canonical in [M128, M256, CHACHA] {
        assert!(is_ss2022(canonical));
        assert!(is_ss2022(&canonical.to_uppercase()));
        assert!(is_ss2022(&canonical.replace("2022-blake3-", "2022-BLAKE3-")));
    }
    for not_ss2022 in [
        "2022-blake3-aes-192-gcm",
        "2022-blake3-aes-128-gcm ",
        " 2022-blake3-aes-128-gcm",
        "2022_blake3_aes_128_gcm",
        "2022-blake3-aes128-gcm",
        "2022-blake3-chacha20",
        "2022-bla\u{212a}e3-aes-128-gcm", // Unicode Kelvin sign must not fold into ASCII k
        "2022-blake3-aes-128-gcm-extra",
        "aes-128-gcm",
    ] {
        assert!(!is_ss2022(not_ss2022), "must not treat as SS2022: {not_ss2022}");
    }
    assert_eq!(cipher_from_string("AES-128-GCM"), CIPHER_AES_128_GCM);
    assert_eq!(cipher_from_string("aes-256-gcm"), CIPHER_AES_256_GCM);
    assert_eq!(cipher_from_string("2022-blake3-aes-192-gcm"), CIPHER_UNKNOWN);
}

#[test]
fn mixed_case_method_uses_the_same_key_length_and_derivation_as_canonical_lowercase() {
    for (method, variant) in [
        (M128, "2022-BLAKE3-AES-128-GCM"),
        (M128, "2022-blake3-AES-128-gcm"),
        (M128, "2022-Blake3-Aes-128-Gcm"),
        (M256, "2022-BLAKE3-AES-256-GCM"),
        (M256, "2022-blake3-AES-256-gcm"),
    ] {
        for panel in ["Xboard", "NewV2board", "V2board", "v2board", "xboard"] {
            let n = if method == M128 { 16 } else { 32 };
            let expected = xboard_user_key(U1, n);
            let got = check_shadowsocks_password(panel, U1, variant)
                .unwrap_or_else(|e| panic!("valid mixed-case {variant} on {panel} rejected: {e}"));
            assert_eq!(got, expected, "panel={panel} method={variant} must equal canonical lower-case derivation");
            assert_eq!(check_shadowsocks_password(panel, U1, method).unwrap(), expected);
            assert_eq!(base64::engine::general_purpose::STANDARD.decode(&got).unwrap().len(), n);
        }
    }
    // A UUID-shaped raw value is longer than both key sizes; the prefix length is method-defined.
    assert_ne!(xboard_user_key(U1, 16), xboard_user_key(U1, 32));
}

#[test]
fn v2board_family_accepts_only_ascii_printable_panel_credentials_and_real_prefixes() {
    for panel in ["Xboard", "NewV2board", "V2board"] {
        for (method, n) in [(M128, 16), (M256, 32)] {
            // Standard Xboard UUIDv4 (36 ASCII chars) is longer than the key; the prefix is Xboard's
            // documented userKey material (uuidToBase64), not a protocol key being truncated.
            let expected = xboard_user_key(U1, n);
            assert_eq!(check_shadowsocks_password(panel, U1, method).unwrap(), expected);
            assert_eq!(base64::engine::general_purpose::STANDARD.decode(&expected).unwrap(), &U1.as_bytes()[..n]);
            // A raw panel credential of exactly N printable ASCII bytes (no truncation at all).
            let exact = &"Zx9Qm2Lr7Vt4Kp8sNc3Wy6Hj1FdB5Gu0EaTzRk9PxQs"[..n];
            assert_eq!(check_shadowsocks_password(panel, exact, method).unwrap(), b64(exact.as_bytes()));
            // Missing/short, control/whitespace, colon and non-ASCII are never adapted or byte-sliced.
            for bad in ["", "short", "short-canary-12", &format!("{U1}\n"), &format!(" {U1}"), &format!("{U1}:"), "zero\u{0}pad-zero\u{0}pad-zero\u{0}pad", "密码密码密码密码密码密码", "éééééééééééééééééééé"] {
                let r = check_shadowsocks_password(panel, bad, method);
                assert!(r.is_err(), "panel={panel} method={method} accepted invalid raw panel credential of {} chars", bad.chars().count());
                let e = r.unwrap_err().to_string();
                assert!(e.contains("ss2022_"), "not a fixed reason code: {e}");
                if bad.chars().count() >= 8 && bad.is_ascii() {
                    assert!(!e.contains(bad), "error echoed raw credential: {e}");
                }
            }
        }
    }
}

#[test]
fn placeholder_and_malformed_protocol_keys_are_rejected_and_valid_keys_are_unchanged() {
    let k16 = xboard_server_key(16);
    let k32 = xboard_server_key(32);
    // Real Xboard server keys (base64 of md5-hex ASCII prefixes) must remain accepted even though
    // their entropy is far below a random 32-byte PSK; they are the panel's actual format.
    assert_eq!(check_shadowsocks_password("SSpanel", &k16, M128).unwrap(), k16);
    assert_eq!(check_shadowsocks_password("SSpanel", &k32, M256).unwrap(), k32);
    assert_eq!(check_shadowsocks_password("GoV2Panel", &k32, "2022-BLAKE3-AES-256-GCM").unwrap(), k32);
    let raw_random_bytes: Vec<u8> = (0..32u16).map(|i| (i as u8).wrapping_mul(0x1d).wrapping_add(0x83)).collect();
    let raw_random32 = b64(&raw_random_bytes);
    assert!(raw_random32.contains('/'), "fixture must exercise the standard alphabet's slash");
    assert_eq!(check_shadowsocks_password("V2raysocks", &raw_random32, M256).unwrap(), raw_random32);

    let z16 = b64(&[0u8; 16]);
    let z32 = b64(&[0u8; 32]);
    let same_byte16 = b64(&[0x41u8; 16]);
    let same_byte32 = b64(&[0x5au8; 32]);
    let example32 = b64(b"SERVERKEY00000000000000000000000");
    let example16 = b64(b"YOUR_KEY_HERE_16");
    let repeated16 = b64(b"abcdefghabcdefgh");
    let repeated32 = b64(b"0123456789abcdef0123456789abcdef");
    let sequential32 = b64(b"abcdefghijklmnopqrstuvwxyz012345");
    for (method, bads) in [
        (M256, vec![
            "".to_string(), "SERVERKEY".to_string(), k16.clone(), k16.trim_end_matches('=').to_string(),
            format!("{k32}\n"), format!(" {k32}"), format!("{k32} "), format!("{}\n{}", &k32[..22], &k32[22..]),
            raw_random32.replace('+', "-").replace('/', "_"), raw_random32.trim_end_matches('=').to_string(),
            z16.clone(), z32.clone(), same_byte32.clone(), example32.clone(), repeated32.clone(), sequential32.clone(),
            "password".into(), "not-base64-at-all-not-base64-at-all-000".into(), "A".repeat(42),
        ]),
        (M128, vec![
            "".to_string(), "SERVERKEY".to_string(), k32.clone(), z32.clone(), z16.clone(),
            same_byte16.clone(), example16.clone(), repeated16.clone(), "0123456789abcdef".into(),
            raw_random32.replace('+', "-").replace('/', "_"), k16.trim_end_matches('=').to_string(), "A".repeat(22),
        ]),
    ] {
        for bad in bads {
            let r = check_shadowsocks_password("SSpanel", &bad, method);
            assert!(r.is_err(), "method={method} accepted unsafe/malformed protocol key of {} chars", bad.chars().count());
            let e = r.unwrap_err().to_string();
            assert!(e.contains("ss2022_key_"), "wrong reason class: {e}");
            if bad.len() >= 8 {
                assert!(!e.contains(&bad), "error echoed raw key material: {e}");
            }
        }
    }
}

#[test]
fn chacha20_is_explicitly_unsupported_for_xrayr_dynamic_multiuser() {
    let raw32 = b64(&[0x37u8; 32]);
    for panel in ["SSpanel", "Xboard"] {
        let cred = if panel == "Xboard" { U1 } else { raw32.as_str() };
        let err = check_shadowsocks_password(panel, cred, CHACHA).unwrap_err().to_string();
        assert!(err.contains("multi_user_use_aes_128_or_256_gcm"), "must advise the supported AES methods: {err}");
        assert!(!err.contains(cred) && !err.contains(CHACHA), "error leaked raw input: {err}");
        let upper = check_shadowsocks_password(panel, cred, "2022-BLAKE3-CHACHA20-POLY1305").unwrap_err().to_string();
        assert!(upper.contains("multi_user_use_aes_128_or_256_gcm"), "{upper}");
    }
}

#[test]
fn build_users_rejects_the_whole_batch_when_any_ss2022_user_is_invalid() {
    let good = user(7202, U2, U2, M256);
    let short = user(7201, "short-canary-12", "short-canary-12", M256);
    let unicode = user(7203, "密码密码密码密码密码密码", "密码密码密码密码密码密码", M256);
    let zero = user(7204, &"0".repeat(36), &"0".repeat(36), M256);
    let node = ss_node("Shadowsocks", M256, &xboard_server_key(32));
    for users in [
        vec![good.clone(), short.clone()],
        vec![short.clone(), good.clone()],
        vec![good.clone(), unicode.clone()],
        vec![zero.clone(), good.clone()],
        vec![unicode.clone(), short.clone()],
    ] {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build_users("Xboard", &node, &users, "tag")));
        let result = outcome.unwrap_or_else(|_| panic!("build_users panicked instead of returning a safe error"));
        let err = match result {
            Ok(list) => panic!("invalid SS2022 user was silently skipped; builder returned {} users for {} desired", list.len(), users.len()),
            Err(e) => e,
        };
        for u in &users {
            assert!(!err.contains(&u.passwd) && !err.contains(&u.uuid), "builder error leaked raw user material: {err}");
        }
        assert!(err.contains("ss2022_"), "builder error lacks a fixed reason: {err}");
    }
    // No silent all-dropped success either.
    assert!(build_users("Xboard", &node, &[short.clone(), unicode.clone()], "tag").is_err());
    // Every valid user is still built with the real protocol key material and alias-only email.
    let ok = build_users("Xboard", &node, &[good.clone(), user(7205, U1, U1, M256)], "tag").unwrap();
    assert_eq!(ok.len(), 2);
    for (built, source) in ok.iter().zip([&good, &user(7205, U1, U1, M256)]) {
        let acc = decode_ss2022_user(built);
        assert_eq!(acc.key, xboard_user_key(&source.uuid, 32));
        assert_eq!(acc.email, built.email);
        assert_eq!(built.email, format!("tag|{}|{}", source.kernel_alias.as_ref().unwrap().as_str(), source.uid));
        assert!(!built.email.contains(&source.uuid));
    }
}

#[test]
fn build_users_never_emits_unknown_classic_or_chacha_multiuser_accounts() {
    for method in ["2022-blake3-aes-192-gcm", "2022-blake3-aes-192-gcm-SecretMethodCanary", "aes-999-gcm-SecretMethodCanary", "weird-canary-method"] {
        let node = ss_node("Shadowsocks", method, &xboard_server_key(32));
        let users = [user(7301, U1, U1, method)];
        let err = match build_users("SSpanel", &node, &users, "tag") {
            Ok(list) => panic!("method {method} produced {} account(s) instead of being rejected", list.len()),
            Err(e) => e,
        };
        assert!(!err.contains(method) && !err.contains("SecretMethodCanary"), "error echoed raw untrusted method text: {err}");
        assert!(err.contains("ss2022_unknown_method") || err.contains("unsupported_shadowsocks_method"), "missing fixed reason: {err}");
    }
    let raw32 = b64(&[0x91u8; 32]);
    for node_type in ["Shadowsocks", "Shadowsocks-Plugin"] {
        let node = ss_node(node_type, CHACHA, &raw32);
        let mut u = user(7311, "synthetic-uuid-for-chacha", &raw32, CHACHA);
        u.method = CHACHA.into();
        let err = match build_users("SSpanel", &node, &[u], "tag") {
            Ok(list) => panic!("{node_type} emitted {} ChaCha20 multi-user accounts", list.len()),
            Err(e) => e,
        };
        assert!(err.contains("multi_user_use_aes_128_or_256_gcm"), "{node_type}: {err}");
        assert!(!err.contains(&raw32), "error leaked key material: {err}");
    }
}

#[test]
fn shadowsocks_plugin_rejects_unknown_chacha_and_method_mismatch_without_leaking_text() {
    let k32 = xboard_server_key(32);
    let k16 = xboard_server_key(16);
    // Valid classic AEAD plugin account remains untouched.
    let classic = user(7401, "synthetic-uuid", "classic-synthetic-password", "AES-128-GCM");
    let node = ss_node("Shadowsocks-Plugin", "aes-128-gcm", "");
    let ok = build_users("SSpanel", &node, &[classic.clone()], "tag").unwrap();
    assert_eq!(ok.len(), 1);
    let acc = ok[0].account.as_ref().unwrap();
    assert_eq!(acc.r#type, xrayr::xray::proto::TYPE_SHADOWSOCKS_ACCOUNT);

    // Valid SS2022 plugin account uses canonical lower-case requirements even if panel text is mixed case.
    for (method_in, canonical, raw, n) in [("2022-BLAKE3-AES-256-GCM", M256, k32.as_str(), 32usize), ("2022-blake3-AES-128-gcm", M128, k16.as_str(), 16usize)] {
        let node = ss_node("Shadowsocks-Plugin", canonical, raw);
        let u = user(7402, U1, U1, method_in);
        let ok = build_users("Xboard", &node, &[u.clone()], "tag").unwrap();
        assert_eq!(ok.len(), 1);
        let acc = decode_ss2022_user(&ok[0]);
        assert_eq!(acc.key, xboard_user_key(U1, n));
        assert_eq!(ok[0].email, format!("tag|{}|7402", u.kernel_alias.as_ref().unwrap().as_str()));
    }

    let secret_method = "aes-999-gcm-PluginMethodCanary";
    let secret_pass = "plugin-synthetic-pass-canary-6e2d";
    let cases = vec![
        (ss_node("Shadowsocks-Plugin", M256, &k32), user(7411, "synthetic-uuid", secret_pass, secret_method), "unsupported_shadowsocks_method"),
        (ss_node("Shadowsocks-Plugin", "2022-blake3-aes-256-gcm", &k32), user(7412, "synthetic-uuid", secret_pass, "2022-blake3-aes-192-gcm-PluginMethodCanary"), "ss2022_unknown_method"),
        (ss_node("Shadowsocks-Plugin", CHACHA, &b64(&[0x55u8; 32])), user(7413, "synthetic-uuid", &b64(&[0x66u8; 32]), CHACHA), "multi_user_use_aes_128_or_256_gcm"),
        // Node inbound is AES-128; a user claiming AES-256 must not be added with a different cipher.
        (ss_node("Shadowsocks-Plugin", M128, &k16), user(7414, U1, U1, M256), "ss2022_method_mismatch"),
        // Node inbound is SS2022; a classic per-user method cannot authenticate against it.
        (ss_node("Shadowsocks-Plugin", M256, &k32), user(7415, "synthetic-uuid", "classic-synthetic-password", "aes-128-gcm"), "ss2022_method_mismatch"),
    ];
    for (node, u, expected) in cases {
        let err = match build_users("Xboard", &node, &[u], "tag") {
            Ok(list) => panic!("invalid plugin user produced {} account(s)", list.len()),
            Err(e) => e,
        };
        assert!(err.contains(expected), "expected {expected}, got: {err}");
        for forbidden in [secret_method, secret_pass, "PluginMethodCanary", &k32, &k16, &b64(&[0x55u8; 32]), &b64(&[0x66u8; 32]), U1] {
            assert!(!err.contains(forbidden), "plugin build error leaked raw material: {err}");
        }
    }
}

fn inbound(node_type: &str, method: &str, server_key: &str) -> Result<serde_json::Value, String> {
    build_inbound(&ControllerConfig::default(), &ss_node(node_type, method, server_key), "Shadowsocks_127.0.0.1_443", None)
}

#[test]
fn inbound_preflight_rejects_unsafe_ss2022_server_keys_before_generation() {
    let k16 = xboard_server_key(16);
    let k32 = xboard_server_key(32);
    let z16 = b64(&[0u8; 16]);
    let z32 = b64(&[0u8; 32]);
    let same32 = b64(&[0x31u8; 32]);
    let raw_random_bytes: Vec<u8> = (0..32u16).map(|i| (i as u8).wrapping_mul(0x1d).wrapping_add(0x83)).collect();
    for node_type in ["Shadowsocks", "Shadowsocks-Plugin"] {
        let cases: Vec<(&str, String, &str)> = vec![
            (M256, String::new(), "ss2022_key_missing"),
            // Both are rejected safely with a fixed class: "SERVERKEY" is non-canonical RFC 4648
            // (non-zero trailing bits); "password" is canonical base64 that decodes to only 6 bytes.
            (M256, "SERVERKEY".into(), "ss2022_key_not_canonical_base64"),
            (M256, "password".into(), "ss2022_key_wrong_length"),
            (M256, k16.clone(), "ss2022_key_wrong_length"),
            (M256, k32.trim_end_matches('=').into(), "ss2022_key_not_canonical_base64"),
            (M256, format!("{k32}\n"), "ss2022_key_not_canonical_base64"),
            (M256, format!(" {k32}"), "ss2022_key_not_canonical_base64"),
            (M256, b64(&raw_random_bytes).replace('+', "-").replace('/', "_"), "ss2022_key_not_canonical_base64"),
            (M256, z16.clone(), "ss2022_key_wrong_length"),
            (M256, z32.clone(), "ss2022_key_placeholder"),
            (M256, same32.clone(), "ss2022_key_placeholder"),
            (M256, b64(b"SERVERKEY00000000000000000000000"), "ss2022_key_placeholder"),
            (M256, "密码密码密码密码密码密码".to_string(), "ss2022_key_not_canonical_base64"),
            (M128, String::new(), "ss2022_key_missing"),
            (M128, k32.clone(), "ss2022_key_wrong_length"),
            (M128, z32.clone(), "ss2022_key_wrong_length"),
            (M128, z16.clone(), "ss2022_key_placeholder"),
            (M128, b64(&[0x41u8; 16]), "ss2022_key_placeholder"),
            (M128, b64(b"YOUR_KEY_HERE_16"), "ss2022_key_placeholder"),
            (M128, k16.trim_end_matches('=').into(), "ss2022_key_not_canonical_base64"),
            ("2022-blake3-chacha20-poly1305", b64(&[0x77u8; 32]), "multi_user_use_aes_128_or_256_gcm"),
            ("2022-BLAKE3-CHACHA20-POLY1305", b64(&[0x77u8; 32]), "multi_user_use_aes_128_or_256_gcm"),
        ];
        for (method, key, expected) in cases {
            let err = match inbound(node_type, method, &key) {
                Ok(v) => panic!("{node_type} method={method} generated inbound with unsafe key: {v}"),
                Err(e) => e,
            };
            assert!(err.contains(expected), "{node_type} method={method} key={key:?}: expected {expected}, got {err}");
            if key.len() >= 8 {
                assert!(!err.contains(&key), "{node_type} error echoed raw server key: {err}");
            }
        }
    }
}

#[test]
fn inbound_generates_canonical_lowercase_method_and_exact_length_random_placeholder() {
    let k16 = xboard_server_key(16);
    let k32 = xboard_server_key(32);
    for (node_type, method_in, canonical, key, n, expected_len) in [
        ("Shadowsocks", M256, M256, k32.as_str(), 32usize, 44usize),
        ("Shadowsocks", "2022-BLAKE3-AES-256-GCM", M256, k32.as_str(), 32, 44),
        ("Shadowsocks", M128, M128, k16.as_str(), 16usize, 24usize),
        ("Shadowsocks", "2022-BLAKE3-AES-128-GCM", M128, k16.as_str(), 16, 24),
        ("Shadowsocks", "2022-blake3-AES-128-gcm", M128, k16.as_str(), 16, 24),
        ("Shadowsocks-Plugin", "2022-BLAKE3-AES-128-GCM", M128, k16.as_str(), 16, 24),
        ("Shadowsocks-Plugin", M256, M256, k32.as_str(), 32, 44),
    ] {
        let v = inbound(node_type, method_in, key).unwrap_or_else(|e| panic!("{node_type} {method_in} rejected valid server key: {e}"));
        assert_eq!(v["settings"]["method"], canonical, "generated config must use official accepted lowercase spelling");
        assert_eq!(v["settings"]["password"], key, "validated canonical server key must pass through unchanged");
        let clients = v["settings"]["clients"].as_array().expect("SS2022 multi-user clients array");
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0]["method"], "");
        assert_eq!(clients[0]["email"], "");
        assert_eq!(clients[0]["level"], 0);
        let placeholder = clients[0]["password"].as_str().unwrap();
        assert_eq!(placeholder.len(), expected_len, "placeholder base64 length must match method key size");
        let decoded = base64::engine::general_purpose::STANDARD.decode(placeholder).unwrap();
        assert_eq!(decoded.len(), n, "placeholder must decode to exactly the method key size, no implicit truncation");
        assert!(decoded.iter().any(|b| *b != 0) && decoded.iter().any(|b| *b != decoded[0]));
        assert_eq!(b64(&decoded), placeholder, "placeholder must be canonical base64");
        assert_ne!(placeholder, key);
    }
    // Two builds never reuse a fixed/zero placeholder.
    let a = inbound("Shadowsocks", M128, &k16).unwrap();
    let b = inbound("Shadowsocks", M128, &k16).unwrap();
    assert_ne!(a["settings"]["clients"][0]["password"], b["settings"]["clients"][0]["password"]);
}

#[test]
fn inbound_rejects_unknown_methods_without_echoing_untrusted_text_and_keeps_valid_classic() {
    let canary = "UnknownMethodCanary-c0ffee";
    for (node_type, method) in [
        ("Shadowsocks", format!("aes-999-gcm-{canary}")),
        ("Shadowsocks", format!("2022-blake3-aes-192-gcm-{canary}")),
        ("Shadowsocks", format!("2022-blake3-chacha20-poly1305-{canary}")),
        ("Shadowsocks", format!("AES-256-GCM\n{canary}")),
        ("Shadowsocks-Plugin", format!("aes-999-gcm-{canary}")),
        ("Shadowsocks-Plugin", format!("2022-blake3-{canary}")),
    ] {
        let err = match inbound(node_type, &method, &xboard_server_key(32)) {
            Ok(v) => panic!("{node_type} unknown method generated config with method {:?}", v["settings"]["method"]),
            Err(e) => e,
        };
        assert!(!err.to_ascii_lowercase().contains(&canary.to_ascii_lowercase()), "error echoed raw method text: {err}");
        let expected = if method.to_ascii_lowercase().starts_with("2022-") { "ss2022_unknown_method" } else { "unsupported_shadowsocks_method" };
        assert!(err.contains(expected), "{node_type} method={method:?}: expected {expected}, got {err}");
    }
    for (node_type, method_in, canonical) in [
        ("Shadowsocks", "aes-256-gcm", "aes-256-gcm"),
        ("Shadowsocks", "AES-128-GCM", "aes-128-gcm"),
        ("Shadowsocks", "chacha20-ietf-poly1305", "chacha20-ietf-poly1305"),
        ("Shadowsocks-Plugin", "aes-128-gcm", "aes-128-gcm"),
    ] {
        let v = inbound(node_type, method_in, "").unwrap_or_else(|e| panic!("valid classic {node_type} {method_in} regressed: {e}"));
        assert_eq!(v["protocol"], "shadowsocks");
        assert_eq!(v["settings"]["method"], canonical);
        assert!(v["settings"].get("clients").is_none(), "classic path must not emit SS2022 clients");
        assert_eq!(v["settings"]["password"].as_str().unwrap().len(), 64, "classic random 32-byte hex placeholder unchanged");
    }
}
