//! User / account builders. Port of `service/controller/userbuilder.go`.

use super::proto::*;
use crate::api::{NodeInfo, UserInfo};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;

pub const SS2022_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

pub fn is_ss2022(method: &str) -> bool {
    let m = method.to_lowercase();
    SS2022_METHODS.contains(&m.as_str())
}

/// Map a Shadowsocks cipher name to Xray's CipherType enum value.
pub fn cipher_from_string(c: &str) -> i32 {
    match c.to_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => CIPHER_AES_128_GCM,
        "aes-256-gcm" | "aead_aes_256_gcm" => CIPHER_AES_256_GCM,
        "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => CIPHER_CHACHA20_POLY1305,
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => CIPHER_XCHACHA20_POLY1305,
        "none" | "plain" => CIPHER_NONE,
        _ => CIPHER_UNKNOWN,
    }
}

/// Minimum raw byte length of the existing per-node panel API key when it is also the P1-15
/// kernel-alias HMAC key. This is a floor, not a substitute for the operator's obligation to use a
/// panel-issued, randomly generated secret.
pub const KERNEL_ALIAS_KEY_MIN_BYTES: usize = 32;
/// Reject obviously pasted placeholder/human tokens even if a caller pads them to 32 bytes.
pub const KERNEL_ALIAS_KEY_MIN_DISTINCT_BYTES: usize = 8;
/// Minimum estimated Shannon entropy (bits) over the key bytes. A 32-character random hex token
/// is about 120-128 bits; repeated/sequential/degenerate tokens fall below this together with the
/// explicit checks below.
pub const KERNEL_ALIAS_KEY_MIN_ESTIMATED_BITS: f64 = 96.0;
const KERNEL_ALIAS_DOMAIN: &[u8] = b"xrayr/kernel-alias/hmac-sha256/v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelAliasKeyRejection {
    Empty,
    KnownPlaceholder,
    SurroundingWhitespace,
    TooShort,
    LowVariety,
    LowEstimatedEntropy,
    RepeatedPattern,
    ApproximateRepetition,
    SensitiveDictionaryWord,
    TrivialSequence,
}

impl KernelAliasKeyRejection {
    pub fn code(self) -> &'static str {
        match self {
            Self::Empty => "key_empty",
            Self::KnownPlaceholder => "known_placeholder",
            Self::SurroundingWhitespace => "surrounding_whitespace",
            Self::TooShort => "key_too_short",
            Self::LowVariety => "low_byte_variety",
            Self::LowEstimatedEntropy => "low_estimated_entropy",
            Self::RepeatedPattern => "repeated_pattern",
            Self::ApproximateRepetition => "approx_repeated_block",
            Self::SensitiveDictionaryWord => "sensitive_dictionary_word",
            Self::TrivialSequence => "trivial_sequence",
        }
    }
}

/// Safe key-gate error. It deliberately carries only a fixed rejection category; it never includes
/// the key, a prefix, its raw length, or another caller-supplied value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelAliasKeyError {
    pub reason: KernelAliasKeyRejection,
}

impl KernelAliasKeyError {
    pub fn code(self) -> &'static str {
        self.reason.code()
    }
}

impl fmt::Display for KernelAliasKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unsafe panel API key for kernel alias derivation ({}); require a panel-issued high-entropy secret of at least {} bytes",
            self.reason.code(),
            KERNEL_ALIAS_KEY_MIN_BYTES
        )
    }
}

impl std::error::Error for KernelAliasKeyError {}

/// A validated, already-derived kernel pseudonym: 64 lowercase hex characters.
///
/// The inner value is private and there is no unchecked constructor, so production code cannot
/// mistake a raw panel email, UUID or password for a bound kernel alias. The only constructor is the
/// keyed derivation below (or the controller's binding pass over an authoritative user list).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KernelAlias(String);

impl KernelAlias {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for KernelAlias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KernelAlias({})", self.0)
    }
}

impl fmt::Display for KernelAlias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelIdentityError {
    UnboundAlias,
}

impl fmt::Display for KernelIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnboundAlias => f.write_str("kernel identity unavailable: user has no bound kernel alias"),
        }
    }
}

impl std::error::Error for KernelIdentityError {}

fn is_periodic(bytes: &[u8]) -> bool {
    let len = bytes.len();
    for period in 1..len {
        if len % period == 0 && bytes.iter().enumerate().all(|(i, b)| *b == bytes[i % period]) {
            return true;
        }
    }
    false
}

fn is_trivial_sequence(lower: &str) -> bool {
    const FORWARD: &str = "0123456789abcdefghijklmnopqrstuvwxyz";
    const REVERSE: &str = "zyxwvutsrqponmlkjihgfedcba9876543210";
    const KEYBOARD: &str = "qwertyuiopasdfghjklzxcvbnm1234567890";
    [FORWARD, REVERSE, KEYBOARD].iter().any(|pattern| {
        let doubled = format!("{}{}", pattern, pattern);
        doubled.contains(lower) && lower.chars().count() >= KERNEL_ALIAS_KEY_MIN_BYTES
    })
}

/// Reject near-periodic human phrases such as `passwordpasswordpasswordpassword12` or
/// `Admin2026Admin2026Admin2026Admin2026!`: a short block (<=16 bytes) repeated at least ~3 times,
/// tolerating a short suffix/prefix. Random panel secrets match a previous byte only ~1/256 of the
/// time, far below the 75% threshold. This is a heuristic, not a formal entropy proof.
fn has_short_repeated_block(bytes: &[u8]) -> bool {
    let len = bytes.len();
    for period in 1..=16usize.min(len / 2) {
        let comparisons = len - period;
        if comparisons < period * 2 {
            continue;
        }
        let matches = (period..len).filter(|i| bytes[*i] == bytes[*i - period]).count();
        if matches * 4 >= comparisons * 3 {
            return true;
        }
    }
    false
}

/// Documented hard gate for using an existing panel API key as the P1-15 HMAC key.
///
/// Rules (all evaluated on the raw key bytes actually used by HMAC, except where noted):
/// 1. the key must be non-empty and not a known example/default placeholder;
/// 2. it must not have leading/trailing whitespace (ambiguous secret input);
/// 3. at least 32 bytes long;
/// 4. at least 8 distinct byte values;
/// 5. estimated single-byte Shannon entropy at least 96 bits;
/// 6. not an exact or near repetition of a short (<=16 byte) block, tolerating a short suffix;
/// 7. not containing a common human password/admin/master/default dictionary word;
/// 8. not a trivial alphabet/numeric/keyboard sequence.
///
/// Passing this gate is necessary, not proof of cryptographic randomness. Operators must provision
/// each node key from the panel's random secret generator. There is deliberately no weak-key bypass.
pub fn validate_kernel_alias_key(key: &str) -> Result<(), KernelAliasKeyError> {
    let reject = |reason| Err(KernelAliasKeyError { reason });
    let bytes = key.as_bytes();
    if bytes.is_empty() {
        return reject(KernelAliasKeyRejection::Empty);
    }
    let trimmed = key.trim();
    if trimmed.len() != key.len() {
        return reject(KernelAliasKeyRejection::SurroundingWhitespace);
    }
    let lower = trimmed.to_ascii_lowercase();
    const PLACEHOLDERS: &[&str] = &[
        "123", "1234", "12345", "123456", "1234567", "12345678", "123456789", "1234567890",
        "password", "passwd", "secret", "token", "apikey", "api-key", "api_key", "changeme",
        "change-me", "change_me", "your-api-key", "your_api_key", "your-api-key-here",
        "your_api_key_here", "example", "example-key", "example_key", "test", "test-key",
        "test_key", "testkey", "test-only", "e2e-test-key", "s2-public-test", "development", "dev", "default", "xrayr", "xrayr-key",
        "placeholder", "replace-me", "replace_me", "null", "none", "undefined", "todo",
    ];
    if PLACEHOLDERS.contains(&lower.as_str())
        || lower.contains("your-api-key")
        || lower.contains("your_api_key")
        || lower.contains("changeme")
        || lower.contains("placeholder")
        || lower.contains("replace-me")
        || lower.contains("replace_me")
    {
        return reject(KernelAliasKeyRejection::KnownPlaceholder);
    }
    // A purely numeric string is an obvious PIN/example-like secret regardless of length.
    if bytes.iter().all(|b| b.is_ascii_digit()) {
        return reject(KernelAliasKeyRejection::KnownPlaceholder);
    }
    // Human passphrases with a year/suffix are not random secrets. Match common dictionary stems as
    // substrings (case-insensitive); these longer stems have negligible accidental occurrence in a
    // panel-issued random token.
    const SENSITIVE_STEMS: &[&str] = &[
        "password", "passwd", "passw0rd", "p@ssword", "administrator", "admin", "secret", "qwerty",
        "letmein", "welcome", "iloveyou", "monkey", "dragon", "master", "login", "abc123", "guest",
        "changeme", "placeholder", "replace-me", "replace_me", "your-api-key", "your_api_key",
        "default", "root123", "toor", "xrayr", "apikey", "api-key", "api_key", "token123",
    ];
    if SENSITIVE_STEMS.iter().any(|stem| lower.contains(stem)) {
        return reject(KernelAliasKeyRejection::SensitiveDictionaryWord);
    }
    if bytes.len() < KERNEL_ALIAS_KEY_MIN_BYTES {
        return reject(KernelAliasKeyRejection::TooShort);
    }
    if is_periodic(bytes) {
        return reject(KernelAliasKeyRejection::RepeatedPattern);
    }
    if has_short_repeated_block(bytes) {
        return reject(KernelAliasKeyRejection::ApproximateRepetition);
    }
    if is_trivial_sequence(&lower) {
        return reject(KernelAliasKeyRejection::TrivialSequence);
    }
    let mut counts = [0usize; 256];
    for b in bytes {
        counts[*b as usize] += 1;
    }
    let distinct = counts.iter().filter(|n| **n > 0).count();
    if distinct < KERNEL_ALIAS_KEY_MIN_DISTINCT_BYTES {
        return reject(KernelAliasKeyRejection::LowVariety);
    }
    let len = bytes.len() as f64;
    let mut entropy_bits = 0.0f64;
    for n in counts.iter().filter(|n| **n > 0) {
        let p = *n as f64 / len;
        entropy_bits -= p * p.log2();
    }
    let estimated_total_bits = entropy_bits * len;
    if !estimated_total_bits.is_finite() || estimated_total_bits < KERNEL_ALIAS_KEY_MIN_ESTIMATED_BITS {
        return reject(KernelAliasKeyRejection::LowEstimatedEntropy);
    }
    Ok(())
}

/// Derive the stable opaque kernel alias:
///
/// `HMAC-SHA256(key = raw ApiConfig.key bytes, "xrayr/kernel-alias/hmac-sha256/v1\0"
///  || u32_be(panel_type.len()) || panel_type || node_id_be || uid_be)` -> full 64 lowercase hex.
///
/// No raw email, UUID, password or other rotating proxy credential is an input. This is a pure
/// function of the already-required panel key plus stable node/user identity. The key is never
/// logged or included in an error.
pub fn derive_kernel_alias(key: &str, panel_type: &str, node_id: i64, uid: i64) -> Result<KernelAlias, KernelAliasKeyError> {
    validate_kernel_alias_key(key)?;
    let Ok(panel_len) = u32::try_from(panel_type.len()) else {
        // A panel type is a short built-in name; an impossible length is still a safe rejection.
        return Err(KernelAliasKeyError { reason: KernelAliasKeyRejection::KnownPlaceholder });
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(KERNEL_ALIAS_DOMAIN);
    mac.update(&panel_len.to_be_bytes());
    mac.update(panel_type.as_bytes());
    mac.update(&node_id.to_be_bytes());
    mac.update(&uid.to_be_bytes());
    Ok(KernelAlias(hex::encode(mac.finalize().into_bytes())))
}

/// Bind a freshly fetched authoritative panel user list to this controller's node scope.
///
/// This overwrites any prior alias and never reads email/uuid/passwd. It is called only on data
/// returned by the panel API client; raw/interior credentials remain untouched for authentication
/// and panel reporting. On an unsafe key nothing is bound and an error is returned.
pub fn bind_kernel_aliases(panel_type: &str, node_id: i64, key: &str, users: &mut [UserInfo]) -> Result<(), KernelAliasKeyError> {
    validate_kernel_alias_key(key)?;
    for user in users.iter_mut() {
        // Key validation already succeeded; recompute per uid with the same keyed PRF.
        user.kernel_alias = Some(derive_kernel_alias(key, panel_type, node_id, user.uid)?);
    }
    Ok(())
}

/// The kernel label is `inboundTag|bound_alias|uid`. There is intentionally no fallback to the raw
/// panel email when the alias is absent: an unbound user is an internal error, not a kernel user.
/// Non-kernel consumers (logs, limiter, rules, traffic) must use only this bound representation.
pub fn build_user_tag(tag: &str, user: &UserInfo) -> Result<String, KernelIdentityError> {
    let alias = user.kernel_alias.as_ref().ok_or(KernelIdentityError::UnboundAlias)?;
    Ok(format!("{}|{}|{}", tag, alias.as_str(), user.uid))
}

/// V2board stores Shadowsocks 2022 keys as plain base64 in a longer field; XrayR truncates and
/// re-encodes them. Mirrors `checkShadowsocksPassword`.
pub fn check_shadowsocks_password(panel_type: &str, password: &str, method: &str) -> Result<String, String> {
    let panel_type = panel_type.to_lowercase();
    if panel_type.contains("v2board") || panel_type.contains("xboard") {
        if password.len() < 16 {
            return Err("shadowsocks2022 key's length must be greater than 16".into());
        }
        let user_key = if method == "2022-blake3-aes-128-gcm" {
            &password[..16]
        } else {
            if password.len() < 32 {
                return Err("shadowsocks2022 key's length must be greater than 32".into());
            }
            &password[..32]
        };
        return Ok(base64::engine::general_purpose::STANDARD.encode(user_key.as_bytes()));
    }
    Ok(password.to_string())
}

fn typed<T: prost::Message>(type_url: &str, msg: &T) -> TypedMessage {
    TypedMessage {
        r#type: type_url.to_string(),
        value: msg.encode_to_vec(),
    }
}

fn user_with_account(tag: &str, user: &UserInfo, account: TypedMessage) -> Result<User, KernelIdentityError> {
    Ok(User {
        level: 0,
        email: build_user_tag(tag, user)?,
        account: Some(account),
    })
}

fn build_vmess_user(tag: &str, user: &UserInfo) -> Result<User, KernelIdentityError> {
    let account = VmessAccount { id: user.uuid.clone() };
    user_with_account(tag, user, typed(TYPE_VMESS_ACCOUNT, &account))
}

fn build_vless_user(tag: &str, user: &UserInfo, node: &NodeInfo) -> Result<User, KernelIdentityError> {
    let account = VlessAccount {
        id: user.uuid.clone(),
        flow: node.vless_flow.clone(),
        encryption: String::new(),
    };
    user_with_account(tag, user, typed(TYPE_VLESS_ACCOUNT, &account))
}

fn build_trojan_user(tag: &str, user: &UserInfo) -> Result<User, KernelIdentityError> {
    let account = TrojanAccount {
        password: user.uuid.clone(),
    };
    user_with_account(tag, user, typed(TYPE_TROJAN_ACCOUNT, &account))
}

fn build_ss_user(tag: &str, user: &UserInfo, method: &str, panel_type: &str) -> Result<Option<User>, KernelIdentityError> {
    let e = build_user_tag(tag, user)?;
    if is_ss2022(method) {
        let key = match check_shadowsocks_password(panel_type, &user.passwd, method) {
            Ok(k) => k,
            Err(err) => {
                tracing::warn!("[UID: {}] {}", user.uid, err);
                return Ok(None);
            }
        };
        let account = Shadowsocks2022User { key, email: e.clone(), level: 0 };
        Ok(Some(User {
            level: 0,
            email: e,
            account: Some(typed(TYPE_SHADOWSOCKS_2022_USER, &account)),
        }))
    } else {
        let account = ShadowsocksAccount {
            password: user.passwd.clone(),
            cipher_type: cipher_from_string(method),
            iv_check: false,
        };
        Ok(Some(user_with_account(tag, user, typed(TYPE_SHADOWSOCKS_ACCOUNT, &account))?))
    }
}

fn build_ss_plugin_user(tag: &str, user: &UserInfo, panel_type: &str) -> Result<Option<User>, KernelIdentityError> {
    let e = build_user_tag(tag, user)?;
    if is_ss2022(&user.method) {
        let key = match check_shadowsocks_password(panel_type, &user.passwd, &user.method) {
            Ok(k) => k,
            Err(err) => {
                tracing::warn!("[UID: {}] {}", user.uid, err);
                return Ok(None);
            }
        };
        let account = Shadowsocks2022User { key, email: e.clone(), level: 0 };
        return Ok(Some(User {
            level: 0,
            email: e,
            account: Some(typed(TYPE_SHADOWSOCKS_2022_USER, &account)),
        }));
    }
    // Only AEAD ciphers are accepted for Shadowsocks-Plugin (mirrors AEADMethod map).
    let cipher = cipher_from_string(&user.method);
    if matches!(
        cipher,
        CIPHER_AES_128_GCM | CIPHER_AES_256_GCM | CIPHER_CHACHA20_POLY1305 | CIPHER_XCHACHA20_POLY1305
    ) {
        let account = ShadowsocksAccount {
            password: user.passwd.clone(),
            cipher_type: cipher,
            iv_check: false,
        };
        Ok(Some(user_with_account(tag, user, typed(TYPE_SHADOWSOCKS_ACCOUNT, &account))?))
    } else {
        tracing::warn!("[UID: {}] unsupported shadowsocks cipher for plugin: {}", user.uid, user.method);
        Ok(None)
    }
}

/// Build Xray protocol users for all panel users according to the node type.
/// Mirrors `Controller.addNewUser` + `build*User`.
pub fn build_users(panel_type: &str, node: &NodeInfo, users: &[UserInfo], tag: &str) -> Result<Vec<User>, String> {
    let mut out = Vec::with_capacity(users.len());
    let identity_error = |e: KernelIdentityError| format!("kernel user build rejected: {}", e);
    match node.node_type.as_str() {
        "V2ray" | "Vmess" | "Vless" => {
            if node.enable_vless || (node.node_type == "Vless" && node.node_type != "Vmess") {
                for u in users {
                    out.push(build_vless_user(tag, u, node).map_err(identity_error)?);
                }
            } else {
                for u in users {
                    out.push(build_vmess_user(tag, u).map_err(identity_error)?);
                }
            }
        }
        "Trojan" => {
            for u in users {
                out.push(build_trojan_user(tag, u).map_err(identity_error)?);
            }
        }
        "Shadowsocks" => {
            for u in users {
                if let Some(user) = build_ss_user(tag, u, &node.cypher_method, panel_type).map_err(identity_error)? {
                    out.push(user);
                }
            }
        }
        "Shadowsocks-Plugin" => {
            for u in users {
                if let Some(user) = build_ss_plugin_user(tag, u, panel_type).map_err(identity_error)? {
                    out.push(user);
                }
            }
        }
        other => return Err(format!("unsupported node type: {}", other)),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    const TEST_KEY: &str = "9f4c2a7e1b8d6035c6a0e9f2d7b1438a5c2e6f019d4b7a3c8e1f5062b9d4a7c3";

    fn user(uid: i64, uuid: &str, passwd: &str, method: &str) -> UserInfo {
        let mut user = UserInfo {
            uid,
            email: "a@b.c".into(),
            uuid: uuid.into(),
            passwd: passwd.into(),
            method: method.into(),
            ..Default::default()
        };
        bind_kernel_aliases("SSpanel", 41, TEST_KEY, std::slice::from_mut(&mut user)).unwrap();
        user
    }

    #[test]
    fn cipher_mapping() {
        assert_eq!(cipher_from_string("AES-128-GCM"), CIPHER_AES_128_GCM);
        assert_eq!(cipher_from_string("chacha20-ietf-poly1305"), CIPHER_CHACHA20_POLY1305);
        assert_eq!(cipher_from_string("none"), CIPHER_NONE);
        assert_eq!(cipher_from_string("weird"), CIPHER_UNKNOWN);
    }

    #[test]
    fn v2board_ss2022_password_truncation() {
        let pw = "0123456789abcdef0123456789abcdef0123456789";
        let k128 = check_shadowsocks_password("NewV2board", pw, "2022-blake3-aes-128-gcm").unwrap();
        assert_eq!(k128, base64::engine::general_purpose::STANDARD.encode(&pw.as_bytes()[..16]));
        let k256 = check_shadowsocks_password("V2board", pw, "2022-blake3-aes-256-gcm").unwrap();
        assert_eq!(k256, base64::engine::general_purpose::STANDARD.encode(&pw.as_bytes()[..32]));
        assert!(check_shadowsocks_password("NewV2board", "short", "2022-blake3-aes-256-gcm").is_err());
        // Xboard uses the same SS2022 key derivation as the V2board family.
        assert_eq!(check_shadowsocks_password("Xboard", pw, "2022-blake3-aes-256-gcm").unwrap(), k256);
        assert_eq!(check_shadowsocks_password("xboard", pw, "2022-blake3-aes-128-gcm").unwrap(), k128);
        // Non-V2board panels pass the password through unchanged.
        assert_eq!(check_shadowsocks_password("SSpanel", pw, "2022-blake3-aes-256-gcm").unwrap(), pw);
    }

    #[test]
    fn build_users_by_protocol() {
        let users = vec![user(1, "uuid-1", "pass-1", "aes-256-gcm")];
        let mut node = NodeInfo {
            node_type: "V2ray".into(),
            enable_vless: false,
            ..Default::default()
        };
        let list = build_users("SSpanel", &node, &users, "tag").unwrap();
        assert_eq!(list.len(), 1);
        let alias = users[0].kernel_alias.as_ref().unwrap().as_str();
        assert_eq!(alias.len(), 64);
        assert_eq!(list[0].email, format!("tag|{}|1", alias));
        assert!(!list[0].email.contains("a@b.c") && !list[0].email.contains("uuid-1"));
        assert_eq!(list[0].account.as_ref().unwrap().r#type, TYPE_VMESS_ACCOUNT);

        node.enable_vless = true;
        node.vless_flow = "xtls-rprx-vision".into();
        let list = build_users("SSpanel", &node, &users, "tag").unwrap();
        let acc = &list[0].account.as_ref().unwrap();
        assert_eq!(acc.r#type, TYPE_VLESS_ACCOUNT);
        let decoded = VlessAccount::decode(acc.value.as_slice()).unwrap();
        assert_eq!(decoded.id, "uuid-1");
        assert_eq!(decoded.flow, "xtls-rprx-vision");

        node.node_type = "Trojan".into();
        let list = build_users("SSpanel", &node, &users, "tag").unwrap();
        let acc = &list[0].account.as_ref().unwrap();
        assert_eq!(acc.r#type, TYPE_TROJAN_ACCOUNT);
        let decoded = TrojanAccount::decode(acc.value.as_slice()).unwrap();
        assert_eq!(decoded.password, "uuid-1");

        node.node_type = "Shadowsocks".into();
        node.cypher_method = "aes-256-gcm".into();
        let list = build_users("SSpanel", &node, &users, "tag").unwrap();
        let acc = &list[0].account.as_ref().unwrap();
        assert_eq!(acc.r#type, TYPE_SHADOWSOCKS_ACCOUNT);
        let decoded = ShadowsocksAccount::decode(acc.value.as_slice()).unwrap();
        assert_eq!(decoded.password, "pass-1");
        assert_eq!(decoded.cipher_type, CIPHER_AES_256_GCM);
    }

    #[test]
    fn alias_hmac_vector_stability_and_domain_separation() {
        // Independently computed with Python hmac/hashlib over the documented byte layout.
        let a = derive_kernel_alias(TEST_KEY, "V2board", 4115, 7001).unwrap();
        assert_eq!(a.as_str(), "ed7ca60c37afcd0f879f1d20da1c9e0d07653f708cc3e7c8e4b8aaf3ff905af0");
        assert_eq!(a.as_str().len(), 64);
        assert!(a.as_str().bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        // Same stable identity scope is deterministic.
        assert_eq!(derive_kernel_alias(TEST_KEY, "V2board", 4115, 7001).unwrap(), a);
        // Different uid, node, panel type or key gives an unrelated 256-bit pseudonym.
        for other in [
            derive_kernel_alias(TEST_KEY, "V2board", 4115, 7002).unwrap(),
            derive_kernel_alias(TEST_KEY, "V2board", 4116, 7001).unwrap(),
            derive_kernel_alias(TEST_KEY, "Xboard", 4115, 7001).unwrap(),
            derive_kernel_alias("7a1c9e3f5b2d8046a9c1e7f3502b8d46c1e9a7f3502b8d46c1e9a7f3502b8d46", "V2board", 4115, 7001).unwrap(),
        ] {
            assert_ne!(other, a);
        }
    }

    #[test]
    fn alias_is_independent_of_raw_panel_credentials_and_debug_is_redacted() {
        let mut first = user(7001, "uuid-a", "password-a", "aes-256-gcm");
        let before = first.kernel_alias.clone();
        first.email = "human@example.test".into();
        first.uuid = "5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15".into();
        first.passwd = "p115-synthetic-new-passwd".into();
        bind_kernel_aliases("SSpanel", 41, TEST_KEY, std::slice::from_mut(&mut first)).unwrap();
        assert_eq!(first.kernel_alias, before, "proxy credential rotation must not change the alias");
        let rendered = format!("{:?}", first);
        for secret in ["human@example.test", "uuid-a", "5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15", "password-a", "p115-synthetic-new-passwd"] {
            assert!(!rendered.contains(secret), "Debug leaked {secret}: {rendered}");
        }
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains(first.kernel_alias.as_ref().unwrap().as_str()));

        let mut unbound = UserInfo { uid: 9, email: "raw@example.test".into(), uuid: "raw-uuid".into(), passwd: "raw-pass".into(), ..Default::default() };
        let err = build_user_tag("tag", &unbound).unwrap_err();
        assert_eq!(err, KernelIdentityError::UnboundAlias);
        assert!(!err.to_string().contains("raw@example.test"));
        // Binding overwrites any missing/stale alias rather than accepting caller-provided state.
        bind_kernel_aliases("SSpanel", 41, TEST_KEY, std::slice::from_mut(&mut unbound)).unwrap();
        assert_eq!(build_user_tag("tag", &unbound).unwrap(), format!("tag|{}|9", unbound.kernel_alias.as_ref().unwrap().as_str()));
    }

    #[test]
    fn alias_key_gate_rejects_empty_examples_weak_and_placeholder_keys() {
        assert_eq!(validate_kernel_alias_key("").unwrap_err().reason, KernelAliasKeyRejection::Empty);
        for placeholder in ["123", "12345678901234567890123456789012", "test-only", "your-api-key-here", "changeme-changeme-changeme-changeme", "replace_me_replace_me_replace_me_replace_me"] {
            assert_eq!(validate_kernel_alias_key(placeholder).unwrap_err().reason, KernelAliasKeyRejection::KnownPlaceholder, "{placeholder}");
        }
        let whitespace = format!(" {} ", TEST_KEY);
        assert_eq!(validate_kernel_alias_key(&whitespace).unwrap_err().reason, KernelAliasKeyRejection::SurroundingWhitespace);
        let short = &TEST_KEY[..31];
        assert_eq!(validate_kernel_alias_key(short).unwrap_err().reason, KernelAliasKeyRejection::TooShort);
        let low_variety = "abcdegafbgcadfeagbdcfegabcdafgbedcagfb";
        assert_eq!(validate_kernel_alias_key(low_variety).unwrap_err().reason, KernelAliasKeyRejection::LowVariety);
        let repeated = "0123456789abcdef".repeat(4);
        assert!(matches!(validate_kernel_alias_key(&repeated).unwrap_err().reason, KernelAliasKeyRejection::RepeatedPattern | KernelAliasKeyRejection::TrivialSequence));
        let repeated_random_half = format!("{}{}", &TEST_KEY[..32], &TEST_KEY[..32]);
        assert_eq!(validate_kernel_alias_key(&repeated_random_half).unwrap_err().reason, KernelAliasKeyRejection::RepeatedPattern);
        let sequence = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789";
        assert!(validate_kernel_alias_key(sequence).is_err());
        // 24 x 'a' + one each of b..i: skewed frequency, enough distinct bytes, but no short block
        // repetition. Estimated information is well below 96 bits.
        let low_entropy = format!("abacadaeafagahaia{}", "a".repeat(15));
        assert_eq!(validate_kernel_alias_key(&low_entropy).unwrap_err().reason, KernelAliasKeyRejection::LowEstimatedEntropy);
        for human_phrase in [
            "passwordpasswordpasswordpassword12",
            "Admin2026Admin2026Admin2026Admin2026!",
            "qwertyqwertyqwertyqwertyqwertyqwerty",
            "Summer2026!Summer2026!Summer2026!Summer2026!",
        ] {
            let err = validate_kernel_alias_key(human_phrase).unwrap_err();
            assert!(
                matches!(err.reason, KernelAliasKeyRejection::SensitiveDictionaryWord | KernelAliasKeyRejection::ApproximateRepetition | KernelAliasKeyRejection::KnownPlaceholder | KernelAliasKeyRejection::RepeatedPattern),
                "human phrase accepted or wrong category: {human_phrase} -> {}",
                err.code()
            );
            assert!(!err.to_string().contains(human_phrase));
        }
        // A non-dictionary word plus year is still rejected by the near-periodic block check (not a
        // claim that every possible human passphrase can be detected).
        assert_eq!(validate_kernel_alias_key("Zebra2026!Zebra2026!Zebra2026!Zebra2026!x").unwrap_err().reason, KernelAliasKeyRejection::ApproximateRepetition);
        let err = validate_kernel_alias_key(short).unwrap_err();
        assert!(!err.to_string().contains(short));
        assert_eq!(err.code(), "key_too_short");
        // Representative production-shaped random secrets pass: 64 hex, 43-char base64url and a UUIDv4-like token.
        for strong in [
            TEST_KEY,
            "Zx7Qm2Lr9Vt4Kp8sNc3Wy6Hj1FdB5Gu0EaTzRk9PxQs",
            "7f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15",
        ] {
            validate_kernel_alias_key(strong).unwrap_or_else(|e| panic!("strong key rejected: {e}"));
        }
    }

    #[test]
    fn shadowsocks2022_and_plugin_use_alias_for_outer_and_inner_email_but_real_key_material() {
        let raw_uuid = "5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15";
        let long_pass = "0123456789abcdef0123456789abcdef0123456789";
        let users = vec![user(7001, raw_uuid, long_pass, "2022-blake3-aes-256-gcm")];
        let expected_core = base64::engine::general_purpose::STANDARD.encode(&long_pass.as_bytes()[..32]);
        let alias = users[0].kernel_alias.as_ref().unwrap().as_str().to_string();
        let expected = format!("tag|{}|7001", alias);
        for (node_type, method) in [("Shadowsocks", "2022-blake3-aes-256-gcm"), ("Shadowsocks-Plugin", "2022-blake3-aes-256-gcm")] {
            let node = NodeInfo { node_type: node_type.into(), cypher_method: method.into(), ..Default::default() };
            let list = build_users("V2board", &node, &users, "tag").unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].email, expected);
            let acc = list[0].account.as_ref().unwrap();
            assert_eq!(acc.r#type, TYPE_SHADOWSOCKS_2022_USER);
            let decoded = Shadowsocks2022User::decode(acc.value.as_slice()).unwrap();
            assert_eq!(decoded.email, expected, "SS2022 inner account.email must carry the same pseudonym");
            assert_eq!(decoded.key, expected_core, "the real SS2022 key derivation is unchanged");
            assert!(!list[0].email.contains(raw_uuid) && !list[0].email.contains(long_pass));
        }
    }
}
