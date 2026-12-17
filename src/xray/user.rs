//! User / account builders. Port of `service/controller/userbuilder.go`.

use super::proto::*;
use crate::api::{NodeInfo, UserInfo};
use base64::Engine;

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

/// The xray user email is `inboundTag|email|uid`.
pub fn build_user_tag(tag: &str, user: &UserInfo) -> String {
    format!("{}|{}|{}", tag, user.email, user.uid)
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

fn user_with_account(tag: &str, user: &UserInfo, account: TypedMessage) -> User {
    User {
        level: 0,
        email: build_user_tag(tag, user),
        account: Some(account),
    }
}

fn build_vmess_user(tag: &str, user: &UserInfo) -> User {
    let account = VmessAccount { id: user.uuid.clone() };
    user_with_account(tag, user, typed(TYPE_VMESS_ACCOUNT, &account))
}

fn build_vless_user(tag: &str, user: &UserInfo, node: &NodeInfo) -> User {
    let account = VlessAccount {
        id: user.uuid.clone(),
        flow: node.vless_flow.clone(),
        encryption: String::new(),
    };
    user_with_account(tag, user, typed(TYPE_VLESS_ACCOUNT, &account))
}

fn build_trojan_user(tag: &str, user: &UserInfo) -> User {
    let account = TrojanAccount {
        password: user.uuid.clone(),
    };
    user_with_account(tag, user, typed(TYPE_TROJAN_ACCOUNT, &account))
}

fn build_ss_user(tag: &str, user: &UserInfo, method: &str, panel_type: &str) -> Result<User, String> {
    let e = build_user_tag(tag, user);
    if is_ss2022(method) {
        let key = check_shadowsocks_password(panel_type, &user.passwd, method)?;
        let account = Shadowsocks2022User { key, email: e, level: 0 };
        Ok(User {
            level: 0,
            email: build_user_tag(tag, user),
            account: Some(typed(TYPE_SHADOWSOCKS_2022_USER, &account)),
        })
    } else {
        let account = ShadowsocksAccount {
            password: user.passwd.clone(),
            cipher_type: cipher_from_string(method),
            iv_check: false,
        };
        Ok(user_with_account(tag, user, typed(TYPE_SHADOWSOCKS_ACCOUNT, &account)))
    }
}

fn build_ss_plugin_user(tag: &str, user: &UserInfo, panel_type: &str) -> Result<User, String> {
    let e = build_user_tag(tag, user);
    if is_ss2022(&user.method) {
        let key = check_shadowsocks_password(panel_type, &user.passwd, &user.method)?;
        let account = Shadowsocks2022User { key, email: e, level: 0 };
        return Ok(User {
            level: 0,
            email: build_user_tag(tag, user),
            account: Some(typed(TYPE_SHADOWSOCKS_2022_USER, &account)),
        });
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
        Ok(user_with_account(tag, user, typed(TYPE_SHADOWSOCKS_ACCOUNT, &account)))
    } else {
        Err(format!("unsupported shadowsocks cipher for plugin: {}", user.method))
    }
}

/// Result of building one panel user for the kernel. A rejected user is a
/// real failure (bad SS2022 key length, unsupported plugin cipher) that must
/// stay visible to the user-sync reconciler instead of silently disappearing.
#[derive(Debug, Clone)]
pub enum UserBuildOutcome {
    Built(User),
    Rejected { user: UserInfo, reason: String },
}

/// Like [`build_users`], but reports per-user construction failures instead of
/// dropping those users. The outer `Err` is still a node-wide error.
pub fn build_users_checked(
    panel_type: &str,
    node: &NodeInfo,
    users: &[UserInfo],
    tag: &str,
) -> Result<Vec<UserBuildOutcome>, String> {
    let mut out = Vec::with_capacity(users.len());
    match node.node_type.as_str() {
        "V2ray" | "Vmess" | "Vless" => {
            if node.enable_vless || (node.node_type == "Vless" && node.node_type != "Vmess") {
                for u in users {
                    out.push(UserBuildOutcome::Built(build_vless_user(tag, u, node)));
                }
            } else {
                for u in users {
                    out.push(UserBuildOutcome::Built(build_vmess_user(tag, u)));
                }
            }
        }
        "Trojan" => {
            for u in users {
                out.push(UserBuildOutcome::Built(build_trojan_user(tag, u)));
            }
        }
        "Shadowsocks" => {
            for u in users {
                match build_ss_user(tag, u, &node.cypher_method, panel_type) {
                    Ok(user) => out.push(UserBuildOutcome::Built(user)),
                    Err(reason) => out.push(UserBuildOutcome::Rejected { user: u.clone(), reason }),
                }
            }
        }
        "Shadowsocks-Plugin" => {
            for u in users {
                match build_ss_plugin_user(tag, u, panel_type) {
                    Ok(user) => out.push(UserBuildOutcome::Built(user)),
                    Err(reason) => out.push(UserBuildOutcome::Rejected { user: u.clone(), reason }),
                }
            }
        }
        other => return Err(format!("unsupported node type: {}", other)),
    }
    Ok(out)
}

/// Build Xray protocol users for all panel users according to the node type.
/// Mirrors `Controller.addNewUser` + `build*User`.
pub fn build_users(panel_type: &str, node: &NodeInfo, users: &[UserInfo], tag: &str) -> Result<Vec<User>, String> {
    let mut out = Vec::with_capacity(users.len());
    for outcome in build_users_checked(panel_type, node, users, tag)? {
        match outcome {
            UserBuildOutcome::Built(user) => out.push(user),
            UserBuildOutcome::Rejected { user, reason } => {
                tracing::warn!("[UID: {}] {}", user.uid, reason);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    fn user(uid: i64, uuid: &str, passwd: &str, method: &str) -> UserInfo {
        UserInfo {
            uid,
            email: "a@b.c".into(),
            uuid: uuid.into(),
            passwd: passwd.into(),
            method: method.into(),
            ..Default::default()
        }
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
        assert_eq!(list[0].email, "tag|a@b.c|1");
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
    fn build_users_checked_reports_invalid_ss2022_keys_instead_of_dropping_them() {
        let node = NodeInfo {
            node_type: "Shadowsocks".into(),
            cypher_method: "2022-blake3-aes-256-gcm".into(),
            ..Default::default()
        };
        let good = user(1, "", "0123456789abcdef0123456789abcdef0123456789", "");
        let bad = user(2, "", "short-key", "");
        let outcomes = build_users_checked("V2board", &node, &[good.clone(), bad.clone()], "tag").unwrap();
        assert_eq!(outcomes.len(), 2);
        assert!(matches!(&outcomes[0], UserBuildOutcome::Built(_)));
        match &outcomes[1] {
            UserBuildOutcome::Rejected { user: rejected, reason } => {
                assert_eq!(rejected.uid, 2);
                assert!(reason.contains("length"), "{reason}");
            }
            other => panic!("short SS2022 key must be reported as Rejected, got {other:?}"),
        }
        // The legacy wrapper still drops invalid users (old callers unchanged)...
        let built = build_users("V2board", &node, &[good, bad.clone()], "tag").unwrap();
        assert_eq!(built.len(), 1);
        // ...and a node-wide unsupported type is still an outer error.
        let mut other = node.clone();
        other.node_type = "Hysteria2".into();
        assert!(build_users_checked("V2board", &other, &[bad], "tag").is_err());
    }
}
