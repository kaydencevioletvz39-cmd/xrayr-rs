//! P1-16 configuration tests: typed `DNSHookArgv` argv is parsed as literal string elements,
//! never as a command line. Shell/OS subprocess behaviour is covered by `src/cert/dns.rs`
//! unit tests and local TLS ACME flow tests by `src/cert/acme.rs` unit tests.

use std::path::Path;
use xrayr::config::PanelConfig;

fn parse_with_cert_extra(extra_cert_yaml: &str) -> Result<xrayr::config::CertConfig, String> {
    let yaml = format!(
        r#"
Log:
  Level: warning
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      ApiHost: "http://127.0.0.1:667"
      ApiKey: "P116_CONFIG_TEST_KEY"
      NodeID: 41
      NodeType: V2ray
    ControllerConfig:
      UpdatePeriodic: 60
      CertConfig:
        CertMode: dns
        CertDomain: example.com
        Provider: exec
{extra_cert_yaml}
"#
    );
    PanelConfig::from_yaml_str(&yaml, Path::new("p116-config-test.yml"))
        .map(|cfg| cfg.nodes[0].controller_config.cert_config.clone())
        .map_err(|e| e.to_string())
}

#[test]
fn dnshookargv_parses_typed_program_and_literal_fixed_args() {
    let cfg = parse_with_cert_extra(
        r#"        DNSHookArgv:
          - "C:\\Program Files\\P116 Hook\\hook.exe"
          - "--record"
          - "fixed with spaces"
          - "semi;colon & pipe|redirect > < ^ !"
          - "double\"quote and 'single quoting'"
          - "$(echo P116_SHOULD_NOT_RUN)"
          - "`echo P116_SHOULD_NOT_RUN`"
          - "%PATH%"
          - "line one\nline two\r\nline three"
          - ""
          - "unicode-安全-🙂"
"#,
    )
    .expect("typed DNSHookArgv YAML must parse");
    assert_eq!(
        cfg.dns_hook_argv,
        vec![
            r"C:\Program Files\P116 Hook\hook.exe".to_string(),
            "--record".to_string(),
            "fixed with spaces".to_string(),
            "semi;colon & pipe|redirect > < ^ !".to_string(),
            "double\"quote and 'single quoting'".to_string(),
            "$(echo P116_SHOULD_NOT_RUN)".to_string(),
            "`echo P116_SHOULD_NOT_RUN`".to_string(),
            "%PATH%".to_string(),
            "line one\nline two\r\nline three".to_string(),
            String::new(),
            "unicode-安全-🙂".to_string(),
        ]
    );
    // Element zero is the program; the rest are literal fixed arguments. No parsing/splitting.
    assert_eq!(cfg.dns_hook_argv[0], r"C:\Program Files\P116 Hook\hook.exe");
    assert_eq!(cfg.dns_hook_argv.len(), 11);
    assert!(cfg.dns_env.is_empty());
}

#[test]
fn dnshookargv_lowercase_key_and_flow_sequence_are_accepted() {
    let cfg = parse_with_cert_extra(
        "        dnshookargv: [\"./relative-is-not-executed-here\", \"--flag\", \"two words\"]\n",
    )
    .expect("case-insensitive keys and flow sequences must deserialize into typed argv");
    assert_eq!(
        cfg.dns_hook_argv,
        vec!["./relative-is-not-executed-here", "--flag", "two words"]
    );
}

#[test]
fn absent_null_or_empty_dnshookargv_means_not_configured() {
    assert!(parse_with_cert_extra("").unwrap().dns_hook_argv.is_empty());
    assert!(parse_with_cert_extra("        DNSHookArgv: null\n").unwrap().dns_hook_argv.is_empty());
    assert!(parse_with_cert_extra("        DNSHookArgv: []\n").unwrap().dns_hook_argv.is_empty());
    assert!(parse_with_cert_extra("        DNSHookArgv:\n").unwrap().dns_hook_argv.is_empty());
}

#[test]
fn dnshookargv_is_strictly_a_sequence_of_strings_not_a_command_string() {
    for bad in [
        "        DNSHookArgv: \"hook.exe --flag present\"\n",
        "        DNSHookArgv: hook.exe\n",
        "        DNSHookArgv: [123, true]\n",
        "        DNSHookArgv:\n          program: hook.exe\n          args: [\"--flag\"]\n",
        "        DNSHookArgv: \"\"\n",
    ] {
        let err = parse_with_cert_extra(bad).err().unwrap_or_else(|| {
            panic!("DNSHookArgv must reject non-argv shape: {bad:?}");
        });
        assert!(!err.is_empty());
    }
}

#[test]
fn dnshookargv_and_dnsenv_coexist_as_typed_values_without_altering_existing_provider_config() {
    let cfg = parse_with_cert_extra(
        r#"        DNSEnv:
          CLOUDFLARE_DNS_API_TOKEN: "synthetic-provider-token"
          custom_flag: "custom value"
        DNSHookArgv:
          - "/opt/p116/hook"
          - "--flag"
"#,
    )
    .unwrap();
    assert_eq!(cfg.provider, "exec");
    assert_eq!(cfg.dns_hook_argv, vec!["/opt/p116/hook", "--flag"]);
    assert_eq!(
        cfg.dns_env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("CLOUDFLARE_DNS_API_TOKEN"))
            .map(|(_, v)| v.as_str()),
        Some("synthetic-provider-token")
    );
}
