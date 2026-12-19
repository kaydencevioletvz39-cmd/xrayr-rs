//! Plain static guardrails for the S1 single-owner boundary. No build feature switch is involved.

#[test]
fn s1_only_reload_executor_can_reach_raw_xray_lifecycle() {
    let runtime = include_str!("../src/runtime.rs");
    let main = include_str!("../src/main.rs");
    // P1-12 adds `#[cfg(test)]` main-only parser/filter tests that construct PanelConfig fixtures.
    // This guard is about the production entry point, so count the non-test portion of main.rs.
    let production_main = main.split("#[cfg(test)]").next().unwrap_or(main);
    let controller = include_str!("../src/service/controller.rs");
    let xray = include_str!("../src/xray/mod.rs");
    let reload = include_str!("../src/reload.rs");

    // Old destructive paths are gone from production modules.
    assert!(!runtime.contains("reload_with_node_change"), "old direct node reload must not remain callable");
    assert!(!runtime.contains("XrayInstance"), "runtime may not own or invoke raw xray lifecycle");
    assert!(!runtime.contains(".start(&xray_config)"), "runtime may not launch xray itself");
    assert!(runtime.contains("ReloadExecutor::initial_start"), "runtime must delegate initial launch to executor");
    assert!(runtime.contains("self.reload.request_shutdown()"), "shutdown must be an intent to executor");
    assert!(!controller.contains("app.reload_with_node_change"), "controller may not directly restart xray");
    // S6-approved same-source contract update: validated node/user expectations are submitted to
    // the sole executor; the controller never directly mutates effective state or restarts xray.
    assert!(controller.contains("app.submit_node_desire("), "node desire must be submitted to sole executor");
    assert!(controller.contains("s6_node_desire_submitted"), "node submission is observable");
    assert!(!controller.contains("app.reload.defer_node_change"), "Controller no longer labels validated node changes permanently Deferred");

    // S5-enabled production main (user-approved same-source contract update): main is still only
    // an input source and shutdown-intent sender. Its one startup entry now also hands the exact
    // initial bytes/path to the sole executor's S5 loop; there is no second App construction and
    // no raw tracker/process operation in main.
    assert_eq!(main.matches("App::start_with_reload(").count(), 1, "exactly one production startup entry with the complete S5 loop");
    assert_eq!(main.matches("App::start(").count(), 0, "old disabled-trigger startup must not remain in production main");
    assert!(!main.contains("App::start(new_config"), "main must not rebuild App on edits");
    assert_eq!(main.matches("PanelConfig::load(").count(), 0, "S2 must parse the captured stable bytes, not load a second time");
    assert_eq!(production_main.matches("PanelConfig::from_yaml_str(").count(), 1, "production main parses exactly one initial captured text");
    assert!(main.contains("read_initial_config_text(&config_path)?"), "initial bytes must come from a bounded stable same-sample read");
    assert!(main.contains("let initial_bytes = initial_text.as_bytes().to_vec();"), "loaded digest must be captured from the exact parsed bytes before text is dropped");
    assert!(main.contains("App::start_with_reload(config, xray_bin.clone(), &initial_bytes, &config_path)"), "sole S5 startup receives that exact captured byte identity");
    assert!(!main.contains("app.shutdown"), "main must not use the old direct stop path");
    assert!(main.contains("app.request_shutdown().await"), "Ctrl-C must submit intent to the executor");
    assert!(main.contains("app.observe_reload_sample(now_ms,"), "production ticker must feed S5 executor input boundary");
    assert!(reload.contains("ConfigReloadTracker::new(initial_bytes"), "S5 executor owns the S2 file baseline of the parsed configured bytes");
    assert!(!main.contains("ConfigReloadTracker::new"), "main must not own a second tracker or apply path");
    assert!(main.contains("app.s5_status()"), "main reports S5 unconfirmed facts with nonzero exit");
    assert!(!main.contains("defer_file_change"), "old S1 file Deferred must be replaced by S2 Pending/Rejected/ObserveError");
    assert!(main.contains("read_config_sample"), "S2 must read real content, never stop at mtime hints");

    // Raw lifecycle APIs are capability-gated crate-private operations; no old start/self-stop stays.
    assert!(xray.contains("pub(crate) async fn launch_initial"), "initial raw launch must be crate-private");
    assert!(xray.contains("pub(crate) async fn stop_once"), "raw stop must be crate-private");
    assert!(!xray.contains("pub async fn start("), "public raw start must not exist outside test-utils facade");
    assert!(!xray.contains("pub async fn stop("), "public raw stop must not exist outside test-utils facade");
    assert!(!xray.contains("self.stop().await"), "old start-with-embedded-self-stop must not remain");
    assert!(!xray.contains(".kill_on_drop(true)"), "implicit drop-kill must not remain in production");
    assert!(!xray.contains("impl Drop for XrayInstance"), "no Drop impl may stop twice or hide unconfirmed exit");
    assert!(reload.contains("pub(crate) struct LifecycleToken(());"), "token constructor must stay private to reload module");
    assert!(reload.contains("pub(crate) async fn initial_start"), "only executor constructs the owned instance");
}

#[test]
fn s1_test_only_raw_facade_is_feature_gated() {
    let reload = include_str!("../src/reload.rs");
    let feature_impl = reload.find("#[cfg(feature = \"test-utils\")]").expect("test-utils facade marker");
    let facade = &reload[feature_impl..];
    assert!(facade.contains("impl XrayInstance"), "raw public launch/stop facade must be inside test-utils gate");
    assert!(facade.contains("pub fn new("), "existing protocol test helper is test-utils only");
    let production = &reload[..feature_impl];
    assert!(!production.contains("impl XrayInstance"), "production reload module must not expose raw test facade");
}
