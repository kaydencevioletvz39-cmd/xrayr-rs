//! Runtime orchestration: owns the controllers, the supervised xray process, the limiter, the
//! audit rules and the access-log event pipeline. Equivalent of `panel/panel.go` +
//! `cmd/root.go` run loop.

use crate::api::build_api;
use crate::cert::CertManager;
use crate::common::accesslog::{run_tailer, AccessEvent};
use crate::common::limiter::Limiter;
use crate::common::rule::RuleManager;
use crate::config::PanelConfig;
use crate::service::controller::{node_needs_cert, node_tag, Controller};
use crate::xray::config_gen::{build_config, NodeSpec};
use crate::xray::{KernelKind, XrayClient, XrayInstance};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

fn pick_free_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("pick free api port failed: {}", e))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("pick free api port failed: {}", e))
}

pub struct App {
    pub config: PanelConfig,
    pub config_dir: PathBuf,
    pub xray_bin: PathBuf,
    pub kernel: KernelKind,
    pub cert_manager: Arc<CertManager>,
    pub controllers: Vec<Arc<Controller>>,
    pub xray: tokio::sync::Mutex<Option<XrayInstance>>,
    pub xray_client: XrayClient,
    pub api_port: u16,
    pub access_log: String,
    pub op_lock: tokio::sync::Mutex<()>,
    pub limiter: Arc<Limiter>,
    pub rules: Arc<RuleManager>,
    pub access_tx: broadcast::Sender<AccessEvent>,
    pub shutdown_tx: watch::Sender<bool>,
    pub tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl App {
    pub async fn start(config: PanelConfig, xray_bin: PathBuf) -> Result<Arc<App>, String> {
        let config_dir = std::fs::canonicalize(&config.config_dir).unwrap_or_else(|_| config.config_dir.clone());
        let kernel = KernelKind::detect(&xray_bin);

        // Controllers: build API clients and fetch initial node info / users.
        let mut controllers: Vec<Arc<Controller>> = Vec::new();
        for node_cfg in &config.nodes {
            let api = match build_api(&node_cfg.panel_type, node_cfg.api_config.clone()) {
                Ok(a) => a,
                Err(e) => return Err(e),
            };
            let ctrl = Controller::new(node_cfg.panel_type.clone(), api, node_cfg.controller_config.clone());
            if let Err(e) = ctrl.initialize().await {
                return Err(e);
            }
            controllers.push(ctrl);
        }

        // API port + access log path
        let api_port = pick_free_port()?;
        let access_log = match config.access_log_path() {
            Some(p) => {
                let path = config.resolve_path(p);
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                path.display().to_string()
            }
            None => config_dir.join("access.log").display().to_string(),
        };

        let cert_manager = Arc::new(CertManager::new(&config_dir));
        let xray_client = XrayClient::new(api_port, Duration::from_secs(10))?;
        let mut instance = XrayInstance::new(xray_bin.clone(), config_dir.clone(), api_port, access_log.clone())?;

        // Resolve certificates and build the initial config.
        let specs = build_node_specs(&config, &controllers, &cert_manager, None).await?;
        let xray_config = build_config(&config, &specs, api_port, &access_log, kernel)?;
        instance.start(&xray_config).await?;
        tracing::info!("Data-plane kernel: {} ({})", kernel.name(), xray_bin.display());
        if kernel.bakes_users() {
            tracing::info!(
                "kernel {} bakes the initial user list into config.json; further user changes use gRPC AlterInbound",
                kernel.name()
            );
        }

        let limiter = Arc::new(Limiter::new(Duration::from_secs(
            config.nodes.iter().map(|n| n.controller_config.update_periodic).max().unwrap_or(60).max(30) * 2,
        )));
        let rules = Arc::new(RuleManager::new());
        let (access_tx, _) = broadcast::channel::<AccessEvent>(8192);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let app = Arc::new(App {
            config,
            config_dir,
            xray_bin,
            kernel,
            cert_manager,
            controllers,
            xray: tokio::sync::Mutex::new(Some(instance)),
            xray_client,
            api_port,
            access_log,
            op_lock: tokio::sync::Mutex::new(()),
            limiter,
            rules,
            access_tx,
            shutdown_tx,
            tasks: Mutex::new(Vec::new()),
        });

        // Register users, limiters and rules for every controller. Only users
        // the kernel actually confirmed are registered with the limiter;
        // failures stay pending and are retried by the monitor loop.
        for ctrl in &app.controllers {
            let tag = ctrl.current_tag();
            let node = ctrl.node();
            if app.kernel.bakes_users() {
                // Structural single-user configs bake the sole configured
                // user into config.json; multi-user inbounds are handled by
                // the kernel's own tables from the same baked list.
                ctrl.seed_applied_from_baked();
            } else {
                match ctrl.add_all_users(&app.xray_client).await {
                    Ok(n) => tracing::info!("node {}: added {} users to inbound {}", ctrl.client_info.node_id, n, tag),
                    Err(e) => tracing::error!("node {}: add users failed: {}", ctrl.client_info.node_id, e),
                }
                if ctrl.has_pending_user_ops() {
                    ctrl.write_health_file(&app.config_dir);
                }
            }
            let users = ctrl.current_users();
            if let Err(e) = app
                .limiter
                .add_inbound_limiter(&tag, node.speed_limit, &users, &ctrl.config.global_device_limit)
            {
                tracing::error!("add inbound limiter failed: {}", e);
            }
            if !ctrl.config.disable_get_rule {
                match ctrl.api.get_node_rule().await {
                    Ok(list) if !list.is_empty() => app.rules.update_rule(&tag, list),
                    Ok(_) => {}
                    Err(e) => tracing::warn!("Get rule list failed: {}", e),
                }
            }
        }

        // Spawn background tasks.
        let mut handles: Vec<JoinHandle<()>> = Vec::new();

        // Access log tailer
        {
            let path = PathBuf::from(&app.access_log);
            let tx = app.access_tx.clone();
            let shutdown = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                run_tailer(path, tx, shutdown).await;
            }));
        }

        // Access event dispatcher: limiter + audit rules
        {
            let app_ref = app.clone();
            let mut shutdown = shutdown_rx.clone();
            let mut rx = app.access_tx.subscribe();
            handles.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() { break; }
                        }
                        ev = rx.recv() => {
                            match ev {
                                Ok(ev) => app_ref.handle_access_event(ev).await,
                                Err(broadcast::error::RecvError::Lagged(n)) => {
                                    tracing::warn!("access event channel lagged, dropped {} events", n);
                                }
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            }));
        }

        // Per-controller periodic monitors
        for ctrl in &app.controllers {
            let app_ref = app.clone();
            let ctrl = ctrl.clone();
            let mut shutdown = shutdown_rx.clone();
            let period = Duration::from_secs(ctrl.config.update_periodic.max(1));
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(period);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await; // skip immediate tick
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() { break; }
                        }
                        _ = ticker.tick() => {
                            ctrl.monitor(&app_ref).await;
                        }
                    }
                }
            }));
        }

        *app.tasks.lock().unwrap() = handles;
        tracing::info!(
            "XrayR started: {} controller(s), api port {}, access log {}",
            app.controllers.len(),
            app.api_port,
            app.access_log
        );
        Ok(app)
    }

    pub fn xray_client(&self) -> XrayClient {
        self.xray_client.clone()
    }

    async fn handle_access_event(&self, ev: AccessEvent) {
        let _ = self.limiter.on_access(&ev).await;
        if ev.email.is_empty() {
            return;
        }
        if self.rules.detect(&ev.inbound_tag, &ev.dest, &ev.email) {
            tracing::error!("User {} access {} reject by rule", ev.email, ev.dest);
        }
    }

    /// Rebuild the xray config after a node changed, restart xray, re-register all users, limiters
    /// and rules. The caller must hold `op_lock`.
    pub async fn reload_with_node_change(
        &self,
        changed: &Arc<Controller>,
        new_node: crate::api::NodeInfo,
        new_users: Vec<crate::api::UserInfo>,
    ) -> Result<(), String> {
        // Stage the new node/tag/desired list for the changed controller. The
        // live snapshot is only overwritten after the rebuilt config has been
        // accepted by the kernel; a failure leaves the old snapshot intact.
        let staged = changed.stage_node_reload(new_node, new_users);
        let override_spec = Some((changed.clone(), staged.clone()));
        let specs = build_node_specs(&self.config, &self.controllers, &self.cert_manager, override_spec.as_ref()).await?;
        let xray_config = build_config(&self.config, &specs, self.api_port, &self.access_log, self.kernel)?;
        {
            let mut guard = self.xray.lock().await;
            let instance = guard.as_mut().ok_or_else(|| "xray instance is not running".to_string())?;
            instance.start(&xray_config).await?;
        }
        // Kernel accepted the config: commit the new snapshot.
        let new_tag = changed.apply_staged_node(staged);
        tracing::info!("node {}: committed new node snapshot, inbound tag {}", changed.client_info.node_id, new_tag);
        let _ = node_tag;
        // Counters were reset by the restart; rebuild per-node state.
        for ctrl in &self.controllers {
            let tag = ctrl.current_tag();
            let node = ctrl.node();
            if self.kernel.bakes_users() {
                ctrl.seed_applied_from_baked();
            } else {
                if let Err(e) = ctrl.add_all_users(&self.xray_client).await {
                    tracing::error!("node {}: add users after restart failed: {}", ctrl.client_info.node_id, e);
                }
            }
            let users = ctrl.current_users();
            if let Err(e) = self
                .limiter
                .add_inbound_limiter(&tag, node.speed_limit, &users, &ctrl.config.global_device_limit)
            {
                tracing::error!("add inbound limiter after restart failed: {}", e);
            }
            if !ctrl.config.disable_get_rule {
                match ctrl.api.get_node_rule().await {
                    Ok(list) if !list.is_empty() => self.rules.update_rule(&tag, list),
                    Ok(_) => {}
                    Err(e) if e.is_not_modified() => {}
                    Err(e) => tracing::warn!("Get rule list failed: {}", e),
                }
            }
        }
        Ok(())
    }

    /// Stop background tasks and the xray process.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        // Give tasks a moment to observe the shutdown signal, then abort the rest.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let handles: Vec<JoinHandle<()>> = self.tasks.lock().unwrap().drain(..).collect();
        for h in handles {
            h.abort();
        }
        if let Some(mut instance) = self.xray.lock().await.take() {
            instance.stop().await;
        }
        tracing::info!("XrayR stopped");
    }
}

/// Build `NodeSpec`s for all controllers, resolving TLS certificates through the cert manager.
async fn build_node_specs(
    config: &PanelConfig,
    controllers: &[Arc<Controller>],
    cert_manager: &Arc<CertManager>,
    staged_override: Option<&(Arc<Controller>, crate::service::controller::StagedNode)>,
) -> Result<Vec<NodeSpec>, String> {
    let mut specs = Vec::with_capacity(controllers.len());
    for ctrl in controllers {
        let staged = staged_override.filter(|(c, _)| Arc::ptr_eq(c, ctrl)).map(|(_, s)| s);
        let node = staged.map(|s| s.new_node.clone()).unwrap_or_else(|| ctrl.node());
        let cert_files = if node_needs_cert(&ctrl.config, &node) {
            Some(cert_manager.ensure_cert(&ctrl.config.cert_config).await?)
        } else {
            None
        };
        specs.push(NodeSpec {
            tag: staged
                .map(|s| node_tag(&s.new_node, &ctrl.config))
                .unwrap_or_else(|| ctrl.current_tag()),
            node,
            panel_type: ctrl.panel_type.clone(),
            controller: ctrl.config.clone(),
            cert_files,
            // Config baking needs the DESIRED list; the next reconcile will
            // AddUser anything the config does not already provide.
            users: staged
                .map(|s| s.new_users.clone())
                .unwrap_or_else(|| ctrl.desired_users()),
        });
    }
    let _ = config;
    Ok(specs)
}
