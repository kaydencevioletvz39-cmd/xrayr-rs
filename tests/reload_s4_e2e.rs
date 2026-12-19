#![cfg(feature = "test-utils")]
//! S4 real official-Xray transaction primitives with the archived S3 authority/ledger.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xrayr::config::PanelConfig;
use xrayr::reload::s4::*;
use xrayr::runtime::App;
use xrayr::service::traffic::{target_key, AuthorityHealth, GenerationState, SealOutcome, TerminateOutcome, TerminateReason};
use xrayr::xray::user::build_user_tag;

fn official() -> Option<PathBuf> {
    if let Some(p)=std::env::var_os("XRAYR_TEST_XRAY") { if !p.is_empty(){return Some(p.into())} }
    let p=PathBuf::from(r"D:\xingneihe\artifacts\e2e-xray-v1.8.20\extracted\xray.exe"); p.is_file().then_some(p)
}
fn port()->u16{std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()}
struct Temp(PathBuf);
impl Temp{fn new(s:&str)->Self{static N:AtomicU64=AtomicU64::new(0);let root=std::env::var_os("XRAYR_S1_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);std::fs::create_dir_all(&root).unwrap();let p=root.join(format!("xrayr-s4-{}-{}-{}",std::process::id(),s,N.fetch_add(1,Ordering::SeqCst)));let _=std::fs::remove_dir_all(&p);std::fs::create_dir_all(&p).unwrap();Self(p)}}
impl Drop for Temp{fn drop(&mut self){if std::env::var_os("XRAYR_S4_KEEP").is_none(){let _=std::fs::remove_dir_all(&self.0);}}}
struct Panel{port:u16,task:tokio::task::JoinHandle<()>}
impl Drop for Panel{fn drop(&mut self){self.task.abort();}}
async fn panel(svc:u16)->Panel{
    let l=TcpListener::bind("127.0.0.1:0").await.unwrap();let port=l.local_addr().unwrap().port();
    let task=tokio::spawn(async move{loop{let Ok((mut s,_))=l.accept().await else{break};tokio::spawn(async move{
        let mut buf=Vec::new();let mut t=[0u8;4096];let mut need=0usize;
        loop{let Ok(n)=s.read(&mut t).await else{return};if n==0{return}buf.extend_from_slice(&t[..n]);
            if let Some(pos)=buf.windows(4).position(|w|w==b"\r\n\r\n"){
                if need==0{let h=String::from_utf8_lossy(&buf[..pos]);for line in h.lines(){if let Some((k,v))=line.split_once(':'){if k.eq_ignore_ascii_case("content-length"){need=v.trim().parse().unwrap_or(0)}}}}
                if buf.len()>=pos+4+need{break}
            }
        }
        let first=String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string();let mut it=first.split_whitespace();let method=it.next().unwrap_or("");let path=it.next().unwrap_or("").split('?').next().unwrap_or("");
        let data=match (method,path){
            ("GET","/mod_mu/nodes/41/info")=>json!({"node_group":1,"node_class":1,"node_speedlimit":0,"traffic_rate":1,"sort":1,"server":format!("127.0.0.1;{svc};0;tcp;none;"),"type":"shadowsocks","version":"2023.2","custom_config":{"offset_port_node":svc.to_string(),"method":"aes-256-gcm","network":"tcp","security":"none"}}),
            ("GET","/mod_mu/users")=>json!([{"id":1,"passwd":"s4-password","port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"","alive_ip":0}]),
            _=>Value::Null};
        let body=json!({"ret":1,"data":data}).to_string();let resp=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body);let _=s.write_all(resp.as_bytes()).await;let _=s.shutdown().await;
    });}});
    Panel{port,task}
}
fn candidate_config(dir:&Path,work:&Path,api:u16)->Value{
    let mut v:Value=serde_json::from_slice(&std::fs::read(dir.join("config.json")).unwrap()).unwrap();
    let logs=work.join("runtime");std::fs::create_dir_all(&logs).unwrap();
    v["log"]["access"]=json!(logs.join("access.log").display().to_string());
    v["log"]["error"]=json!(logs.join("error.log").display().to_string());
    v["log"]["loglevel"]=json!("warning");
    v["_s4_note"]=json!("candidate staging only, uncommitted");
    let _=api;v
}
struct OwnedPid(Option<u32>);
impl Drop for OwnedPid{fn drop(&mut self){if let Some(p)=self.0.take(){let _=std::process::Command::new("taskkill").args(["/PID",&p.to_string(),"/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();}}}
async fn real_socks_transfer(xray:&Path,tmp:&Path,svc:u16)->(u32,usize){
    let socks=port();let client_cfg=tmp.join("real-client.json");
    let cfg=json!({"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":socks,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{"address":"127.0.0.1","port":svc,"method":"aes-256-gcm","password":"s4-password"}]}}]});
    std::fs::write(&client_cfg,serde_json::to_string(&cfg).unwrap()).unwrap();
    let child=tokio::process::Command::new(xray).arg("run").arg("-c").arg(&client_cfg).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().expect("official client spawn");
    let pid=child.id().expect("client pid");
    let mut guard=OwnedPid(Some(pid));std::mem::forget(child); // explicit owned client cleanup by guard
    let echo=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let echo_port=echo.local_addr().unwrap().port();
    let payload:Vec<u8>=(0..32768).map(|i|(i%251)as u8).collect();let expected=payload.clone();
    let server=tokio::spawn(async move{let (mut s,_)=echo.accept().await.unwrap();let mut buf=vec![0u8;32768];s.read_exact(&mut buf).await.unwrap();s.write_all(&buf).await.unwrap();s.shutdown().await.unwrap();buf});
    let mut s=None;for _ in 0..150{match tokio::net::TcpStream::connect(("127.0.0.1",socks)).await{Ok(v)=>{s=Some(v);break},Err(_)=>tokio::time::sleep(Duration::from_millis(25)).await}}
    let mut s=s.expect("official SOCKS client reachable");s.write_all(&[5,1,0]).await.unwrap();let mut h=[0u8;2];s.read_exact(&mut h).await.unwrap();assert_eq!(h,[5,0],"SOCKS noauth");
    let mut req=vec![5,1,0,1,127,0,0,1];req.extend_from_slice(&echo_port.to_be_bytes());s.write_all(&req).await.unwrap();let mut rep=[0u8;10];s.read_exact(&mut rep).await.unwrap();assert_eq!(&rep[..2],&[5,0],"SOCKS official CONNECT");
    s.write_all(&payload).await.unwrap();let mut got=vec![0u8;payload.len()];s.read_exact(&mut got).await.unwrap();assert_eq!(got,expected,"real roundtrip through official G1");drop(s);
    let reflected=server.await.unwrap();assert_eq!(reflected.len(),payload.len());tokio::time::sleep(Duration::from_millis(120)).await;
    guard.0=None; // client is still running; caller explicitly stops it below
    let _=std::process::Command::new("taskkill").args(["/PID",&pid.to_string(),"/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    (pid,payload.len())
}
#[tokio::test(flavor="multi_thread",worker_threads=2)]
async fn real_official_two_generation_activate_ready_seal_then_reserved_unactivated_risk(){
    let Some(xray)=official() else{eprintln!("SKIP reload_s4: official Xray absent");return};
    let tmp=Temp::new("happy");let svc=port();let p=panel(svc).await;
    let cfg_path=tmp.0.join("config.yml");
    std::fs::write(&cfg_path,format!(r#"Log:
  Level: warning
  AccessPath: {}/access.log
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      ApiHost: "http://127.0.0.1:{}"
      ApiKey: "f3a9c7e21d6b8405a1e9c3f7d2b6084ea5c1f9d3e7b2048a6c5e1d9f3b7a2046"
      NodeID: 41
      NodeType: "Shadowsocks"
      Timeout: 3
    ControllerConfig:
      ListenIP: "127.0.0.1"
      SendIP: "127.0.0.1"
      UpdatePeriodic: 60
"#,tmp.0.display().to_string().replace('\\',"/"),p.port)).unwrap();
    let cfg=PanelConfig::load(&cfg_path).unwrap();
    let app=App::start(cfg,xray.clone()).await.expect("real App initial official Xray");
    let old_pid=app.reload.status().await.pid.expect("old official pid");
    let mut old_guard=OwnedPid(Some(old_pid));
    let lg_digest=app.reload.last_good_summary().await.1;assert!(lg_digest>0);
    let last_good_bytes=std::fs::read(tmp.0.join("config.json")).unwrap();
    // Real S3 G0 training + final seal (legacy current generation).
    let probe=S4UserProbe::from_controller(&app.controllers[0]);
    assert_eq!(probe.counts().desired,1,"fresh probe carries desired user but starts with zero kernel confirmation");
    let c=&app.controllers[0];let target=target_key(&c.panel_type,&c.client_info.api_host,c.client_info.node_id);
    let before=app.traffic.collect_and_report(&app.xray_client(),&c.api,&target,&c.panel_type,&c.current_tag(),&c.current_users(),false).await;
    assert!(before.sample.ledger_error.is_none());
    let g0=app.traffic.generation().to_string();
    let plan=xrayr::service::traffic::SealPlan{targets:vec![xrayr::service::traffic::SealTargetPlan{target:target.clone(),tag:c.current_tag(),users:c.current_users().iter().map(|u|xrayr::service::traffic::SealUser{uid:u.uid,user_tag:build_user_tag(&c.current_tag(),u).expect("bound kernel identity")}).collect()}]};
    let seal0=app.traffic.seal_generation(&app.xray_client(),&g0,&plan).await;assert!(matches!(seal0,SealOutcome::Sealed(_)),"old G0 durable seal: {seal0:?}");
    let timings=S4Timings{t_exit:Duration::from_secs(5),t_ready:Duration::from_secs(3),t_live:Duration::from_millis(200),t_cleanup:Duration::from_secs(5),rpc_timeout:Duration::from_millis(500),poll_interval:Duration::from_millis(20)};
    let mut tx=S4Transaction::new(app.reload.clone(),app.traffic.clone(),timings,Arc::new(RealClock::new())).await;
    assert_eq!(tx.current_generation(),g0);
    let stop=tx.stop_current_confirmed().await;assert!(stop.confirmed&&stop.pid_exit_confirmed&&stop.ports_released,"real old exit+ports: {stop:?}");assert_eq!(stop.pid,Some(old_pid));
    old_guard.0=None;
    assert!(matches!(app.traffic.generation_state(&g0),GenerationState::Sealed(_)));
    let r1=tx.reserve_next_generation().await;let g1=match r1{S4ReserveReport::Reserved{generation}=>generation,x=>panic!("reserve G1: {x:?}")};assert_ne!(g1,g0);
    assert_eq!(app.traffic.authority_health(),AuthorityHealth::Healthy);
    let work=tmp.0.join("candidate-g1");std::fs::create_dir_all(&work).unwrap();
    let ccfg=candidate_config(&tmp.0,&work,app.api_port);
    let sp=tx.spawn_with_token(S4CandidateSpec{xray_bin:xray.clone(),work_dir:work.clone(),api_port:app.api_port,access_log:work.join("runtime/access.log").display().to_string(),config:ccfg,expected_tcp_ports:vec![]}).await;
    let new_pid=match sp{S4SpawnReport::Spawned{pid,generation,candidate_kind}=>{assert_eq!(generation,g1);assert_eq!(candidate_kind,"official_xray");pid},x=>panic!("spawn official with reserved token: {x:?}")};
    assert_ne!(new_pid,old_pid);
    let mut new_guard=OwnedPid(Some(new_pid));
    assert_eq!(std::fs::read(tmp.0.join("config.json")).unwrap(),last_good_bytes,"candidate staging never overwrites last-good config.json");
    assert_eq!(app.reload.last_good_summary().await.1,lg_digest);
    let act=tx.activate_if_readable().await;assert!(matches!(act,S4ActivateReport::Activated{pid,..} if pid==new_pid),"real API readable -> S3 activated G1: {act:?}");
    let facade=tx.active_facade().expect("only Activated returns new G1 facade");assert_eq!(facade.generation(),g1);assert_eq!(app.traffic.generation(),g0,"production App traffic/controller still old G0; S4 does not auto apply");
    let mut probes=vec![S4UserProbe::from_controller(&app.controllers[0])];
    let ready_good=tx.confirm_users_and_readiness(&mut probes).await;
    match &ready_good{S4ReadyReport::Ready{generation,pid,stable_ms,users,tcp_rpc_valid}=>{assert_eq!(generation,&g1);assert_eq!(*pid,new_pid);assert!(*stable_ms>=200);assert_eq!(users.len(),1);assert_eq!(users[0].applied,1);assert_eq!(users[0].pending,0);assert!(*tcp_rpc_valid);eprintln!("S4_EVIDENCE g1_initial_ready applied=1 pending=0 stable_ms={stable_ms}");},x=>panic!("real official P0-1 install + narrow readiness: {x:?}")}
    // C: real official SOCKS client sends 32 KiB echo through Activated G1 before readiness passes.
    let (client_pid,payload_len)=real_socks_transfer(&xray,&tmp.0,svc).await;assert_eq!(payload_len,32768);assert_ne!(client_pid,new_pid);
    let sampled=tx.sample_active_once(&probes[0],false).await;
    assert!(sampled.generation==g1&&sampled.skipped.is_none(),"real G1 collect trained policy: {sampled:?}");
    assert!(sampled.committed&&sampled.created_obligations>0,"real traffic delta committed as G1 obligation: {sampled:?}");
    // Amounts are deliberately NOT in the S4 report (frozen safe five-field shape). Verify the
    // actual durable amounts through the archived S3 facade's own read-only snapshot instead.
    let g1_snapshot=facade.snapshot();
    let snapshot_upload:i64=g1_snapshot.records.iter().filter(|r|r.generation==g1).map(|r|r.upload).sum();
    let snapshot_download:i64=g1_snapshot.records.iter().filter(|r|r.generation==g1).map(|r|r.download).sum();
    assert_eq!(snapshot_upload,32768,"S3 snapshot confirms real G1 uplink obligation");
    assert_eq!(snapshot_download,32768,"S3 snapshot confirms real G1 downlink obligation");
    assert_eq!(g1_snapshot.records.len(),sampled.created_obligations);
    assert!(g1_snapshot.records.iter().all(|r|r.generation==g1),"new G1 snapshot never includes old G0 records");
    let old_snapshot=app.traffic.snapshot();assert!(old_snapshot.records.iter().all(|r|r.generation==g0),"old G0 facade snapshot never includes new G1 obligations");
    eprintln!("S4_EVIDENCE g1_real_sample committed={} created={} s3_snapshot_amounts_match=true",sampled.committed,sampled.created_obligations);
    // Old G0 facade cannot sample fresh; G1 sample is independent of old generation.
    let old_after=app.traffic.sample(&target,&[],false);assert_eq!(old_after.skipped.as_deref(),Some("stale_generation_handle"));
    // Purposeful control: P0-1 reconciliation on a fresh probe with an unmatched inbound tag stays
    // pending through T_ready; the candidate is Activated and has already produced real G1 bytes.
    let mut bad_probes=vec![S4UserProbe::from_controller(&app.controllers[0]).with_unmatched_inbound_tag_for_test("s4_missing_inbound_tag")];
    let ready=tx.confirm_users_and_readiness(&mut bad_probes).await;
    match &ready{S4ReadyReport::NotReady{code,users}=>{assert_eq!(*code,"p0_1_not_converged","real P0-1 unresolved classification: {ready:?}");assert_eq!(users[0].desired,1);assert_eq!(users[0].applied,0);assert!(users[0].pending>0);assert!(!users[0].converged)},x=>panic!("purposeful P0-1 mismatch must not be ready: {x:?}")}
    eprintln!("S4_EVIDENCE g1_readiness_failed code=p0_1_not_converged before_cleanup=true");
    // Failure after Activated: final real non-destructive seal must succeed before physical cleanup.
    let cleanup=tx.cleanup_failed(&probes,TerminateReason::OperatorAbort).await;
    new_guard.0=None;
    assert!(cleanup.cleanup_confirmed&&cleanup.pid_exit_confirmed&&cleanup.ports_released,"G1 real exit+ports: {:?} {:?}",cleanup.code,cleanup.termination);
    assert!(matches!(cleanup.final_seal,Some(S4SealReport::Sealed{..})),"real final sealed receipt: {:?}",cleanup.final_seal);
    assert!(cleanup.p0_2_closed&&cleanup.termination.is_none(),"Sealed generation is not terminated");
    match app.traffic.generation_state(&g1){GenerationState::Sealed(receipt)=>{assert_eq!(receipt.generation,g1);assert!(!receipt.boundaries.is_empty(),"durable sealed boundaries include sampled G1 counters");let ledger=String::from_utf8_lossy(&app.traffic.test_read_ledger_bytes().unwrap()).to_string();let g1_mentions=ledger.matches(&g1).count();assert!(g1_mentions>=2,"G1 real bind/watermark/seal facts present in single ledger: mentions={g1_mentions}");eprintln!("S4_EVIDENCE g1_final_seal generation={} boundary_count={} ledger_g1_mentions={}",receipt.generation,receipt.boundaries.len(),g1_mentions);},x=>panic!("G1 final Sealed missing: {x:?}")}
    assert!(all_ports_released(&[svc,app.api_port]).unwrap());
    assert!(tx.active_facade().is_none());
    // Same authority/Core: reserve next G2 but deliberately never spawn; cleanup must terminate reserved with None PID and risk Possible.
    let r2=tx.reserve_next_generation().await;let g2=match r2{S4ReserveReport::Reserved{generation}=>generation,x=>panic!("reserve G2 on same core: {x:?}")};assert_ne!(g2,g1);
    let c2=tx.cleanup_failed(&probes,TerminateReason::SpawnFailed).await;
    assert!(c2.cleanup_confirmed&&c2.pid_exit_confirmed&&c2.ports_released);
    assert!(c2.candidate_pid.is_none(),"never-spawned reserved closes with None pid");
    assert!(c2.p0_2_closed,"reserved never spawned is terminable on G1 current-control: code={} term={:?}",c2.code,c2.termination);
    match &c2.termination{Some(TerminateOutcome::TerminatedUnsealed{receipt})=>{assert_eq!(receipt.generation,g2);assert_eq!(receipt.candidate_pid,None);assert!(receipt.cleanup_confirmed&&receipt.unknown_tail_possible)},x=>panic!("expected real S3 risk closure: {x:?}")}
    assert!(matches!(app.traffic.generation_state(&g2),GenerationState::TerminatedUnsealed{unknown_tail_possible:true,..}));
    // B: sequential run_attempt once, real official candidate with invalid protocol exits early.
    let badwork=tmp.0.join("candidate-g3-bad-early-exit");std::fs::create_dir_all(&badwork).unwrap();
    let mut badcfg=candidate_config(&tmp.0,&badwork,app.api_port);
    if let Some(arr)=badcfg.get_mut("inbounds").and_then(Value::as_array_mut){for ib in arr{if ib.get("tag").and_then(Value::as_str)!=Some("api"){ib["protocol"]=json!("definitely_invalid_protocol_s4");}}}
    let report=tx.run_attempt(S4CandidateSpec{xray_bin:xray.clone(),work_dir:badwork.clone(),api_port:app.api_port,access_log:badwork.join("runtime/access.log").display().to_string(),config:badcfg,expected_tcp_ports:vec![]},&mut probes,TerminateReason::EarlyExit).await;
    assert!(matches!(report.reserve,Some(S4ReserveReport::Reserved{..}))&&matches!(report.spawn,Some(S4SpawnReport::Spawned{..}))&&matches!(report.activate,Some(S4ActivateReport::NotReadable{..}))&&report.ready.is_none()&&report.seal.is_none(),"real early exit never activates: {report:?}");
    assert_ne!(report.generation,g2);
    let rc3=report.cleanup.as_ref().unwrap();assert!(rc3.cleanup_confirmed&&rc3.p0_2_closed,"spawned reserved early-exit closed with real risk: {report:?}");
    assert_eq!(rc3.code,"terminated_unsealed_risk_possible","{report:?}");
    assert!(rc3.final_seal.is_none(),"never Activated -> no fake seal");
    let g3=report.generation.clone();
    assert!(matches!(app.traffic.generation_state(&g3),GenerationState::TerminatedUnsealed{unknown_tail_possible:true,..}));
    // C second branch: real official G4 becomes Activated, then its API becomes unreachable while
    // the process exits. Final seal must truthfully be NotSealed and cleanup must persist S3 risk.
    let r4=tx.reserve_next_generation().await;let g4=match r4{S4ReserveReport::Reserved{generation}=>generation,x=>panic!("reserve G4 after real closures: {x:?}")};
    let work4=tmp.0.join("candidate-g4-api-unreadable");std::fs::create_dir_all(&work4).unwrap();
    let cfg4=candidate_config(&tmp.0,&work4,app.api_port);
    let pid4=match tx.spawn_with_token(S4CandidateSpec{xray_bin:xray.clone(),work_dir:work4.clone(),api_port:app.api_port,access_log:work4.join("runtime/access.log").display().to_string(),config:cfg4,expected_tcp_ports:vec![]}).await{S4SpawnReport::Spawned{pid,..}=>pid,x=>panic!("spawn G4: {x:?}")};
    let mut guard4=OwnedPid(Some(pid4));
    assert!(matches!(tx.activate_if_readable().await,S4ActivateReport::Activated{..}),"G4 official becomes Activated before API loss");
    let _=std::process::Command::new("taskkill").args(["/PID",&pid4.to_string(),"/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let c4=tx.cleanup_failed(&probes,TerminateReason::ApiUnreadable).await;guard4.0=None;
    assert!(c4.cleanup_confirmed&&c4.pid_exit_confirmed&&c4.ports_released,"G4 dead official PID/ports confirm: {c4:?} code={}",c4.code);
    assert!(matches!(c4.final_seal,Some(S4SealReport::NotSealed{..})),"API unreadable must not fake Sealed: {:?}",c4.final_seal);
    assert!(c4.p0_2_closed&&c4.code=="terminated_unsealed_risk_possible","G4 Activated-unsealed risk closure: code={} term={:?}",c4.code,c4.termination);
    match &c4.termination{Some(TerminateOutcome::TerminatedUnsealed{receipt})=>{assert_eq!(receipt.generation,g4);assert_eq!(receipt.candidate_pid,Some(pid4));assert!(receipt.cleanup_confirmed&&receipt.unknown_tail_possible)},x=>panic!("expected Activated G4 terminate risk Possible: {x:?}")}
    assert!(matches!(app.traffic.generation_state(&g4),GenerationState::TerminatedUnsealed{unknown_tail_possible:true,..}));
    eprintln!("S4_EVIDENCE g4_api_unreadable final_seal_not_sealed=true termination=terminated_unsealed risk_possible=true pid={pid4}");
    // B/sticky: G5 is Activated, but an independent labelled helper owns an extra expected port.
    // kill of official G5 exits its PID while that expected port remains occupied: cleanup must be
    // Unconfirmed/sticky, must NOT call S3 terminate, and reserve/spawn/activate stay refused.
    let helper_port=port();
    let helper=std::process::Command::new("python").args(["-c",&format!("import socket,time; s=socket.socket(); s.bind(('127.0.0.1',{helper_port})); s.listen(); time.sleep(20)")]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().expect("independent TCP occupant helper");let helper_launcher_pid=helper.id();std::mem::forget(helper);
    let mut helper_pid=helper_launcher_pid;let mut helper_ready=false;for _ in 0..150{match managed_port_views(&[helper_port]){Ok(v)if !v[0].tcp_pids.is_empty()=>{helper_pid=v[0].tcp_pids[0];helper_ready=true;break},_=>tokio::time::sleep(Duration::from_millis(20)).await}}assert!(helper_ready,"labelled helper owns extra expected port (OS-reported owner {helper_pid})");let mut helper_guard=OwnedPid(Some(helper_pid));
    let g5=match tx.reserve_next_generation().await{S4ReserveReport::Reserved{generation}=>generation,x=>panic!("reserve G5: {x:?}")};
    let work5=tmp.0.join("candidate-g5-sticky-ports");std::fs::create_dir_all(&work5).unwrap();let cfg5=candidate_config(&tmp.0,&work5,app.api_port);
    let pid5=match tx.spawn_with_token(S4CandidateSpec{xray_bin:xray.clone(),work_dir:work5.clone(),api_port:app.api_port,access_log:work5.join("runtime/access.log").display().to_string(),config:cfg5,expected_tcp_ports:vec![helper_port]}).await{S4SpawnReport::Spawned{pid,..}=>pid,x=>panic!("spawn G5: {x:?}")};let mut guard5=OwnedPid(Some(pid5));
    assert!(matches!(tx.activate_if_readable().await,S4ActivateReport::Activated{..}),"G5 Activated official");
    let g5_first=tx.cleanup_failed(&probes,TerminateReason::OperatorAbort).await;guard5.0=None;
    assert!(g5_first.pid_exit_confirmed&&!g5_first.ports_released&&!g5_first.cleanup_confirmed,"official G5 exited but labelled helper still holds expected port: {g5_first:?}");
    assert!(g5_first.termination.is_none()&&!g5_first.p0_2_closed,"unconfirmed ports must never terminate/write closure");
    assert!(matches!(app.traffic.generation_state(&g5),GenerationState::BoundActive),"P0-2 not falsely closed");
    assert!(matches!(tx.reserve_next_generation().await,S4ReserveReport::Rejected{reason:"cleanup_unconfirmed"}),"sticky refuses next reserve zero write");
    assert!(matches!(tx.spawn_with_token(S4CandidateSpec{xray_bin:xray.clone(),work_dir:work5.join("never"),api_port:app.api_port,access_log:String::new(),config:json!({}),expected_tcp_ports:vec![]}).await,S4SpawnReport::Failed{code:"sticky_degraded"}));
    assert!(matches!(tx.activate_if_readable().await,S4ActivateReport::Rejected{reason:"sticky_degraded"}));
    assert!(matches!(app.traffic.generation_state(&g5),GenerationState::BoundActive));
    // Explicit read-only reconfirm after the labelled helper is stopped; no second kill of G5.
    let _=std::process::Command::new("taskkill").args(["/PID",&helper_launcher_pid.to_string(),"/T","/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();if helper_pid!=helper_launcher_pid{let _=std::process::Command::new("taskkill").args(["/PID",&helper_pid.to_string(),"/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();}helper_guard.0=None;
    let mut released=false;for _ in 0..100{if all_ports_released(&[helper_port]).unwrap(){released=true;break}tokio::time::sleep(Duration::from_millis(20)).await}assert!(released);
    let recon=tx.reconfirm_after_unconfirmed().await;assert!(recon.confirmed&&recon.pid_exit_confirmed&&recon.ports_released&&recon.code=="reconfirmed_physical_only","{recon:?}");
    let g5_second=tx.cleanup_failed(&probes,TerminateReason::OperatorAbort).await;
    assert!(g5_second.cleanup_confirmed&&g5_second.p0_2_closed&&g5_second.code=="terminated_unsealed_risk_possible","physical reconfirm enables explicit cleanup, no automatic retry: {g5_second:?}");
    match &g5_second.termination{Some(TerminateOutcome::TerminatedUnsealed{receipt})=>{assert_eq!(receipt.generation,g5);assert_eq!(receipt.candidate_pid,Some(pid5));assert!(receipt.unknown_tail_possible)},x=>panic!("G5 activated-unsealed risk: {x:?}")}
    eprintln!("S4_EVIDENCE g5_sticky first_exit_confirmed=true ports_released=false termination_calls=0 reconfirm_confirmed=true final_risk=true");
    // B: injected uncertainty after real reserve+spawn (explicit test-only hook; no real S3 append
    // occurred). The conservative branch performs physical cleanup only, never guesses reserved/
    // Never, never calls terminate on an Activated-or-Reserved ambiguity, and cannot be cleared by
    // read-only reconfirm; restart/RecoveryReview is required.
    let g6=match tx.reserve_next_generation().await{S4ReserveReport::Reserved{generation}=>generation,x=>panic!("reserve G6: {x:?}")};
    let work6=tmp.0.join("candidate-g6-uncertain-cancel");std::fs::create_dir_all(&work6).unwrap();let cfg6=candidate_config(&tmp.0,&work6,app.api_port);
    let pid6=match tx.spawn_with_token(S4CandidateSpec{xray_bin:xray.clone(),work_dir:work6.clone(),api_port:app.api_port,access_log:work6.join("runtime/access.log").display().to_string(),config:cfg6,expected_tcp_ports:vec![]}).await{S4SpawnReport::Spawned{pid,..}=>pid,x=>panic!("spawn G6: {x:?}")};let mut guard6=OwnedPid(Some(pid6));
    assert!(tx.simulate_activation_outcome_uncertain_for_test(),"injected drop-uncertainty hook active only in test-utils");
    assert!(matches!(tx.reserve_next_generation().await,S4ReserveReport::Rejected{reason:"activation_outcome_unknown_cleanup_only"}));
    assert!(matches!(tx.spawn_with_token(S4CandidateSpec{xray_bin:xray.clone(),work_dir:work6.join("never"),api_port:app.api_port,access_log:String::new(),config:json!({}),expected_tcp_ports:vec![]}).await,S4SpawnReport::Failed{code:"activation_outcome_unknown_cleanup_only"}));
    let c6=tx.cleanup_failed(&probes,TerminateReason::OperatorAbort).await;guard6.0=None;
    assert!(c6.cleanup_confirmed&&c6.pid_exit_confirmed&&c6.ports_released,"uncertain branch still only physical kill/ports: {c6:?}");
    assert!(c6.final_seal.is_none()&&c6.termination.is_none()&&!c6.p0_2_closed&&c6.code=="activation_outcome_unknown_risk","never fake sealed/closed on unknown activation: {c6:?}");
    let r6=tx.reconfirm_after_unconfirmed().await;assert!(r6.confirmed&&r6.code=="physical_reconfirmed_activation_unknown_remains","physical observation is truthful but must not clear unknown activation risk: {r6:?}");
    assert!(matches!(tx.reserve_next_generation().await,S4ReserveReport::Rejected{reason:"activation_outcome_unknown_risk"}),"even physically released, unknown activation stays sticky");
    assert!(all_ports_released(&[svc,app.api_port]).unwrap());assert_ne!(g6,g5);
    assert!(matches!(app.traffic.generation_state(&g6),GenerationState::ReservedUnconfirmed{..}),"actual unhooked S3 state stayed reserved; S4 did not fabricate Activated or terminate it");
    eprintln!("S4_EVIDENCE g6_injected_uncertainty physical_cleanup=true p0_2_closed=false sticky_remains=true actual_s3_reserved_unconfirmed=true");
    let _=app.request_shutdown().await;
    drop(tx);drop(app);drop(p);
}
