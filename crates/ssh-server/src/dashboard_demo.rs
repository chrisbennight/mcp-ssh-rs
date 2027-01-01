//! Disposable browser review server and session-history regression fixture.
//! All SSH traffic stays on loopback; the target returns fixed text without a shell.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use russh::keys::{self, ssh_key};
use russh::server::{self, Auth, Msg, Server as _};
use russh::{Channel, ChannelId};
use ssh_core::clock::SystemClock;
use ssh_core::command::CommandIntent;
use ssh_core::connect::{CredentialError, CredentialSource};
use ssh_core::mediate::Executed;
use ssh_core::secret::Secret;
use ssh_core::session::Purpose;
use ssh_core::{HostId, PrincipalId, RoleId};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;
use tower::ServiceExt as _;

#[derive(Clone)]
struct DemoTarget;

impl server::Server for DemoTarget {
    type Handler = Self;
    fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl server::Handler for DemoTarget {
    type Error = russh::Error;
    async fn auth_publickey(
        &mut self,
        _: &str,
        _: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }
    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        // Left running, for tests that stop it.
        if command.starts_with(b"'tail'") {
            return Ok(());
        }
        session.data(channel, b"Demo target: check completed\n".to_vec())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

struct DemoKey(String);
impl CredentialSource for DemoKey {
    async fn fetch(
        &self,
        _: &ssh_core::registry::CredentialRef,
    ) -> Result<Secret<String>, CredentialError> {
        Ok(Secret::new(self.0.clone()))
    }
}

type DemoBastion = Bastion<SystemClock, DemoKey>;

struct DemoHistory(Arc<DemoBastion>);

impl DemoHistory {
    fn entries(&self) -> Vec<audit_history::Entry> {
        self.0
            .ledger()
            .entries()
            .into_iter()
            .rev()
            .map(|entry| {
                let mut wire: audit_history::Entry =
                    serde_json::from_value(serde_json::to_value(entry).unwrap()).unwrap();
                wire.source_nanos = 1_800_000_000_000_000_000_u64.saturating_add(wire.sequence);
                wire
            })
            .collect()
    }
}

impl ReadsAudit for DemoHistory {
    fn page<'a>(
        &'a self,
        query: &'a audit_history::Query,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<audit_history::Page, audit_history::ReadError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let entries = self
                .entries()
                .into_iter()
                .filter(|entry| {
                    (query.host.is_empty() || entry.host == query.host)
                        && (query.session.is_empty() || entry.session == query.session)
                })
                .collect();
            Ok(audit_history::Page {
                entries,
                next_before: None,
                window_start: 1_700_000_000_000_000_000,
            })
        })
    }
    fn transcript<'a>(
        &'a self,
        query: &'a audit_history::TranscriptQuery,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<audit_history::TranscriptPage, audit_history::ReadError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            Ok(audit_history::TranscriptPage {
                evidence_limited: false,
                entries: self
                    .entries()
                    .into_iter()
                    .filter(|entry| entry.session == query.session.as_str())
                    .collect(),
                next_before: None,
                window_start: 1_700_000_000_000_000_000,
                window_end: 1_900_000_000_000_000_000,
            })
        })
    }
    fn output<'a>(
        &'a self,
        query: &'a audit_history::OutputQuery,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<audit_history::Entry>, audit_history::ReadError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            Ok(self.entries().into_iter().find(|entry| {
                entry.session == query.session.as_str()
                    && wire_string(&entry.event, "run") == Some(query.run.as_str())
            }))
        })
    }
}

async fn populated() -> (Arc<DemoBastion>, SessionId) {
    populated_recording_to(None).await
}

async fn populated_recording_to(
    records: Option<Arc<dyn ssh_core::audit::Records>>,
) -> (Arc<DemoBastion>, SessionId) {
    let host_key = keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519).unwrap();
    let pinned = host_key.public_key().to_openssh().unwrap().to_string();
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        ..Default::default()
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        DemoTarget.run_on_socket(config, &listener).await.unwrap();
    });
    let host = serde_json::json!({ "address": address, "host_key": pinned, "roles": {
        "operator": {"user": "demo", "access_class": "privileged", "credential": "demo"}
    }});
    let registry = ssh_core::registry::Registry::from_json(
        &serde_json::json!({"demo-dns": host, "demo-web": host}).to_string(),
    )
    .unwrap();
    let client_key = keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519)
        .unwrap()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();
    let bastion = Arc::new(Bastion::recording_to(
        Arc::new(SystemClock::new().unwrap()),
        registry,
        ssh_core::policy::Engine::new(ssh_core::policy::ReviewMode::Privileged),
        DemoKey(client_key),
        crate::settings::bounds(),
        records,
    ));
    let principal = PrincipalId::parse("demo-agent").unwrap();
    let session = bastion
        .open_session(
            principal.clone(),
            HostId::parse("demo-dns").unwrap(),
            RoleId::parse("operator").unwrap(),
            Purpose::parse("Investigate intermittent DNS failures").unwrap(),
            AccessClass::Privileged,
        )
        .await
        .unwrap();
    let command = vec!["systemctl".into(), "status".into(), "unbound".into()];
    let intent = CommandIntent::parse("Check whether the DNS service is running").unwrap();
    let held = bastion
        .exec_intended(&principal, &session.id, intent.clone(), command.clone())
        .await
        .unwrap();
    let Executed::AwaitingApproval { asked, .. } = held else {
        panic!("expected approval");
    };
    bastion
        .approve_session(&asked.asked().id, "demo-operator".into(), None)
        .unwrap();
    bastion
        .exec_intended(&principal, &session.id, intent, command)
        .await
        .unwrap();
    for index in 1..=25 {
        let result = bastion
            .exec_intended(
                &principal,
                &session.id,
                CommandIntent::parse("Compare DNS responses after session approval").unwrap(),
                vec!["dig".into(), format!("check-{index}.example.test")],
            )
            .await
            .unwrap();
        assert!(matches!(result, Executed::Ran { .. }));
    }
    for index in 1..=7 {
        bastion
            .open_session(
                principal.clone(),
                HostId::parse("demo-web").unwrap(),
                RoleId::parse("operator").unwrap(),
                Purpose::parse(&format!("Earlier investigation {index}")).unwrap(),
                AccessClass::Privileged,
            )
            .await
            .unwrap();
    }
    (bastion, session.id)
}

/// How an agent finds a run whose `ssh_exec` response it never received.
#[tokio::test]
async fn progress_without_a_run_lists_the_runs_of_the_session() {
    let (bastion, session) = populated().await;
    let arguments = serde_json::json!({
        "host": "demo-dns", "role": "operator", "access_class": "privileged",
        "session": session.as_str(),
    });
    let listed = crate::tools::dispatch(
        &bastion,
        &crate::notify::Silence,
        None,
        &crate::mcp::AuthenticatedPrincipal::new(PrincipalId::parse("demo-agent").unwrap()),
        rmcp::model::CallToolRequestParams::new(crate::tools::PROGRESS)
            .with_arguments(arguments.as_object().unwrap().clone()),
    )
    .await
    .unwrap()
    .structured_content
    .unwrap();
    assert_eq!(
        listed.pointer("/runs").unwrap().as_array().unwrap().len(),
        26
    );
    let newest = |field| {
        listed
            .pointer(&format!("/runs/0/{field}"))
            .unwrap()
            .as_str()
            .unwrap()
    };
    assert!(newest("command").contains("check-25.example.test"));
    assert!(ssh_core::run::RunId::parse(newest("run")).is_ok());
}

/// Stopping work cannot depend on a free worker, because a stalled audit output
/// can leave every one of them waiting.
#[tokio::test]
async fn cancelling_and_closing_take_effect_with_no_worker_free() {
    use futures_util::FutureExt as _;
    use ssh_core::run::{Cancellation, RunState};

    let (bastion, session) = populated().await;
    let caller = PrincipalId::parse("demo-agent").unwrap();
    for log in ["first", "second"] {
        let (bastion, caller, session) = (bastion.clone(), caller.clone(), session.clone());
        tokio::spawn(async move {
            let intent = CommandIntent::parse("follow a log").unwrap();
            let command = vec!["tail".into(), "-f".into(), log.into()];
            bastion
                .exec_intended(&caller, &session, intent, command)
                .await
        });
    }
    let until = async |done: &dyn Fn() -> bool| {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
    };
    let running = || {
        let mut runs = bastion.session_runs(&caller, &session).unwrap();
        runs.retain(|run| run.state == RunState::Running);
        runs
    };
    until(&|| running().len() == 2).await.unwrap();
    let mut started = running().into_iter().map(|run| run.run);
    let (cancelled, other) = (started.next().unwrap(), started.next().unwrap());

    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Arc::new(std::sync::Mutex::new(released));
    let mut occupied = Vec::new();
    loop {
        let released = released.clone();
        let mut work = Box::pin(bastion.blocking(move |_| {
            let _ = released.lock().unwrap().recv();
        }));
        match work.as_mut().now_or_never() {
            None => occupied.push(work),
            Some(refused) => {
                assert_eq!(refused, Err(ssh_core::mediate::MediationError::Busy));
                break;
            }
        }
    }

    let call = |tool: &'static str, run: Option<&str>| {
        let mut arguments = serde_json::json!({
            "host": "demo-dns", "role": "operator", "access_class": "privileged",
            "session": session.as_str(),
        });
        let arguments = arguments.as_object_mut().unwrap();
        if let Some(run) = run {
            arguments.insert("run".into(), run.into());
        }
        let params =
            rmcp::model::CallToolRequestParams::new(tool).with_arguments(arguments.clone());
        let (bastion, caller) = (bastion.clone(), caller.clone());
        tokio::spawn(async move {
            crate::tools::dispatch(
                &bastion,
                &crate::notify::Silence,
                None,
                &crate::mcp::AuthenticatedPrincipal::new(caller),
                params,
            )
            .await
        })
    };
    let observed = |run| bastion.observe_progress(run).unwrap();
    let cancelling = call(crate::tools::CANCEL, Some(cancelled.as_str()));
    until(&|| observed(&cancelled).cancellation == Cancellation::SignalSent)
        .await
        .expect("the command was not told to stop");
    assert_eq!(observed(&other).state, RunState::Running);
    let closing = call(crate::tools::CLOSE_SESSION, None);
    until(&|| observed(&other).state != RunState::Running)
        .await
        .expect("the connection was not closed");

    drop(release);
    for answer in [cancelling, closing] {
        assert_ne!(answer.await.unwrap().unwrap().is_error, Some(true));
    }
}

/// A file must still be there when its approval is given, however long that
/// takes, and must not hold a slot once the approval is out of the question.
#[tokio::test]
async fn a_file_waiting_on_an_approval_lasts_as_long_as_the_approval_can() {
    let (bastion, approved) = populated().await;
    let caller = PrincipalId::parse("demo-agent").unwrap();
    let session = bastion
        .recent_session_snapshots(8)
        .into_iter()
        .map(|snapshot| snapshot.session.id)
        .find(|id| *id != approved)
        .unwrap();
    let clock = Arc::new(ssh_core::clock::TestClock::at(0));
    let files =
        Arc::new(crate::transfer::Transfers::new(clock.clone(), "https://ssh.example").unwrap());
    let staged = async || {
        let sink = files.file_destination(&caller, None, false).await.unwrap();
        let mut bytes = std::io::Cursor::new(b"waiting");
        sink.receive(&mut bytes).await.unwrap().uri
    };
    let upload = async |source: &str| {
        let arguments = serde_json::json!({
            "host": "demo-web", "role": "operator", "access_class": "privileged",
            "session": session.as_str(), "intent": "place the report",
            "path": "/tmp/report", "source": source, "overwrite": false,
        });
        crate::tools::dispatch_with_files(
            Some(&files),
            &bastion,
            &crate::notify::Silence,
            None,
            &crate::mcp::AuthenticatedPrincipal::new(caller.clone()),
            rmcp::model::CallToolRequestParams::new("ssh_upload")
                .with_arguments(arguments.as_object().unwrap().clone()),
        )
        .await
        .unwrap()
        .structured_content
        .unwrap()
    };
    let (earlier, newest) = (staged().await, staged().await);
    for source in [&earlier, &newest] {
        let waiting = upload(source).await;
        assert_eq!(waiting.get("outcome").unwrap(), "awaiting_approval");
        let why = waiting.get("why").unwrap().as_str().unwrap();
        assert!(why.contains("3600 seconds") && why.contains("900 seconds"));
    }

    // Nearly the whole hour to decide and fifteen minutes to collect.
    clock.advance(4_400_000);
    files.sweep().await;
    assert!(
        files.input(&caller, &earlier).await.is_err(),
        "a retry under a new reference kept both"
    );
    assert!(files.input(&caller, &newest).await.is_ok());

    let request = bastion.waiting_for_approval().pop().unwrap().id;
    let operator = ssh_core::approval::Approver::Human {
        who: "demo-operator".into(),
    };
    bastion.decide(&request, operator, false).unwrap();
    assert_eq!(upload(&newest).await.get("outcome").unwrap(), "refused");
    assert!(files.input(&caller, &newest).await.is_err());
}

#[tokio::test]
async fn commands_after_session_approval_are_present_in_history() {
    let (bastion, session) = populated().await;
    let observed = supervision::Observation::read(&bastion).session(session.as_str());
    assert!(observed.latest.contains("check-25.example.test"));
    assert!(observed.latest_when.starts_with("Completed"));
    let controls = session_shown(&bastion, bastion.session_snapshot(&session).unwrap());
    assert_eq!(controls.running, observed.running);
    assert_eq!(controls.waiting, observed.waiting);
    assert!(controls.work.latest_when.is_empty());
    assert!(observed.latest_outcome.contains("Exited { code: 0 }"));
    let history = DemoHistory(Arc::clone(&bastion));
    let entries = history.entries();
    let commands = wire_journeys(&entries, u64::MAX, 0, u64::MAX);
    for index in 1..=25 {
        assert!(
            commands.iter().any(|command| command
                .command
                .contains(&format!("check-{index}.example.test"))),
            "missing command {index}"
        );
    }
    assert_eq!(
        entries
            .iter()
            .filter(|entry| wire_event_name(&entry.event) == "completed")
            .count(),
        26
    );
    let mut cursor = None;
    let mut seen = std::collections::HashSet::new();
    let mut completed = 0;
    loop {
        let (page, next) = bastion.ledger().session_activity(&session, cursor, 7);
        let decisions: Vec<_> = page
            .iter()
            .filter(|entry| matches!(entry.event, ssh_core::audit::Event::Decided { .. }))
            .collect();
        assert!(decisions.len() <= 7);
        for decision in decisions {
            assert!(seen.insert(decision.sequence));
        }
        completed += page
            .iter()
            .filter(|entry| matches!(entry.event, ssh_core::audit::Event::Completed { .. }))
            .count();
        for entry in page {
            assert_eq!(entry.session, session);
        }
        if next.is_none() {
            break;
        }
        assert_ne!(next, cursor);
        cursor = next;
    }
    assert_eq!(
        seen.len(),
        26,
        "the approval request and its collection remain one operation"
    );
    assert_eq!(
        completed, 26,
        "pagination must keep each command's completion"
    );
    let app = routes(Arc::clone(&bastion)).layer(axum::Extension(Operator("demo-operator".into())));
    let body = get_html(app.clone(), &format!("/sessions/{}", session.as_str())).await;
    assert!(body.contains("check-25.example.test"));
    assert!(body.contains("Completed · exit 0"));
    assert!(body.contains("Confirm end session"));
    assert!(body.contains("8 / 32"));
    assert!(body.contains("retained operation evidence only"));
    let (_, next) = bastion
        .ledger()
        .session_activity(&session, None, audit_history::PAGE_SIZE);
    let next = next.unwrap();
    assert!(body.contains(&format!("before={next}")));
    let older = get_html(
        app.clone(),
        &format!(
            "/sessions/{}?source=current&before={next}",
            session.as_str()
        ),
    )
    .await;
    assert!(older.contains("check-1.example.test"));
    assert!(!older.contains("check-25.example.test"));
    let history = get_html(
        app,
        &format!("/sessions/{}?source=history", session.as_str()),
    )
    .await;
    assert!(history.contains("Saved history could not be read"));
    assert!(
        history.contains("Confirm end session"),
        "unavailable history hid recovery"
    );
}

async fn get_html(app: Router, uri: &str) -> String {
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    String::from_utf8(
        axum::body::to_bytes(response.into_body(), 4 << 20)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

/// Records everything until told to refuse.
#[derive(Default)]
struct RefusesWhenTold(std::sync::atomic::AtomicBool);

impl ssh_core::audit::Records for RefusesWhenTold {
    fn wrote(&self, _: &ssh_core::audit::Entry) -> Result<(), ssh_core::audit::NotRecorded> {
        if self.0.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ssh_core::audit::NotRecorded("the disk is full".into()));
        }
        Ok(())
    }
}

#[tokio::test]
async fn an_operator_is_told_why_an_action_could_not_be_recorded() {
    let records = Arc::new(RefusesWhenTold::default());
    let (bastion, session) = populated_recording_to(Some(records.clone())).await;
    let approval = bastion.standing_approvals().first().unwrap().0.id.clone();
    let app = routes(bastion).layer(axum::Extension(Operator("demo-operator".into())));
    records.0.store(true, std::sync::atomic::Ordering::Relaxed);
    for (uri, form, effect) in [
        (
            format!("/approvals/standing/{}", approval.as_str()),
            "decision=revoke",
            "it remains revoked",
        ),
        (
            format!("/sessions/{}/terminate", session.as_str()),
            "decision=terminate",
            "The session has ended",
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header(FETCH_SITE_HEADER, "same-origin")
                    .body(axum::body::Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{uri}"
        );
        let body = axum::body::to_bytes(response.into_body(), 4 << 20)
            .await
            .unwrap();
        let shown = String::from_utf8_lossy(&body);
        assert!(
            shown.contains("the disk is full") && shown.contains(effect),
            "{uri}: {shown}"
        );
    }
}

#[tokio::test]
async fn operator_can_recover_a_slot_without_log_service_or_agent_credentials() {
    let (bastion, session) = populated().await;
    let app = routes(Arc::clone(&bastion)).layer(axum::Extension(Operator("demo-operator".into())));
    for (site, decision, status) in [
        ("cross-site", "terminate", StatusCode::FORBIDDEN),
        ("same-origin", "approve", StatusCode::BAD_REQUEST),
        ("same-origin", "terminate", StatusCode::SEE_OTHER),
    ] {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/sessions/{}/terminate", session.as_str()))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header(FETCH_SITE_HEADER, site)
                    .body(axum::body::Body::from(format!("decision={decision}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(
            bastion.session_snapshot(&session).is_some(),
            status != StatusCode::SEE_OTHER
        );
    }
    let principal = PrincipalId::parse("demo-agent").unwrap();
    assert_eq!(bastion.session_usage(&principal), (7, 32));
    assert!(bastion.standing_approvals().is_empty());
    let replacement = bastion
        .open_session(
            principal.clone(),
            HostId::parse("demo-dns").unwrap(),
            RoleId::parse("operator").unwrap(),
            Purpose::parse("Continue investigation").unwrap(),
            AccessClass::Privileged,
        )
        .await
        .unwrap();
    assert_ne!(replacement.id, session);
    assert_eq!(bastion.session_usage(&principal), (8, 32));
    let entries = bastion.ledger().entries();
    assert!(entries.iter().any(|entry| entry.session == session && entry.principal == principal && matches!(&entry.event, ssh_core::audit::Event::SessionTerminated { operator } if operator.as_str() == "demo-operator")));
    let filtered = get_html(app, "/sessions?host=demo-dns").await;
    assert!(filtered.contains("Continue investigation"));
    assert!(!filtered.contains("Earlier investigation"));
}

#[tokio::test]
#[ignore = "starts a loopback-only UI for manual browser review"]
async fn serve_browser_review() {
    let (bastion, session) = populated().await;
    let reader: Arc<dyn ReadsAudit> = Arc::new(DemoHistory(Arc::clone(&bastion)));
    let app = axum::Router::new()
        .nest("/dashboard", routes_with_audit(bastion, reader))
        .layer(axum::Extension(Operator("demo-operator".into())));
    let listener = TcpListener::bind(("127.0.0.1", 18765)).await.unwrap();
    println!(
        "DEMO_URL=http://127.0.0.1:18765/dashboard/sessions/{session}",
        session = session.as_str()
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::time::sleep(Duration::from_secs(7200)).await;
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn waiting_for_agent_is_selected_before_the_page_limit() {
    let (bastion, _) = populated().await;
    let principal = ssh_core::PrincipalId::parse("agent").unwrap();
    let session = bastion
        .open_session(
            principal.clone(),
            ssh_core::HostId::parse("demo-web").unwrap(),
            ssh_core::RoleId::parse("operator").unwrap(),
            ssh_core::session::Purpose::parse("inspect service health").unwrap(),
            AccessClass::Privileged,
        )
        .await
        .unwrap();
    let intent = CommandIntent::parse("inspect service health").unwrap();
    let outcome = bastion
        .exec_intended(
            &principal,
            &session.id,
            intent.clone(),
            vec!["check".into()],
        )
        .await
        .unwrap();
    let Executed::AwaitingApproval { asked, .. } = outcome else {
        panic!("review required")
    };
    bastion
        .decide(
            &asked.asked().id,
            Approver::Human {
                who: "chris".into(),
            },
            true,
        )
        .unwrap();
    // Newer retained requests must not hide an older uncollected approval.
    for index in 0..24 {
        let command =
            ssh_core::command::Command::new(vec!["other".into(), index.to_string()]).unwrap();
        let decision = ssh_core::policy::Engine::new(ssh_core::policy::ReviewMode::Privileged)
            .decide(&session, command);
        bastion
            .ledger()
            .record_intent(decision, intent.clone())
            .unwrap();
    }
    let app = routes(bastion).layer(axum::Extension(Operator("chris".into())));
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/activity?view=waiting_agent")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(
        axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert_eq!(body.matches("data-operation=").count(), 1);
    assert!(body.contains("Waiting for agent"));
    assert!(body.contains("1 matching operations"));
}

#[tokio::test]
async fn completion_time_page_exports_keep_the_displayed_operation_identity() {
    let (bastion, _) = populated().await;
    let entries = bastion.ledger().entries();
    let (root, completion) = entries
        .iter()
        .find_map(|completion| {
            let ssh_core::audit::Event::Completed { decided, .. } = &completion.event else {
                return None;
            };
            let authority = entries.iter().find(|entry| entry.sequence == *decided)?;
            let root = if let ssh_core::audit::Event::Approved { decided, .. } = &authority.event {
                entries.iter().find(|entry| entry.sequence == *decided)?
            } else {
                authority
            };
            (root.at < completion.at).then_some((root, completion))
        })
        .expect("loopback fixture contains a request before its completion");
    let digest = root.digest.as_str().to_owned();
    let params = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("source", "current")
        .append_pair("time_basis", "completed")
        .append_pair("service_start", &completion.at.to_string())
        .append_pair("service_end", &completion.at.to_string())
        .append_pair("instance", bastion.ledger().instance_id())
        .finish();
    let app = routes(bastion).layer(axum::Extension(Operator("demo-operator".into())));
    let page = get_html(app.clone(), &format!("/activity?{params}")).await;
    assert!(page.contains(&format!("data-operation=\"{digest}\"")));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("investigation", &format!("/dashboard/activity?{params}"))
        .append_pair("page_ids", &digest)
        .append_pair("scope", "page")
        .finish();
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/activity/export?{query}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 3 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        value.pointer("/manifest/exported_operations"),
        Some(&serde_json::json!(1))
    );
    assert_eq!(
        value.pointer("/manifest/missing_selected_ids"),
        Some(&serde_json::json!([]))
    );
    assert_eq!(
        value
            .pointer("/operations/0/id")
            .and_then(serde_json::Value::as_str),
        Some(digest.as_str())
    );
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(
            "investigation",
            &format!("/dashboard/activity?{params}&before=1"),
        )
        .append_pair("scope", "range")
        .finish();
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/activity/export?{query}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 3 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        value.pointer("/manifest/exported_operations"),
        Some(&serde_json::json!(1))
    );
    assert!(
        value
            .pointer("/manifest/definition/filters/before")
            .is_none()
    );
}

#[tokio::test]
async fn attention_includes_a_successful_completion_with_retired_request_evidence() {
    let (bastion, _) = populated().await;
    let completion = bastion
        .ledger()
        .entries()
        .into_iter()
        .rev()
        .find(|entry| matches!(entry.event, ssh_core::audit::Event::Completed { .. }))
        .unwrap();
    bastion.ledger().seal_before(completion.sequence);
    let app = routes(bastion).layer(axum::Extension(Operator("demo-operator".into())));
    let body = get_html(app, "/activity?source=current&view=attention").await;
    assert!(body.contains(&format!(
        "data-operation=\"{}\"",
        completion.digest.as_str()
    )));
    assert!(body.contains("Original request evidence unavailable"));
}
