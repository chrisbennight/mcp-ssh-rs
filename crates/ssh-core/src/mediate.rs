//! Audited SSH execution bound to a caller and configured account.
//! Effects require a recorded decision and, when configured, a valid human approval.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::approval::{
    AgreementId, Answer, ApprovalError, Approvals, Approver, Ask, Asked, RequestId, Standing,
    StandingApproval, StandingCoverage, Windows,
};
use crate::audit::{
    Accounted, AuditError, Authorization, Broken, Entry, EvaluationArtifact, Ledger, Receipt,
    Records, Verified,
};
use crate::clock::{Clock, Millis};
use crate::command::{Command, CommandError, CommandIntent};
use crate::connect::{ConnectError, Connection, Connector, CredentialSource};
use crate::policy::{Decision, Engine, PolicyError, Verdict};
use crate::registry::{Registry, ResolveError};
use crate::run::{Limits, Outcome, Progress, Report, RunError, RunId, RunState, Runs, Settled};
use crate::session::{
    Lifetime, Purpose, Session, SessionError, SessionId, SessionSnapshot, SessionStore,
    TooManySessions,
};
use crate::{AccessClass, HostId, PrincipalId, RoleId};

/// What came of asking to run a command.
///
/// Every variant is an answer. Only [`Executed::Ran`] means the target did
/// anything; the rest say why it did not, and which of them it is decides what
/// a caller should do next.
///
/// Not `Clone`: it carries the decision that authorized the work and, where
/// something ran, the report of what the target did. Both are things exactly
/// one of should exist, and a copy of either is a second claim about one event.
#[derive(Debug)]
pub enum Executed {
    /// Permitted, and here is what happened.
    Ran {
        decision: Decision,
        outcome: Arc<Report>,
        /// Who agreed, when a human's agreement is what allowed this.
        ///
        /// The approver rather than the grant: the grant was spent recording
        /// the agreement, and what is worth carrying afterwards is who said
        /// yes, not something that could be presented again.
        approved_by: Option<Approver>,
    },
    /// Permitted only with a human's agreement, which nobody has given yet.
    ///
    /// The command has **not** run. It is recorded as decided, so the wait is
    /// itself accounted for, and `asked` names the request a human will answer.
    /// What was decided about — the command and the facts behind it — travels
    /// inside the decision.
    ///
    /// Asking again after they answer is how the agent finds out: it is handed
    /// nothing to keep, and nothing it could present instead of asking.
    AwaitingApproval { decision: Decision, asked: Box<Ask> },
    /// A person agreed, and the agreement expired before anything collected it.
    ///
    /// The command has **not** run. `asked` names the fresh request now waiting
    /// in its place, so collecting an answer stays the act it always was: send
    /// the command again.
    ///
    /// Separate from `AwaitingApproval` so the difference can be said out loud.
    /// Asking again in silence leaves whoever agreed believing the work was
    /// done, and gives the agent nothing to tell them.
    ApprovalLapsed {
        decision: Decision,
        asked: Box<Ask>,
        /// Who agreed, before the agreement went uncollected.
        lapsed_from: Approver,
    },
    /// Not permitted. The command has not run and will not.
    ///
    /// `refused_by` names a person when the refusal is theirs rather than
    /// policy's. Both mean the same thing to a caller — do not send it again —
    /// but not to whoever reads the answer afterwards.
    Refused {
        decision: Decision,
        refused_by: Option<Approver>,
        /// The request a person refused.
        request: Option<RequestId>,
    },
}

enum Admission {
    Ready {
        decision: Decision,
        receipt: Box<Receipt>,
        approved_by: Option<Approver>,
    },
    Held(Executed),
}

/// What the service will not exceed.
///
/// Gathered rather than passed one by one, because they are one decision: how
/// much a deployment is willing to let a caller consume. Scattering them across
/// a constructor's arguments makes it easy to set one and forget the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Longest command, in bytes as sent: after quoting for the target's shell.
    pub command_bytes: usize,
    /// How long a session lives, and how long a lapsed one is remembered.
    pub lifetime: Lifetime,
    /// Most session slots one principal may hold, including pending opens.
    pub sessions_per_principal: usize,
    /// What a single execution may consume.
    pub run: Limits,
    /// How long a held request waits for a human, and how long their agreement
    /// then lasts.
    pub approval: Windows,
    /// Most commands one session may have waiting on a human at once.
    pub waiting_per_session: usize,
    /// Most output text the audit record stores from each stream.
    pub audit_output_bytes: usize,
}

impl Bounds {
    /// The longest a standing session agreement can answer for, whatever a
    /// grantor asks: the session's own maximum lifetime, because the session
    /// is what the agreement is about and nothing about it outlives it.
    const fn standing_cap(&self) -> Millis {
        self.lifetime.max
    }
}

/// Writes a command's completion the moment it finishes.
///
/// Holds only the record, never the run store, so nothing here can keep alive
/// the thing that is telling it. Releasing a finished run is a separate
/// question with a separate answer, and this deliberately does not touch it.
struct WritesCompletions<C: Clock> {
    ledger: Arc<Ledger<Arc<C>>>,
}

impl<C: Clock + 'static> Settled for WritesCompletions<C> {
    fn settled(&self, outcome: Outcome) {
        // An outcome already written is not a failure: this is the earliest
        // anyone could have written it, and every other path that reaches this
        // run tries again and is told it is already there.
        //
        // Anything else is. The run is what the record will not be able to
        // account for, so it is named — silence here is how a completion goes
        // missing without anybody being able to say which one.
        let run = outcome.run().as_str().to_owned();
        match self.ledger.record_outcome(outcome) {
            Ok(_) | Err(AuditError::AlreadyCompleted { .. }) => {}
            Err(why) => {
                tracing::error!(
                    %why,
                    run = %run,
                    "a command finished and its completion could not be recorded"
                );
            }
        }
    }
}

/// The connection a session is currently using, and the right to replace it.
///
/// Two locks rather than one, because they answer different questions. The map
/// says which session owns a connection at all; this says who may swap the one
/// inside. The inner lock is held only while dialling a replacement and never
/// while a command runs, so commands in one session stay concurrent while two
/// that both find the transport gone do not each dial their own.
///
/// The outer `Arc` is what lets the map lock be released before awaiting on the
/// inner one, which a caller must do: the map lock is a `std` lock and cannot
/// be held across an await.
type SessionConnection = Arc<tokio::sync::Mutex<Arc<Connection>>>;

/// The mediated service.
pub struct Bastion<C: Clock, S: CredentialSource> {
    clock: Arc<C>,
    sessions: Arc<SessionStore<Arc<C>>>,
    approvals: Arc<Approvals<Arc<C>>>,
    ledger: Arc<Ledger<Arc<C>>>,
    engine: Arc<Engine>,
    registry: Arc<Registry>,
    connector: Arc<Connector<S>>,
    runs: Arc<Runs>,
    /// One connection per session, held for its life — see
    /// [`SessionConnection`] for why the connection itself sits behind a
    /// second lock rather than in this map directly.
    ///
    /// A caller takes a handle and releases this lock before awaiting on it.
    /// Holding it across an await would serialise every session behind
    /// whichever command is currently running.
    connections: Arc<Mutex<HashMap<String, SessionConnection>>>,
    /// The longest a standing session agreement can answer for.
    standing_cap: Millis,
    command_bytes: usize,
    /// Set once the service is stopping, and never unset.
    ///
    /// A process on its way out waits for what is running to be recorded, and
    /// that wait means nothing if work can still start behind it. Stopping the
    /// listener is not enough: requests already accepted are still being
    /// handled, and one of them can reach here. So the refusal is here, where
    /// starting a command actually happens.
    stopping: Arc<AtomicBool>,
    /// Held while a session and its connection are published together, and
    /// while they are reconciled against each other.
    ///
    /// The two are separate maps, so a reconciliation that reads one and then
    /// the other can see a session opened in between as a connection belonging
    /// to nobody, and close a connection that is in use. Nothing is awaited
    /// under this, so it serialises only the moment of publishing.
    publishing: Arc<Mutex<()>>,
    blocking_capacity: Arc<tokio::sync::Semaphore>,
}

impl<C: Clock, S: CredentialSource> Clone for Bastion<C, S> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            sessions: Arc::clone(&self.sessions),
            approvals: Arc::clone(&self.approvals),
            ledger: Arc::clone(&self.ledger),
            engine: Arc::clone(&self.engine),
            registry: Arc::clone(&self.registry),
            connector: Arc::clone(&self.connector),
            runs: Arc::clone(&self.runs),
            connections: Arc::clone(&self.connections),
            standing_cap: self.standing_cap,
            command_bytes: self.command_bytes,
            stopping: Arc::clone(&self.stopping),
            publishing: Arc::clone(&self.publishing),
            blocking_capacity: Arc::clone(&self.blocking_capacity),
        }
    }
}

impl<C: Clock + 'static, S: CredentialSource + 'static> Bastion<C, S> {
    /// Runs synchronous state work without occupying an async runtime thread.
    /// Capacity stays with the worker if its caller stops waiting.
    pub async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(Self) -> T + Send + 'static,
    ) -> Result<T, MediationError> {
        let permit = Arc::clone(&self.blocking_capacity)
            .try_acquire_owned()
            .map_err(|_| {
                self.ledger.metrics().admission_refused();
                MediationError::Busy
            })?;
        self.blocking_with_permit(permit, work).await
    }

    async fn blocking_wait<T: Send + 'static>(
        &self,
        work: impl FnOnce(Self) -> T + Send + 'static,
    ) -> Result<T, MediationError> {
        let permit = Arc::clone(&self.blocking_capacity)
            .acquire_owned()
            .await
            .map_err(|_| MediationError::Stopping)?;
        self.blocking_with_permit(permit, work).await
    }

    async fn blocking_with_permit<T: Send + 'static>(
        &self,
        permit: tokio::sync::OwnedSemaphorePermit,
        work: impl FnOnce(Self) -> T + Send + 'static,
    ) -> Result<T, MediationError> {
        let owned = self.clone();
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work(owned)
        })
        .await
        {
            Ok(result) => Ok(result),
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(_) => Err(MediationError::Stopping),
        }
    }

    pub fn new(
        clock: Arc<C>,
        registry: Registry,
        engine: Engine,
        connector: S,
        bounds: Bounds,
    ) -> Self {
        Self::recording_to(clock, registry, engine, connector, bounds, None)
    }

    /// A service whose record also hands every entry to something that
    /// outlives the process.
    ///
    pub fn recording_to(
        clock: Arc<C>,
        registry: Registry,
        engine: Engine,
        connector: S,
        bounds: Bounds,
        records_to: Option<Arc<dyn Records>>,
    ) -> Self {
        // Built before the run store, which is told about it: a command that
        // finishes must get its entry then, rather than when something later
        // happens to look. An idle service is exactly when nothing looks.
        let ledger = match records_to {
            Some(records_to) => Ledger::recording_to(Arc::clone(&clock), records_to),
            None => Ledger::new(Arc::clone(&clock)),
        };
        let ledger = Arc::new(ledger.storing_output(bounds.audit_output_bytes));
        let metrics = ledger.metrics();
        Self {
            standing_cap: bounds.standing_cap(),
            command_bytes: bounds.command_bytes,
            sessions: Arc::new(SessionStore::new(
                Arc::clone(&clock),
                bounds.lifetime,
                bounds.sessions_per_principal,
            )),
            approvals: Arc::new(Approvals::new(
                Arc::clone(&clock),
                bounds.approval,
                bounds.waiting_per_session,
            )),
            ledger: Arc::clone(&ledger),
            engine: Arc::new(engine),
            registry: Arc::new(registry),
            connector: Arc::new(
                Connector::new(connector, crate::connect::Timeouts::default())
                    .with_metrics(Arc::clone(&metrics)),
            ),
            runs: Arc::new(
                Runs::watched(
                    bounds.run,
                    Some(Arc::new(WritesCompletions {
                        ledger: Arc::clone(&ledger),
                    })),
                )
                .with_metrics(metrics),
            ),
            connections: Arc::new(Mutex::new(HashMap::new())),
            stopping: Arc::new(AtomicBool::new(false)),
            publishing: Arc::new(Mutex::new(())),
            blocking_capacity: Arc::new(tokio::sync::Semaphore::new(64)),
            clock,
        }
    }

    /// Opens a session and the connection it will use.
    ///
    /// The connection is established here rather than at the first command, so
    /// that a host that cannot be reached or cannot be verified fails while the
    /// caller is still asking for access, rather than in the middle of work it
    /// thought was authorized.
    pub async fn open_session(
        &self,
        principal: PrincipalId,
        host: HostId,
        role: RoleId,
        purpose: Purpose,
        access_class: AccessClass,
    ) -> Result<Session, MediationError> {
        self.check_account(&host, &role, access_class)?;
        self.ledger.ready().map_err(MediationError::NotStarted)?;
        let target = self.registry.resolve(&host, &role)?;
        let opening = self
            .blocking(move |state| {
                state.sessions.note_work(&state.runs.working_sessions());
                state
                    .sessions
                    .reserve_owned(principal)
                    .inspect_err(|_| state.ledger.metrics().admission_refused())
            })
            .await??;
        // The target carries the host and role it was resolved for, so the
        // connection is labelled by the lookup that produced its address and
        // credential rather than by anything passed alongside.
        let connection = self.connector.connect(&target).await?;

        let opened = self
            .blocking(move |state| -> Result<_, MediationError> {
                // The session and its connection become visible together, so a
                // reconciliation cannot catch the session existing without its
                // connection or the other way round.
                let _publishing = state.publishing.lock().unwrap_or_else(|e| e.into_inner());
                let session = opening.open(host, role, purpose, access_class);
                state
                    .connections
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        session.id.as_str().to_owned(),
                        Arc::new(tokio::sync::Mutex::new(Arc::new(connection))),
                    );
                drop(_publishing);
                if let Err(why) = state.ledger.record_session_opened(&session) {
                    // Its caller never learns of it, so left behind it would
                    // hold one of their slots for its whole lifetime.
                    let _ = state.sessions.close(&session.id, &session.principal);
                    return Err(why.into());
                }
                Ok(session)
            })
            .await?;
        let session = match opened {
            Ok(session) => session,
            Err(why) => {
                self.release_orphaned().await;
                return Err(why.before_starting());
            }
        };

        // After the store has changed, not before: opening can itself evict a
        // lapsed session to make room, and reconciling first would leave what
        // this very call displaced. Opening is when the service grows, so it is
        // where it also lets go.
        self.reclaim().await;
        Ok(session)
    }

    pub fn metrics(&self) -> Arc<crate::metrics::Metrics> {
        self.ledger.metrics()
    }

    /// Longest command this service sends, in bytes after quoting.
    #[must_use]
    pub const fn command_bytes(&self) -> usize {
        self.command_bytes
    }

    /// Validates the caller's account label against administrator configuration.
    pub fn check_account(
        &self,
        host: &HostId,
        role: &RoleId,
        access_class: crate::AccessClass,
    ) -> Result<(), MediationError> {
        if self.registry.resolve(host, role)?.access_class() != access_class {
            return Err(MediationError::AccountMismatch);
        }
        Ok(())
    }

    /// Account selection is immutable for a session, including across reconnects.
    pub fn check_session_account(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        host: &HostId,
        role: &RoleId,
        access_class: crate::AccessClass,
    ) -> Result<(), MediationError> {
        self.sessions
            .check_binding(session, principal, host, role)?;
        self.check_account(host, role, access_class)
    }

    /// Test-only shorthand for execution-path tests whose subject is not
    /// caller-supplied intent. Production callers cannot omit it.
    #[cfg(test)]
    async fn exec(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        argv: Vec<String>,
    ) -> Result<Executed, MediationError> {
        let intent = match CommandIntent::parse("exercise the execution path") {
            Ok(intent) => intent,
            Err(_) => unreachable!("the fixed test intent is valid"),
        };
        self.exec_intended(principal, session, intent, argv).await
    }

    /// Execute a command after the shared account, review, and audit boundary.
    pub async fn exec_intended(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        agent_intent: CommandIntent,
        argv: Vec<String>,
    ) -> Result<Executed, MediationError> {
        let principal = principal.clone();
        let session = session.clone();
        let (session, admission) = self
            .blocking(move |state| {
                state.authorize_action(&principal, &session, agent_intent, || {
                    Command::new(argv)
                        .and_then(|command| command.fitting(state.command_bytes))
                        .map(crate::action::Action::execute)
                })
            })
            .await?
            .map_err(MediationError::before_starting)?;
        match admission {
            Admission::Held(executed) => Ok(executed),
            Admission::Ready {
                decision,
                receipt,
                approved_by,
            } => {
                let outcome = self.run_it(&session, *receipt).await?;
                Ok(Executed::Ran {
                    decision,
                    outcome: self.account_for_async(outcome).await?,
                    approved_by,
                })
            }
        }
    }

    /// Account ownership is checked before validation, review, or recording.
    fn authorize_action<E: Into<MediationError>>(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        agent_intent: CommandIntent,
        action: impl FnOnce() -> Result<crate::action::Action, E>,
    ) -> Result<(Session, Admission), MediationError> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(MediationError::Stopping);
        }
        self.ledger.ready()?;
        let session = self.sessions.use_session(session, principal)?;
        let action = action().map_err(Into::into)?;
        let decision = self.engine.decide_action(&session, action.clone());
        if decision.verdict() == Verdict::NeedsApproval
            && let Some(existing) = self.approvals.retry_existing_action(
                &session,
                &action,
                &agent_intent,
                |grant| -> Result<_, MediationError> {
                    Ok(self
                        .ledger
                        .record_existing_approval(&decision, &agent_intent, grant)?)
                },
            )?
        {
            let admission = match existing {
                Standing::Ready(recorded) => {
                    let (receipt, approver) = *recorded;
                    Admission::Ready {
                        decision,
                        receipt: Box::new(receipt),
                        approved_by: Some(approver),
                    }
                }
                Standing::Refused { by, request } => Admission::Held(Executed::Refused {
                    decision,
                    refused_by: Some(by),
                    request: Some(request),
                }),
                Standing::Waiting(asked) => {
                    let request = asked.asked().id.clone();
                    let recorded = self.approvals.use_standing(
                        &session.id,
                        |standing| -> Result<_, MediationError> {
                            self.apply_answer(&request, standing, true)?;
                            self.approvals.redeem_action_with(
                                &request,
                                principal,
                                &action,
                                &agent_intent,
                                |grant| -> Result<_, MediationError> {
                                    Ok(self.ledger.record_existing_approval(
                                        &decision,
                                        &agent_intent,
                                        grant,
                                    )?)
                                },
                            )
                        },
                    );
                    if let Some(recorded) = recorded {
                        let (receipt, approver) = recorded?;
                        Admission::Ready {
                            decision,
                            receipt: Box::new(receipt),
                            approved_by: Some(approver),
                        }
                    } else {
                        Admission::Held(Executed::AwaitingApproval { decision, asked })
                    }
                }
                Standing::Lapsed { asked, by } => Admission::Held(Executed::ApprovalLapsed {
                    decision,
                    asked,
                    lapsed_from: by,
                }),
            };
            return Ok((session, admission));
        }
        let intended = self.ledger.record_intent(decision, agent_intent)?;
        let admission = match intended.decision().verdict() {
            Verdict::Deny => {
                let (decision, _) = intended.into_parts();
                Admission::Held(Executed::Refused {
                    decision,
                    refused_by: None,
                    request: None,
                })
            }
            Verdict::Permit => {
                let (decision, receipt) = intended.into_parts();
                Admission::Ready {
                    decision,
                    receipt: Box::new(receipt.ok_or(MediationError::NoReceipt)?),
                    approved_by: None,
                }
            }
            Verdict::NeedsApproval => {
                let standing =
                    self.approvals
                        .ask_with(&intended, |grant| -> Result<_, MediationError> {
                            Ok(self.ledger.record_approval(&intended, grant)?)
                        })?;
                let lapsed_from = match &standing {
                    Standing::Lapsed { by, .. } => Some(by.clone()),
                    _ => None,
                };
                match standing {
                    Standing::Ready(recorded) => {
                        let (receipt, approver) = *recorded;
                        let (decision, _) = intended.into_parts();
                        Admission::Ready {
                            decision,
                            receipt: Box::new(receipt),
                            approved_by: Some(approver),
                        }
                    }
                    Standing::Waiting(asked) | Standing::Lapsed { asked, .. } => {
                        let request = asked.asked().id.clone();
                        // Selection, recording, and redemption remain serialized
                        // with withdrawal of the session agreement.
                        let recorded = self.approvals.use_standing(
                            &session.id,
                            |standing| -> Result<_, MediationError> {
                                self.apply_answer(&request, standing, true)?;
                                self.approvals.redeem_action_with(
                                    &request,
                                    principal,
                                    &action,
                                    intended.agent_intent(),
                                    |grant| -> Result<_, MediationError> {
                                        Ok(self.ledger.record_approval(&intended, grant)?)
                                    },
                                )
                            },
                        );
                        if let Some(recorded) = recorded {
                            let (receipt, approver) = recorded?;
                            let (decision, _) = intended.into_parts();
                            Admission::Ready {
                                decision,
                                receipt: Box::new(receipt),
                                approved_by: Some(approver),
                            }
                        } else {
                            let (decision, _) = intended.into_parts();
                            Admission::Held(match lapsed_from {
                                Some(by) => Executed::ApprovalLapsed {
                                    decision,
                                    asked,
                                    lapsed_from: by,
                                },
                                None => Executed::AwaitingApproval { decision, asked },
                            })
                        }
                    }
                    Standing::Refused { by, request } => {
                        let (decision, _) = intended.into_parts();
                        Admission::Held(Executed::Refused {
                            decision,
                            refused_by: Some(by),
                            request: Some(request),
                        })
                    }
                }
            }
        };
        Ok((session, admission))
    }

    /// Downloads bytes through the same account, human review, and audit boundary as execution.
    pub async fn download_intended(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        agent_intent: CommandIntent,
        path: crate::files::RemotePath,
        sink: Arc<dyn crate::transfer::DownloadSink>,
    ) -> Result<Executed, MediationError> {
        let principal = principal.clone();
        let session = session.clone();
        let (session, admission) = self
            .blocking(move |state| {
                state.authorize_action(&principal, &session, agent_intent, || {
                    crate::action::Action::download(path)
                })
            })
            .await?
            .map_err(MediationError::before_starting)?;
        self.transfer_admitted(session, admission, crate::transfer::Payload::Download(sink))
            .await
    }

    pub async fn file_info_intended(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        agent_intent: CommandIntent,
        path: crate::files::RemotePath,
        operation: crate::files::InfoOperation,
    ) -> Result<Executed, MediationError> {
        let principal = principal.clone();
        let session = session.clone();
        let (session, admission) = self
            .blocking(move |state| {
                state.authorize_action(&principal, &session, agent_intent, || {
                    crate::action::Action::file_info(path, operation)
                })
            })
            .await?
            .map_err(MediationError::before_starting)?;
        self.transfer_admitted(session, admission, crate::transfer::Payload::FileInfo)
            .await
    }

    /// The approval binds immutable content identity and the explicit replacement choice.
    pub async fn upload_intended(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        agent_intent: CommandIntent,
        path: crate::files::RemotePath,
        input: crate::transfer::PreparedUpload,
        overwrite: bool,
    ) -> Result<Executed, MediationError> {
        self.upload_with_staging_intended(
            principal,
            session,
            agent_intent,
            path,
            input,
            overwrite,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upload_with_staging_intended(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        agent_intent: CommandIntent,
        path: crate::files::RemotePath,
        input: crate::transfer::PreparedUpload,
        overwrite: bool,
        staging_path: Option<crate::files::RemotePath>,
    ) -> Result<Executed, MediationError> {
        let principal = principal.clone();
        let session = session.clone();
        let source = input.identity().clone();
        let (session, admission) = self
            .blocking(move |state| {
                state.authorize_action(&principal, &session, agent_intent, || {
                    if staging_path
                        .as_ref()
                        .is_some_and(|stage| !overwrite || stage == &path)
                    {
                        return Err(MediationError::InvalidStagingPath);
                    }
                    crate::action::Action::upload_with_staging(
                        path,
                        source,
                        overwrite,
                        staging_path,
                    )
                    .map_err(MediationError::from)
                })
            })
            .await?
            .map_err(MediationError::before_starting)?;
        self.transfer_admitted(session, admission, crate::transfer::Payload::Upload(input))
            .await
    }

    async fn transfer_admitted(
        &self,
        session: Session,
        admission: Admission,
        payload: crate::transfer::Payload,
    ) -> Result<Executed, MediationError> {
        match admission {
            Admission::Held(executed) => Ok(executed),
            Admission::Ready {
                decision,
                receipt,
                approved_by,
            } => {
                let connection = self.connection_for(&session).await?;
                let outcome = self.runs.transfer(connection, *receipt, payload).await?;
                Ok(Executed::Ran {
                    decision,
                    outcome: self.account_for_async(outcome).await?,
                    approved_by,
                })
            }
        }
    }

    async fn run_it(&self, session: &Session, receipt: Receipt) -> Result<Outcome, MediationError> {
        let connection = self.connection_for(session).await?;
        Ok(self.runs.run(&connection, receipt).await?)
    }

    /// The session's connection, dialled again if the transport has gone.
    ///
    /// A session is a grant with an expiry of its own; the connection under it
    /// is how the grant is spent. They do not last the same length of time — a
    /// target that restarts ends one without ending the other, and so does a
    /// network that drops it or a target that stops answering — so a closed
    /// handle is replaced rather than being reported as the end of the work.
    /// What ends a session is its expiry or its owner closing it.
    ///
    /// Dialled from the session's own host and role, resolved through the
    /// registry exactly as the first connection was, so the replacement carries
    /// the same pinned host key, the same account and the same credential. A
    /// caller supplies nothing here: it is the same target or it is a failure.
    ///
    /// Asked before anything runs and never after. Redialling around a command
    /// already in flight would run it a second time on a target that may have
    /// already seen the first, so a transport that dies mid-command stays a
    /// failure the caller is told about. Nothing here spends the receipt: a
    /// command that could not be dialled for did not run, which is what the
    /// record says.
    ///
    /// A dial that fails leaves the session alone. The target being unreachable
    /// now is not evidence about the session, and an agent that waits and asks
    /// again should find the work it opened still there.
    async fn connection_for(&self, session: &Session) -> Result<Arc<Connection>, MediationError> {
        let held = self
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session.id.as_str())
            .map(Arc::clone)
            .ok_or(MediationError::NoConnection)?;
        // Taken before the check, so of two commands that both find the
        // transport gone, the second waits and then sees the first's
        // replacement rather than dialling one of its own.
        let mut connection = held.lock().await;
        // Whether the grant is still good and this is still its connection,
        // asked again now that the wait for the lock is over.
        //
        // Ending a session removes its entry and only then waits for this lock,
        // so the holder above can be one that was taken out of the map while
        // this call was waiting — and its handle is closed *because* ending it
        // closed it. Dialling on that reading would put a live connection into
        // a holder nothing owns any more: the command would run for a session
        // that had expired or been closed, and the connection it ran on would
        // be one no cleanup can reach.
        let checked = session.clone();
        let holder = Arc::clone(&held);
        self.blocking(move |state| state.still_the_live_session_connection(&checked, &holder))
            .await??;
        if !connection.is_closed() {
            return Ok(Arc::clone(&connection));
        }
        let target = self.registry.resolve(&session.host, &session.role)?;
        // Nothing new once the service is stopping, asked here as well as at
        // the door. Dialling is the one thing on this path that starts
        // something new, and it is reached after waits long enough for a stop
        // to land in the meantime — so a request admitted before the stop
        // could otherwise open a connection to a target while the service is
        // draining, and spend the drain on a command that will not run.
        if self.stopping.load(Ordering::SeqCst) {
            return Err(MediationError::Stopping);
        }
        let fresh = Arc::new(self.connector.connect(&target).await?);
        // And asked again after the dial, which is the long wait of the two and
        // the one a deadline is most likely to pass during: a session can end
        // while its own replacement is still being established.
        let checked = session.clone();
        let holder = Arc::clone(&held);
        if let Err(ended) = self
            .blocking(move |state| state.still_the_live_session_connection(&checked, &holder))
            .await
            .and_then(|result| result)
        {
            // Closed rather than dropped. Nothing else knows this connection
            // exists, so letting it fall out of scope would leave the target
            // holding an authenticated session for a grant that is already
            // over.
            let _ = fresh.close().await;
            return Err(ended);
        }
        // Not closed first: the handle is already gone, which is what brought
        // us here, and there is nothing left to say goodbye to.
        *connection = Arc::clone(&fresh);
        tracing::info!(
            session = session.id.as_str(),
            host = session.host.as_str(),
            role = session.role.as_str(),
            "a session's connection had gone and was dialled again"
        );
        Ok(fresh)
    }

    /// Confirms the grant is still good and this is still its connection.
    ///
    /// Two questions, because the answer to one is not the answer to the other.
    ///
    /// The store owns whether the session may still be used, and it is asked
    /// rather than inferred: a session that has just expired is deliberately
    /// kept for a while so its owner can be told what happened to it, and its
    /// connection is let go of by a later reconciliation rather than the moment
    /// the deadline passes. Between those two, a map that still holds the entry
    /// says nothing about a grant that is already over — so presence in the map
    /// must not stand in for being live, and asking the store is what stops a
    /// deadline that passed mid-dial from being run through anyway.
    ///
    /// The map owns which holder is the session's, and identity rather than
    /// presence is the question: a holder that is no longer the entry is one
    /// that ending the session took out, whatever has since been put under the
    /// same key.
    ///
    /// This closes the window it is checked in, and no more. A session can
    /// still end between the last check and the command starting, and that
    /// remains what it was before any of this: the connection is the one the
    /// map holds, so ending the session closes it, and the command fails
    /// against a closed handle rather than running.
    fn still_the_live_session_connection(
        &self,
        session: &Session,
        held: &SessionConnection,
    ) -> Result<(), MediationError> {
        // The claim the caller already made, made again now. Its error carries
        // what the session was for, so a caller whose grant ended underneath it
        // is told that rather than being told it has no connection.
        self.sessions.use_session(&session.id, &session.principal)?;
        let connections = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        match connections.get(session.id.as_str()) {
            Some(current) if Arc::ptr_eq(current, held) => Ok(()),
            _ => Err(MediationError::NoConnection),
        }
    }

    /// Requests waiting on a human, for whatever shows them one.
    ///
    /// A request whose session can no longer redeem is not offered: the sweep
    /// drops such requests eventually, and until it runs this asks the same
    /// question per request, so nobody is offered a decision that could not
    /// take effect.
    #[must_use]
    pub fn waiting_for_approval(&self) -> Vec<Asked> {
        self.approvals
            .waiting(|session| self.sessions.holds(session))
    }

    #[must_use]
    pub fn uncollected_approvals(&self) -> Vec<(Asked, bool)> {
        self.approvals
            .uncollected(|session| self.sessions.holds(session))
    }
    /// A bounded newest-first session view for the authenticated workspace.
    #[must_use]
    pub fn recent_session_snapshots(&self, limit: usize) -> Vec<SessionSnapshot> {
        self.sessions.recent_snapshots(limit)
    }

    pub fn account_session_counts(&self) -> HashMap<(HostId, RoleId), usize> {
        self.sessions.account_counts()
    }

    pub fn session_snapshots(
        &self,
        limit: usize,
        host: Option<&HostId>,
        principal: Option<&PrincipalId>,
    ) -> Vec<SessionSnapshot> {
        self.sessions.filtered_snapshots(limit, host, principal)
    }

    pub fn session_snapshot(&self, id: &SessionId) -> Option<SessionSnapshot> {
        self.sessions.snapshot(id)
    }

    pub fn session_snapshots_matching(
        &self,
        limit: usize,
        host: Option<&HostId>,
        principal: Option<&PrincipalId>,
        matches: impl Fn(&Session) -> bool,
    ) -> Vec<SessionSnapshot> {
        self.sessions
            .filtered_snapshots_matching(limit, host, principal, matches)
    }

    pub fn session_usage(&self, principal: &PrincipalId) -> (usize, usize) {
        self.sessions.usage(principal)
    }

    /// Clock reading for displaying ages of process-local records.
    pub fn now(&self) -> Millis {
        self.clock.now()
    }

    /// Separately authenticated operator action. The adapter supplies the
    /// operator identity; an agent cannot select it through an MCP argument.
    pub async fn terminate_session(
        &self,
        id: &SessionId,
        operator: &PrincipalId,
    ) -> Result<(), MediationError> {
        let state = self.clone();
        let id = id.clone();
        let operator = operator.clone();
        own_operation(async move { state.terminate_owned(&id, &operator).await }).await
    }

    async fn terminate_owned(
        &self,
        id: &SessionId,
        operator: &PrincipalId,
    ) -> Result<(), MediationError> {
        let held = self
            .sessions
            .snapshot(id)
            .ok_or(SessionError::Unknown)?
            .session;
        let operator = operator.clone();
        self.end_session(held, move |ledger, held| {
            ledger.record_session_terminated(held, &operator)
        })
        .await
    }

    /// A bounded newest-first window over readable audit entries.
    ///
    /// Entries share immutable storage with the ledger, so reading an
    /// operations page does not duplicate retained command output.
    #[must_use]
    pub fn recent_audit_entries(&self, limit: usize) -> Vec<Arc<Entry>> {
        self.ledger.recent_entries(limit)
    }

    /// Verifies the retained process-local window and reports its retired prefix.
    pub fn verify_audit(&self) -> Result<Verified, Broken> {
        self.ledger.verify()
    }

    /// Verifies a bounded newest-entry audit window for a request path.
    pub fn verify_recent_audit(&self, limit: usize) -> Result<Verified, Broken> {
        self.ledger.verify_recent(limit)
    }

    /// Records separately authenticated evaluation evidence.
    pub fn record_evaluation(&self, artifact: EvaluationArtifact) -> Result<Entry, AuditError> {
        self.ledger.record_evaluation(artifact)
    }

    /// Records a human's decision on a held request.
    ///
    /// Nothing runs here. The agent's next attempt at the same command redeems
    /// the agreement, which keeps one path to execution rather than two — and
    /// means an approval cannot run something the agent has since stopped
    /// asking for.
    pub fn decide(
        &self,
        request: &RequestId,
        approver: Approver,
        agreed: bool,
    ) -> Result<(), MediationError> {
        self.apply_answer(request, approver, agreed).map(|_| ())
    }

    /// Applies an answer to a held request and records it.
    ///
    /// Taken first, then written down: an answer the store refuses is not an
    /// answer, and a record saying somebody decided something they did not
    /// is worse than one that is a moment behind. The agreement this may
    /// apply is born unrecorded, so nothing can collect it during the
    /// write; it becomes collectable only below, once the record has
    /// accepted the answer. If the record refuses it, the request goes back to
    /// waiting, so the person can answer again. A refusal stands either way.
    fn apply_answer(
        &self,
        request: &RequestId,
        approver: Approver,
        agreed: bool,
    ) -> Result<Answer, MediationError> {
        let answer = self
            .approvals
            .decide(request, approver, agreed, |session| {
                self.sessions.holds(session)
            })?;
        match self.ledger.record_answer(&answer) {
            Ok(_entry) => {
                if agreed && !self.approvals.mark_recorded(request) {
                    // The agreement lapsed between applying and recording;
                    // there is nothing to unlock, and nothing ran.
                    tracing::warn!(
                        request = request.as_str(),
                        "an agreement expired before its record unlocked it"
                    );
                }
                tracing::info!(
                    request = request.as_str(),
                    agreed,
                    "a decision was recorded"
                );
                Ok(answer)
            }
            Err(why) => {
                if self.approvals.withdraw_unrecorded(&answer) {
                    tracing::error!(%why, request = request.as_str(), "an approval could not be recorded and was not applied; the request is waiting again");
                } else if agreed {
                    tracing::error!(%why, request = request.as_str(), "an approval could not be recorded and was not applied; the request is no longer held");
                } else {
                    tracing::error!(%why, request = request.as_str(), "a refusal stands but could not be recorded");
                }
                Err(why.into())
            }
        }
    }

    /// Approves a held request and records the operator's standing agreement
    /// for its session.
    ///
    /// The request in front of the operator is approved by them directly -
    /// they saw this command. The agreement then answers in their name: each
    /// later held command in the session is individually answered, recorded,
    /// and redeemed exactly as if they had clicked, until the agreement
    /// expires, is withdrawn, or the session ends. `for_millis` may shorten
    /// it; nothing can lengthen it past the session's own maximum lifetime,
    /// which is the default.
    pub fn approve_session(
        &self,
        request: &RequestId,
        who: String,
        for_millis: Option<Millis>,
    ) -> Result<AgreementId, MediationError> {
        let answer = self.apply_answer(request, Approver::Human { who: who.clone() }, true)?;
        let session = answer.asked().session.clone();
        let until = self.standing_until(&session, for_millis);
        let agreement = self
            .approvals
            .grant_standing_recorded(
                &session,
                who,
                until,
                StandingCoverage::Session,
                |agreement, previous| {
                    if !self.sessions.holds(&session) {
                        return Err(MediationError::Approval(ApprovalError::Lapsed));
                    }
                    self.ledger.record_session_approval_granted(
                        answer.asked(),
                        agreement,
                        previous,
                    )?;
                    Ok(())
                },
            )
            .map_err(|cause| MediationError::SessionApprovalNotActivated(Box::new(cause)))?;
        tracing::info!(
            session = session.as_str(),
            request = request.as_str(),
            agreement = agreement.as_str(),
            until,
            "a standing agreement was recorded for the session"
        );
        Ok(agreement)
    }

    fn standing_until(&self, session: &SessionId, for_millis: Option<Millis>) -> Millis {
        let mut until = self.clock.now().saturating_add(
            for_millis
                .unwrap_or(self.standing_cap)
                .min(self.standing_cap),
        );
        if let Some(ends) = self.sessions.ends_by(session) {
            until = until.min(ends);
        }
        until
    }

    /// The standing agreements still answering, each with how long it has
    /// left, for the surface that shows and withdraws them. An agreement
    /// whose session no longer holds is not offered: withdrawing it would
    /// change nothing.
    #[must_use]
    pub fn standing_approvals(&self) -> Vec<(StandingApproval, Millis)> {
        let now = self.clock.now();
        self.approvals
            .standing()
            .into_iter()
            .filter(|agreement| self.sessions.holds(&agreement.session))
            .map(|agreement| {
                let remaining = agreement.until.saturating_sub(now);
                (agreement, remaining)
            })
            .collect()
    }

    /// Withdraws one agreement. Not a refusal: the next matching held command
    /// waits for a person again unless another agreement covers it.
    pub fn revoke_standing(
        &self,
        agreement: &AgreementId,
        operator: String,
    ) -> Result<bool, MediationError> {
        if operator.trim().is_empty() {
            return Err(ApprovalError::Unattributed.into());
        }
        let Some(withdrawn) = self.approvals.withdraw_standing(agreement) else {
            return Ok(false);
        };
        // Withdrawal stays effective even when its outcome cannot be recorded.
        let snapshot = self
            .sessions
            .snapshot(&withdrawn.session)
            .ok_or(MediationError::NoConnection)?;
        self.ledger
            .record_session_approval_revoked(&snapshot.session, agreement, operator)?;
        Ok(true)
    }

    /// The runs of an owned session, newest first, for a caller that never
    /// received a run's identifier.
    pub fn session_runs(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
    ) -> Result<Vec<Progress>, MediationError> {
        let session = self.sessions.owned_session(session, principal)?;
        Ok(self.runs.of_session(&session.id))
    }

    /// Inspects an owned run without collecting its output.
    pub fn progress(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        run: &RunId,
    ) -> Result<Progress, MediationError> {
        let session = self.sessions.owned_session(session, principal)?;
        if !self.runs.belongs_to(run, &session.id) {
            return Err(RunError::Unknown {
                run: run.as_str().to_owned(),
            }
            .into());
        }
        Ok(self.runs.progress(run)?)
    }

    /// Observes retained progress for the authenticated operator surface.
    /// Unlike an agent operation, observation does not touch session idleness
    /// or collect its result. The HTTP adapter authenticates the operator.
    #[must_use]
    pub fn observe_progress(&self, run: &RunId) -> Option<Progress> {
        self.runs.progress(run).ok()
    }

    /// Cancels an owned run, then records the request. The cancellation stands
    /// even when its record cannot be written, and does not wait for a free
    /// worker.
    pub async fn cancel(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        run: &RunId,
    ) -> Result<Progress, MediationError> {
        self.progress(principal, session, run)?;
        // A delivered run is over, so there is nothing left to cancel.
        let Some(authorization) = self.runs.authorization(run) else {
            return Ok(self.runs.progress(run)?);
        };
        let progress = self.runs.cancel(run)?;
        // Said now rather than after a wait for a worker.
        self.ledger
            .ready()
            .map_err(MediationError::CancellationNotRecorded)?;
        let state = self.clone();
        let run = run.clone();
        own_operation(async move {
            state
                .blocking_wait(move |state| state.ledger.record_cancellation(&run, &authorization))
                .await?
                .map_err(MediationError::CancellationNotRecorded)
        })
        .await?;
        Ok(progress)
    }

    /// Reads a run: its output so far, or its result as often as asked.
    pub async fn poll(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
        run: &RunId,
        wait: std::time::Duration,
    ) -> Result<Arc<Report>, MediationError> {
        // Claimed again: a run belongs to the session that started it, and the
        // session belongs to a principal.
        let principal = principal.clone();
        let session = session.clone();
        let session = self
            .blocking(move |state| state.sessions.owned_session(&session, &principal))
            .await??;
        // Whether this session may ask at all, decided before anything is
        // waited on. Owning some session is not owning every run: without this
        // an identifier would be a capability anyone holding one could redeem,
        // which is the opposite of an authorization bound to the session it was
        // granted to.
        //
        // Before the wait, not after, because the wait is observable. Answering
        // a foreign run only once it settles - or once the caller's whole wait
        // has elapsed - tells whoever asked that the run exists and is still
        // going, which is the enumeration this refuses to do. A run that is not
        // this session's is answered exactly as one that never existed: the
        // same error, from one lookup either way, with nothing about the run
        // read or copied on the way out.
        if !self.runs.belongs_to(run, &session.id) {
            return Err(MediationError::Run(RunError::Unknown {
                run: run.as_str().to_owned(),
            }));
        }

        match self.runs.wait(run, wait).await {
            Ok(outcome) => self.account_for_async(outcome).await,
            // No longer waited on, so delivered: read what was kept.
            Err(_) => Ok(self.runs.delivered(run)?),
        }
    }

    /// Accounts for and lets go of what sessions that no longer exist left
    /// behind.
    ///
    /// A session can stop existing while one of its commands is still going,
    /// and after that nothing can reach that command through `poll`, which
    /// would otherwise mean the run is never recorded and never released. So
    /// the service reclaims: a finished run gets the completion entry it is
    /// owed, and an unfinished one is left to be reclaimed the next time round.
    ///
    /// Requests waiting on a human are collected here for the same reason:
    /// nothing can be done about a request whose window has closed or whose
    /// session has gone, and what it holds is somebody's command line. That
    /// also takes such a request off the list a human is shown, so nobody is
    /// asked to decide something that could no longer happen.
    ///
    /// Public because reclamation is an operation a deployment schedules,
    /// exactly as `SessionStore::sweep` is; opening a session runs it too,
    /// because that is the moment the service is already growing.
    pub async fn reclaim(&self) {
        self.release_orphaned().await;

        // Requests nobody can act on any more: lapsed without an answer,
        // refused, already spent, or asked about a session that has since gone
        // away. Asking collects the first kinds too, but a service that has
        // gone quiet is exactly when nobody asks, and a request holds a command
        // line and who wanted to run it for as long as it is kept.
        //
        // Liveness is reconciled against the store rather than reacting to any
        // one route out, for the reason `release_orphaned` gives: sessions stop
        // existing several ways, and asking what is left covers all of them.
        if let Err(error) = self.blocking(|state| state.reclaim_records()).await {
            tracing::error!(%error, "audit maintenance could not be scheduled");
        }
    }

    fn reclaim_records(&self) {
        self.approvals.sweep(|session| self.sessions.holds(session));
        self.runs
            .retain_sessions(|session| self.sessions.remembers(session));

        // Driven from what the run store actually holds rather than from this
        // service's index of it. A command can be registered and sent and its
        // caller cancelled before anything here learned its identifier, and a
        // run nobody indexed is exactly the one that would otherwise never be
        // recorded or released. The store knows every run; the index only
        // knows the ones that were handed back.
        for run in self.runs.outstanding() {
            let Some(authorized) = self.runs.authorization(&run) else {
                continue;
            };
            // Whether it has finished, not waiting for it to. One still going
            // stays where it is and is asked again next time.
            let Some(outcome) = self.runs.finished(&run) else {
                continue;
            };
            // Recorded whatever became of its session. A finished command is
            // owed its entry, and waiting for its caller to come back - or for
            // the space to be wanted - would leave the record short of
            // something that has already happened. Recording twice is refused,
            // so a caller that polls first has simply got there first.
            let recorded = self.record_completion(outcome);
            // Released once the record says what it did and nobody can ask for
            // it any more, which is the case exactly when its session is gone.
            // Letting go of an unrecorded one would lose the only account of a
            // command that ran.
            //
            // The session is asked about here rather than read once for the
            // whole pass. A reading taken earlier goes stale while this works
            // through the runs: a session opened since would be missing from
            // it, and its finished run - one its caller was told was still
            // running and can still come back for - would look orphaned and be
            // thrown away. Asked at the moment of release there is nothing to
            // go stale: a session that is gone now cannot return, because an
            // identifier names one session and is never reissued.
            if recorded && !self.sessions.remembers(authorized.session()) {
                self.runs.forget(&run);
            }
        }
        if let Err(error) = self.ledger.reclaim() {
            tracing::error!(%error, "audit retention could not reclaim evidence");
        }
    }

    /// Closes the connections of sessions that can no longer be used.
    ///
    /// Except one a command is still running on: expiry ends the right to start
    /// work, and closing the connection would end work already started.
    ///
    /// Asks the store what it *has* rather than what it just removed. Sessions
    /// stop existing by several routes — swept, dropped when their owner
    /// returns after the grace, evicted to make room — and a reconciliation
    /// against the live set covers all of them, including any added later,
    /// where reacting to removals means knowing every route and eventually
    /// missing one.
    ///
    /// A target that has already gone away is not a failure to close: the point
    /// is to stop holding the handle, and the far end is entitled to have hung
    /// up first.
    async fn release_orphaned(&self) {
        let state = self.clone();
        if let Err(error) = own_operation(async move {
            state.close_orphaned().await;
            Ok(())
        })
        .await
        {
            tracing::error!(%error, "orphan connection cleanup did not finish");
        }
    }

    async fn close_orphaned(&self) {
        let released = match self.blocking(|state| state.orphaned_connections()).await {
            Ok(released) => released,
            Err(error) => {
                tracing::error!(%error, "connection maintenance could not be scheduled");
                return;
            }
        };
        for connection in released {
            let _ = connection.lock().await.close().await;
        }
    }

    fn orphaned_connections(&self) -> Vec<SessionConnection> {
        self.sessions.note_work(&self.runs.working_sessions());
        self.sessions.sweep();
        {
            // Both sides read under the hold that publishing takes. Reading the
            // sessions and then the connections as two separate steps cannot
            // answer a question about both: an open landing in between looks
            // like a connection nobody owns, and closing it breaks a session
            // that has just been told it exists.
            let _publishing = self.publishing.lock().unwrap_or_else(|e| e.into_inner());
            let live = self.sessions.live();
            // Read after the live sessions: only a live one can start a command,
            // so one that expired in between is found here.
            let working = self.runs.working_sessions();
            let kept: HashSet<&str> = live.iter().chain(&working).map(SessionId::as_str).collect();
            let mut connections = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            let orphaned: Vec<String> = connections
                .keys()
                .filter(|id| !kept.contains(id.as_str()))
                .cloned()
                .collect();
            orphaned
                .iter()
                .filter_map(|id| connections.remove(id))
                .collect()
        }
    }

    /// Records what a command did, once it has done it.
    ///
    /// A run that outlived the caller's wait has not finished and has nothing
    /// to record yet; it is handed back so the caller can ask again. One that
    /// has finished is recorded once, and its result is then kept apart from
    /// the record so that it can be read again.
    async fn account_for_async(&self, outcome: Outcome) -> Result<Arc<Report>, MediationError> {
        if outcome.still_running() {
            return Ok(Arc::new(outcome.into_report()));
        }
        // Work may already have changed the target. Wait for bounded worker
        // capacity rather than returning an admission refusal after the effect.
        let run = outcome.run().clone();
        let recorded = self
            .blocking_wait(move |state| state.account_for(outcome))
            .await??;
        // Here rather than in the worker, which finishes even when the caller
        // has gone: a result nobody is waiting for is still unread.
        match recorded {
            Some(outcome) => Ok(self.runs.deliver(outcome)),
            None => Ok(self.runs.delivered(&run)?),
        }
    }

    /// Nothing comes back for a run another caller has just been given.
    fn account_for(&self, outcome: Outcome) -> Result<Option<Outcome>, MediationError> {
        let run = outcome.run().clone();
        // Read before the record takes the outcome, because what the run did is
        // half of what a failure to record it has to say.
        let state = outcome.state();
        let outcome = match self.ledger.record_outcome(outcome) {
            Ok(Accounted { outcome, .. }) => outcome,
            // Housekeeping recorded this run before its caller came back for
            // it, which is the whole point of recording a finished command
            // promptly. The caller is owed its output all the same: the entry
            // it would have written is already there, and the store still holds
            // what the command did, or another caller has just been given it.
            // Handing back an error here would turn doing the right thing early
            // into a continuation that fails.
            Err(AuditError::AlreadyCompleted { .. }) => match self.runs.finished(&run) {
                Some(outcome) => outcome,
                None => return Ok(None),
            },
            // The run settled and the record would not take what it did. What
            // it did is carried with the failure rather than flattened into the
            // audit error, because "it ran", "it did not" and "nobody knows"
            // are the three things a caller acts on and a record failure does
            // not erase which of them happened.
            Err(source) => {
                return Err(MediationError::Unaccounted {
                    run: run.as_str().to_owned(),
                    state,
                    source,
                });
            }
        };
        Ok(Some(outcome))
    }

    /// Writes a finished run's completion, if it is not already written.
    ///
    /// Recording and releasing are separate acts. What a run did belongs in the
    /// record as soon as it has finished, whether or not anybody has come back
    /// for it; whether the service may then let go of it is a different
    /// question, answered by whether its caller can still ask. Because these
    /// are separate, more than one path can reach a settled run - its caller
    /// polling, housekeeping passing by - and the second one finding the entry
    /// already there is the record doing its job rather than a failure.
    /// Reports whether the completion is now in the record, which is the only
    /// thing that makes letting go of the run safe.
    ///
    /// Finding it already written counts: some other path got there first, and
    /// the entry exists either way. Any other refusal does not — the command
    /// ran and the record does not say so — so the run is kept, and a later
    /// pass tries again. Discarding it would lose the only remaining account of
    /// something that happened on a target, which is the one thing this record
    /// exists to prevent.
    fn record_completion(&self, outcome: Outcome) -> bool {
        match self.ledger.record_outcome(outcome) {
            Ok(_) | Err(AuditError::AlreadyCompleted { .. }) => true,
            Err(why) => {
                tracing::warn!(%why, "a finished command could not be recorded; trying again later");
                false
            }
        }
    }

    /// Ends a session, its connection, and its place in the record.
    pub async fn close_session(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
    ) -> Result<(), MediationError> {
        let state = self.clone();
        let principal = principal.clone();
        let session = session.clone();
        own_operation(async move { state.close_owned(&principal, &session).await }).await
    }

    async fn close_owned(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
    ) -> Result<(), MediationError> {
        let held = self.sessions.owned_session(session, principal)?;
        self.end_session(held, |ledger, held| ledger.record_session_closed(held))
            .await
    }

    /// Ends the session and closes its connection before recording that, so an
    /// audit output that fails or stalls cannot keep work running.
    async fn end_session(
        &self,
        held: Session,
        record: impl FnOnce(&Ledger<Arc<C>>, &Session) -> Result<Entry, AuditError> + Send + 'static,
    ) -> Result<(), MediationError> {
        let connection = {
            // Only the caller that removes the session goes on to record its
            // end, so a session asked to end twice is recorded once.
            let _publishing = self.publishing.lock().unwrap_or_else(|e| e.into_inner());
            self.sessions.close(&held.id, &held.principal)?;
            self.connections
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(held.id.as_str())
        };
        if let Some(connection) = connection {
            // A target that has already gone away is not a failure to close.
            let _ = connection.lock().await.close().await;
        }
        // Said now rather than after a wait for a worker.
        self.ledger
            .ready()
            .map_err(MediationError::SessionEndNotRecorded)?;
        self.blocking_wait(move |state| record(&state.ledger, &held))
            .await?
            .map_err(MediationError::SessionEndNotRecorded)?;
        // Whatever this session had going is now nobody's to ask about, so it
        // is accounted for here rather than waiting for an unrelated open.
        self.reclaim().await;
        Ok(())
    }

    /// Hosts and roles this service is configured for.
    ///
    /// Discovery reports configuration. Upstream authorization still governs
    /// whether a caller can select an account.
    pub fn inventory(&self) -> Vec<(&HostId, Vec<&RoleId>)> {
        self.registry
            .hosts()
            .map(|host| (host, self.registry.roles(host).collect()))
            .collect()
    }

    pub fn account_inventory(&self) -> Vec<(&HostId, Vec<(&RoleId, crate::AccessClass)>)> {
        self.registry
            .hosts()
            .map(|host| (host, self.registry.accounts(host).collect()))
            .collect()
    }

    #[must_use]
    pub fn ledger(&self) -> &Ledger<Arc<C>> {
        &self.ledger
    }

    /// Connections this service is still holding.
    ///
    /// One per session that is live or still has a command running, which is how
    /// a test says the reconciliation happened.
    #[must_use]
    pub fn held_connections(&self) -> usize {
        self.connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Refuses anything that has not started yet.
    ///
    /// One way, deliberately: a service that could be told to carry on again
    /// would need to say what happens to whatever was refused in between, and
    /// stopping is not a state anything recovers from.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        // Where it actually holds. The check below is a courtesy — it answers
        // a caller plainly instead of letting it get most of the way through —
        // but the one that cannot be raced is the store's, taken while it is
        // registering the run.
        self.runs.stop();
    }

    /// Commands whose completion is not in the record yet, still running or
    /// finished, with the audit entries that authorized them.
    #[must_use]
    pub fn runs_unrecorded(&self) -> Vec<(RunId, Authorization)> {
        self.runs
            .outstanding()
            .into_iter()
            .filter_map(|run| Some((run.clone(), self.runs.authorization(&run)?)))
            .filter(|(_, authorized)| !authorized.is_completed())
            .collect()
    }

    /// Commands still being read, with the audit entries that authorized them.
    ///
    /// For an operator-facing shutdown diagnostic: the authorization supplies
    /// the session and exact record entry needed to find the command without
    /// copying command text into a diagnostic log.
    #[must_use]
    pub fn runs_in_flight_with_authorization(&self) -> Vec<(RunId, Authorization)> {
        self.runs.unfinished_authorized()
    }
    /// Approval requests this service is still keeping.
    ///
    /// Counts everything the store holds, including requests that have been
    /// answered or have lapsed and are merely waiting to be collected — which
    /// is what makes it the measure of whether reclamation happened, where
    /// `waiting_for_approval` deliberately hides them.
    #[must_use]
    pub fn requests_held(&self) -> usize {
        self.approvals.len()
    }

    /// Runs this service is still holding.
    ///
    /// Every run it has finished with should have been released, so this is
    /// how a test says that in as many words.
    #[must_use]
    pub fn outstanding_runs(&self) -> Vec<RunId> {
        self.runs.outstanding()
    }
}

impl MediationError {
    /// Says that nothing was started, where a record failure is why.
    fn before_starting(self) -> Self {
        match self {
            Self::Audit(why) => Self::NotStarted(why),
            other => other,
        }
    }
}

/// Own state removal and network cleanup together across caller cancellation.
async fn own_operation<T: Send + 'static>(
    work: impl std::future::Future<Output = Result<T, MediationError>> + Send + 'static,
) -> Result<T, MediationError> {
    match tokio::spawn(work).await {
        Ok(result) => result,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(_) => Err(MediationError::Stopping),
    }
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum MediationError {
    #[error("the request approval was recorded, but the session approval was not activated: {0}")]
    SessionApprovalNotActivated(Box<MediationError>),
    #[error(
        "staged replacement needs overwrite and a temporary path that differs from the destination"
    )]
    InvalidStagingPath,
    #[error("the requested account access class does not match configuration")]
    AccountMismatch,
    #[error("synchronous state work is at capacity; try again later")]
    Busy,
    #[error("the service is stopping and is not starting new work")]
    Stopping,
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    #[error(transparent)]
    Connect(#[from] ConnectError),
    #[error(transparent)]
    Command(#[from] CommandError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Audit(#[from] AuditError),
    /// An execution, transfer or session open refused for want of its record.
    #[error("{0}; nothing was started")]
    NotStarted(#[source] AuditError),
    #[error("cancellation was requested but not recorded: {0}")]
    CancellationNotRecorded(#[source] AuditError),
    #[error("the session has ended, but this was not recorded: {0}")]
    SessionEndNotRecorded(#[source] AuditError),
    #[error(transparent)]
    Run(#[from] RunError),
    #[error(transparent)]
    TooManySessions(#[from] TooManySessions),
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    /// The run settled, and the record would not take what it did.
    ///
    /// Distinct from an audit error, which means the *intent* could not be
    /// recorded — and running requires a receipt, so nothing ran. Here the
    /// command reached the target and the record failed afterwards, so the
    /// answer carries what the run did: a caller that reads only "failed" and
    /// sends it again repeats work that may already have happened.
    ///
    /// What was attempted is in the record; what it did is not, which is an
    /// operator's problem rather than something a caller can retry its way out
    /// of.
    #[error("{run} {}, and its completion could not be recorded: {source}", .state.what_happened())]
    Unaccounted {
        run: String,
        /// What the run did, which the message says in words rather than
        /// assuming: a refused command did not run, and a command nothing came
        /// back about may or may not have.
        state: RunState,
        #[source]
        source: AuditError,
    },
    #[error("the session has no connection")]
    NoConnection,
    #[error("a permitted command was recorded without a receipt")]
    NoReceipt,
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use russh::keys::ssh_key;
    use russh::server::{self, Auth, Msg, Server as _};
    use russh::{Channel, ChannelId, keys};
    use tokio::net::TcpListener;

    use super::*;
    use crate::audit::Event;
    use crate::clock::{SystemClock, TestClock};
    use crate::connect::CredentialError;
    use crate::secret::Secret;

    /// A target that runs what it is asked to run, so the whole path is
    /// exercised against a real SSH server and a real shell.
    #[derive(Clone)]
    struct ShellServer;

    impl server::Server for ShellServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl server::Handler for ShellServer {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            _user: &str,
            _key: server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            let command = String::from_utf8_lossy(data).into_owned();
            let handle = session.handle();
            let _ = session.channel_success(channel);
            tokio::spawn(async move {
                let output = tokio::process::Command::new("/bin/sh")
                    .arg("-c")
                    .arg(&command)
                    .output()
                    .await;
                let (stdout, code) = match output {
                    Ok(output) => (output.stdout, output.status.code().unwrap_or(255)),
                    Err(_) => (Vec::new(), 255),
                };
                if !stdout.is_empty() {
                    let _ = handle
                        .data(
                            channel,
                            russh::keys::ssh_encoding::bytes::Bytes::from(stdout),
                        )
                        .await;
                }
                let _ = handle
                    .exit_status_request(channel, u32::try_from(code).unwrap_or(255))
                    .await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
            Ok(())
        }
    }

    /// Holds a dial where it is, so a test can act while one is in flight.
    ///
    /// The window it opens is inside `Connector::connect`, which fetches the
    /// credential before it dials anything. A real dial takes microseconds, so
    /// this is the only way to reach what happens *after* one — and what
    /// happens after one is where a deadline that passed meanwhile has to be
    /// caught.
    ///
    /// Unarmed by default, so every other test dials normally.
    #[derive(Clone, Default)]
    struct DialGate {
        armed: Arc<AtomicBool>,
        reached: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl DialGate {
        fn arm(&self) {
            self.armed.store(true, Ordering::SeqCst);
        }

        /// Resolves once a dial has stopped at the gate.
        async fn until_a_dial_waits(&self) {
            self.reached.notified().await;
        }

        fn let_it_through(&self) {
            self.release.notify_one();
        }
    }

    struct OneKey(String, DialGate);

    impl CredentialSource for OneKey {
        async fn fetch(
            &self,
            _: &crate::registry::CredentialRef,
        ) -> Result<Secret<String>, CredentialError> {
            if self.1.armed.load(Ordering::SeqCst) {
                self.1.reached.notify_one();
                self.1.release.notified().await;
            }
            Ok(Secret::new(self.0.clone()))
        }
    }

    const LIFETIME: Lifetime = Lifetime {
        idle: 600_000,
        max: 3_600_000,
        grace: 60_000,
    };

    async fn bastion() -> Bastion<SystemClock, OneKey> {
        bastion_running(Limits::default()).await
    }

    async fn bastion_running(run: Limits) -> Bastion<SystemClock, OneKey> {
        bastion_with(Arc::new(SystemClock::new().expect("a boot clock")), run).await
    }

    async fn bastion_with<C: Clock + 'static>(clock: Arc<C>, run: Limits) -> Bastion<C, OneKey> {
        bastion_recording(clock, run, None).await
    }

    /// A service whose dials can be held open, and the gate that holds them.
    async fn bastion_gated<C: Clock + 'static>(clock: Arc<C>) -> (Bastion<C, OneKey>, DialGate) {
        let gate = DialGate::default();
        let bastion = bastion_dialling(clock, Limits::default(), None, gate.clone()).await;
        (bastion, gate)
    }

    async fn bastion_recording<C: Clock + 'static>(
        clock: Arc<C>,
        run: Limits,
        records_to: Option<Arc<dyn Records>>,
    ) -> Bastion<C, OneKey> {
        bastion_dialling(clock, run, records_to, DialGate::default()).await
    }

    async fn bastion_dialling<C: Clock + 'static>(
        clock: Arc<C>,
        run: Limits,
        records_to: Option<Arc<dyn Records>>,
        gate: DialGate,
    ) -> Bastion<C, OneKey> {
        let host_key =
            keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519).unwrap();
        let pinned = host_key.public_key().to_openssh().unwrap().to_string();
        let config = Arc::new(server::Config {
            inactivity_timeout: Some(Duration::from_secs(60)),
            auth_rejection_time: Duration::from_millis(1),
            keys: vec![host_key],
            ..server::Config::default()
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let mut server = ShellServer;
        tokio::spawn(async move {
            let _ = server.run_on_socket(config, &listener).await;
        });

        let registry = Registry::from_json(&format!(
            r#"{{ "dns1": {{
                   "address": "{address}",
                   "host_key": "{}",
                   "roles": {{
                     "readonly": {{ "user": "mcp-ro", "access_class": "read_only", "credential": "mcp-ssh/dns1/readonly" }},
                     "operator": {{ "user": "mcp-op", "access_class": "privileged", "credential": "mcp-ssh/dns1/readonly" }}
                   }}
                 }} }}"#,
            pinned.trim()
        ))
        .unwrap();

        let client_key = keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519)
            .unwrap()
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();

        Bastion::recording_to(
            clock,
            registry,
            Engine::new(crate::policy::ReviewMode::Privileged),
            OneKey(client_key, gate),
            Bounds {
                command_bytes: crate::command::LINUX_COMMAND_BYTES,
                lifetime: LIFETIME,
                sessions_per_principal: 8,
                run,
                approval: Windows {
                    decide_within: 300_000,
                    redeem_within: 60_000,
                },
                waiting_per_session: 4,
                audit_output_bytes: crate::audit::RECORDED_OUTPUT_BYTES,
            },
            records_to,
        )
    }

    #[tokio::test]
    async fn cancelling_a_published_open_does_not_skip_its_session_record() {
        struct Boundary(tokio::sync::Notify);
        impl Records for Boundary {
            fn wrote(&self, entry: &Entry) -> Result<(), crate::audit::NotRecorded> {
                if matches!(entry.event, crate::audit::Event::SessionOpened { .. }) {
                    self.0.notify_one();
                }
                Ok(())
            }
        }
        let boundary = Arc::new(Boundary(tokio::sync::Notify::new()));
        let gate = DialGate::default();
        let mut bastion = bastion_dialling(
            Arc::new(SystemClock::new().unwrap()),
            Limits::default(),
            Some(boundary.clone()),
            gate.clone(),
        )
        .await;
        bastion.blocking_capacity = Arc::new(tokio::sync::Semaphore::new(1));
        gate.arm();
        let caller = bastion.clone();
        let task = tokio::spawn(async move { session_for(&caller, AccessClass::ReadOnly).await });
        gate.reached.notified().await;
        let publishing = Arc::clone(&bastion.publishing);
        let (entered, reached) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let blocker = std::thread::spawn(move || {
            let _held = publishing.lock().unwrap();
            let _ = entered.send(());
            released.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        reached.await.unwrap();
        gate.release.notify_one();
        tokio::time::timeout(Duration::from_secs(3), async {
            while bastion.blocking_capacity.available_permits() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        task.abort();
        let _ = task.await;
        release.send(()).unwrap();
        blocker.join().unwrap();
        tokio::time::timeout(Duration::from_secs(3), boundary.0.notified())
            .await
            .unwrap();
        let entries = bastion
            .blocking_wait(|state| state.ledger.entries())
            .await
            .unwrap();
        assert!(
            entries
                .iter()
                .any(|entry| matches!(entry.event, crate::audit::Event::SessionOpened { .. }))
        );
        let session = bastion.sessions.live().pop().unwrap();
        bastion.close_session(&alice(), &session).await.unwrap();
    }

    /// An output that stops on one kind of record until the test releases it.
    struct Stalls {
        on: fn(&crate::audit::Event) -> bool,
        entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        stalled: AtomicBool,
    }

    impl Records for Stalls {
        fn ready(&self) -> Result<(), crate::audit::NotRecorded> {
            if self.stalled.load(Ordering::SeqCst) {
                return Err(crate::audit::NotRecorded("stalled".to_owned()));
            }
            Ok(())
        }

        fn wrote(&self, entry: &Entry) -> Result<(), crate::audit::NotRecorded> {
            if (self.on)(&entry.event)
                && let Some(entered) = self.entered.lock().unwrap().take()
            {
                self.stalled.store(true, Ordering::SeqCst);
                let _ = entered.send(());
                let released = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(3));
                self.stalled.store(false, Ordering::SeqCst);
                released.map_err(|_| crate::audit::NotRecorded("not released".to_owned()))?;
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn ending_a_session_takes_effect_while_its_record_is_stalled() {
        for terminate in [false, true] {
            let (entered, reached) = tokio::sync::oneshot::channel();
            let (release, released) = std::sync::mpsc::channel();
            let boundary = Arc::new(Stalls {
                on: |event| {
                    matches!(
                        event,
                        crate::audit::Event::SessionClosed
                            | crate::audit::Event::SessionTerminated { .. }
                    )
                },
                entered: Mutex::new(Some(entered)),
                release: Mutex::new(released),
                stalled: AtomicBool::new(false),
            });
            let bastion = bastion_recording(
                Arc::new(SystemClock::new().unwrap()),
                Limits::default(),
                Some(boundary),
            )
            .await;
            let session = session_for(&bastion, AccessClass::ReadOnly).await;
            let others = [
                session_for(&bastion, AccessClass::ReadOnly).await,
                session_for(&bastion, AccessClass::ReadOnly).await,
            ];
            let holder = bastion
                .connections
                .lock()
                .unwrap()
                .get(session.id.as_str())
                .unwrap()
                .clone();
            let connection = holder.lock().await.clone();
            let caller = bastion.clone();
            let id = session.id.clone();
            let task = tokio::spawn(async move {
                if terminate {
                    caller.terminate_session(&id, &alice()).await
                } else {
                    caller.close_session(&alice(), &id).await
                }
            });
            reached.await.unwrap();
            assert!(!bastion.sessions.holds(&session.id));
            assert!(connection.is_closed());
            // Other work neither joins the wait nor is refused without a reason.
            let refused = tokio::time::timeout(
                Duration::from_secs(1),
                bastion.open_session(
                    alice(),
                    HostId::parse("dns1").unwrap(),
                    RoleId::parse("readonly").unwrap(),
                    Purpose::parse("open during a stall").unwrap(),
                    AccessClass::ReadOnly,
                ),
            )
            .await
            .expect("an open waited behind a stalled record");
            assert!(matches!(refused, Err(MediationError::NotStarted(_))));
            for (other, terminating) in others.iter().zip([true, false]) {
                let ending = async {
                    if terminating {
                        bastion.terminate_session(&other.id, &alice()).await
                    } else {
                        bastion.close_session(&alice(), &other.id).await
                    }
                };
                let unrecorded = tokio::time::timeout(Duration::from_secs(1), ending)
                    .await
                    .expect("ending a session waited behind a stalled record")
                    .unwrap_err();
                assert_eq!(
                    unrecorded.to_string(),
                    "the session has ended, but this was not recorded: \
                     the audit record could not be written: stalled"
                );
                assert!(!bastion.sessions.holds(&other.id));
            }
            assert_eq!(bastion.held_connections(), 0);
            // A caller that stops waiting does not lose the record.
            task.abort();
            let _ = task.await;
            release.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                while !bastion.ledger.entries().iter().any(|entry| {
                    entry.session == session.id
                        && matches!(
                            entry.event,
                            crate::audit::Event::SessionClosed
                                | crate::audit::Event::SessionTerminated { .. }
                        )
                }) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        }
    }

    /// Recording an approval's use holds the requests other commands look in.
    #[tokio::test]
    async fn a_stalled_approval_record_does_not_hold_up_other_commands_unexplained() {
        let (entered, reached) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let bastion = bastion_recording(
            Arc::new(SystemClock::new().unwrap()),
            Limits::default(),
            Some(Arc::new(Stalls {
                on: |event| matches!(event, crate::audit::Event::Approved { .. }),
                entered: Mutex::new(Some(entered)),
                release: Mutex::new(released),
                stalled: AtomicBool::new(false),
            })),
        )
        .await;
        let session = session_for(&bastion, AccessClass::Privileged).await;
        let Executed::AwaitingApproval { asked, .. } = bastion
            .exec(&alice(), &session.id, argv(&["true"]))
            .await
            .unwrap()
        else {
            panic!("expected review");
        };
        let by = Approver::Human {
            who: "chris".to_owned(),
        };
        bastion.decide(&asked.asked().id, by, true).unwrap();
        let caller = bastion.clone();
        let id = session.id.clone();
        let slow = tokio::spawn(async move { caller.exec(&alice(), &id, argv(&["true"])).await });
        reached.await.unwrap();
        let refused = tokio::time::timeout(
            Duration::from_secs(1),
            bastion.exec(&alice(), &session.id, argv(&["uptime"])),
        )
        .await
        .expect("a command waited behind a stalled record");
        assert!(matches!(refused, Err(MediationError::NotStarted(_))));
        release.send(()).unwrap();
        assert!(matches!(slow.await.unwrap(), Ok(Executed::Ran { .. })));
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "delayed audit acknowledgement latency measurement; run explicitly"]
    async fn audit_latency_benchmark() {
        struct Delayed;
        impl Records for Delayed {
            fn wrote(&self, _: &Entry) -> Result<(), crate::audit::NotRecorded> {
                std::thread::sleep(Duration::from_millis(100));
                Ok(())
            }
        }
        for path in ["previous_sync", "async_state_worker"] {
            for sample in 0..3 {
                let bastion = bastion_recording(
                    Arc::new(SystemClock::new().unwrap()),
                    Limits::default(),
                    Some(Arc::new(Delayed)),
                )
                .await;
                let session = bastion
                    .sessions
                    .open(
                        alice(),
                        HostId::parse("dns1").unwrap(),
                        RoleId::parse("readonly").unwrap(),
                        Purpose::parse("measure delayed audit acknowledgement").unwrap(),
                        AccessClass::ReadOnly,
                    )
                    .unwrap();
                let started = Instant::now();
                let acknowledge = async {
                    if path == "previous_sync" {
                        bastion.ledger.record_session_opened(&session).unwrap();
                    } else {
                        bastion
                            .blocking(move |state| state.ledger.record_session_opened(&session))
                            .await
                            .unwrap()
                            .unwrap();
                    }
                    started.elapsed()
                };
                let heartbeat = async {
                    tokio::task::yield_now().await;
                    started.elapsed()
                };
                let (ack, heartbeat) = tokio::join!(acknowledge, heartbeat);
                let result = serde_json::json!({"path":path, "sample":sample, "sink_delay_ms":100, "ack_ms":ack.as_secs_f64() * 1000.0, "heartbeat_ms":heartbeat.as_secs_f64() * 1000.0});
                use std::io::Write as _;
                let mut output = std::io::stdout().lock();
                serde_json::to_writer(&mut output, &result).unwrap();
                output.write_all(b"\n").unwrap();
            }
        }
    }

    #[tokio::test]
    async fn operational_metrics_observe_connection_audit_and_capacity_without_request_labels() {
        struct Sink;
        impl Records for Sink {
            fn wrote(&self, _: &Entry) -> Result<(), crate::audit::NotRecorded> {
                Ok(())
            }
        }
        let mut bastion = bastion_recording(
            Arc::new(SystemClock::new().unwrap()),
            Limits::default(),
            Some(Arc::new(Sink)),
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        bastion
            .exec(&alice(), &session.id, argv(&["printf", "done"]))
            .await
            .unwrap();
        bastion.blocking_capacity = Arc::new(tokio::sync::Semaphore::new(0));
        assert!(matches!(
            bastion.blocking(|_| ()).await,
            Err(MediationError::Busy)
        ));
        let text = bastion.metrics().encode().unwrap();
        assert!(text.contains("ssh_connection_setup_seconds_count 1"));
        assert!(text.contains("ssh_audit_ack_seconds_count 3"));
        assert!(text.contains("ssh_admission_refusals_total 1"));
        assert!(!text.contains("dns1"));
        assert!(!text.contains("printf"));
        assert!(!text.contains("alice"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_slow_required_sink_does_not_block_unrelated_runtime_work() {
        struct Slow {
            entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            release: Mutex<std::sync::mpsc::Receiver<()>>,
        }
        impl Records for Slow {
            fn wrote(&self, entry: &Entry) -> Result<(), crate::audit::NotRecorded> {
                if matches!(entry.event, crate::audit::Event::Decided { .. })
                    && let Some(entered) = self.entered.lock().unwrap().take()
                {
                    let _ = entered.send(());
                    self.release
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(3))
                        .map_err(|_| crate::audit::NotRecorded("not released".to_owned()))?;
                }
                Ok(())
            }
        }
        let (entered, reached) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let sink = Arc::new(Slow {
            entered: Mutex::new(Some(entered)),
            release: Mutex::new(released),
        });
        let bastion = bastion_recording(
            Arc::new(SystemClock::new().unwrap()),
            Limits::default(),
            Some(sink),
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let principal = alice();
        let execution = bastion.exec(&principal, &session.id, argv(&["printf", "done"]));
        let heartbeat = async {
            reached.await.unwrap();
            tokio::task::yield_now().await;
            release.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(execution, heartbeat);
        assert!(matches!(result.unwrap(), Executed::Ran { .. }));
        assert!(bastion.ledger.verify().is_ok());
    }

    #[tokio::test]
    async fn completed_output_waits_for_state_capacity_instead_of_becoming_an_admission_refusal() {
        let mut bastion = bastion_running(Limits {
            wait: Duration::from_millis(10),
            ..Limits::default()
        })
        .await;
        bastion.blocking_capacity = Arc::new(tokio::sync::Semaphore::new(1));
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let Executed::Ran { outcome, .. } = bastion
            .exec(
                &alice(),
                &session.id,
                argv(&["sh", "-c", "sleep .1; printf done"]),
            )
            .await
            .unwrap()
        else {
            panic!("run starts");
        };
        let completed = bastion
            .runs
            .wait(outcome.run(), Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!completed.still_running());
        let permit = bastion.blocking_capacity.acquire().await.unwrap();
        let release = async {
            tokio::task::yield_now().await;
            drop(permit);
        };
        let (result, ()) = tokio::join!(bastion.account_for_async(completed), release);
        assert_eq!(result.unwrap().stdout().text, "done");
    }

    #[tokio::test]
    async fn a_cancelled_state_wait_keeps_worker_capacity_until_completion() {
        let mut bastion = bastion().await;
        bastion.blocking_capacity = Arc::new(tokio::sync::Semaphore::new(1));
        let (entered, reached) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let (finished, ended) = tokio::sync::oneshot::channel();
        let caller = bastion.clone();
        let task = tokio::spawn(async move {
            caller
                .blocking(move |_| {
                    let _ = entered.send(());
                    released.recv_timeout(Duration::from_secs(3)).unwrap();
                    let _ = finished.send(());
                })
                .await
        });
        reached.await.unwrap();
        task.abort();
        let _ = task.await;
        assert!(matches!(
            bastion.blocking(|_| ()).await,
            Err(MediationError::Busy)
        ));
        release.send(()).unwrap();
        ended.await.unwrap();
        // The worker sends before dropping its permit. Acquiring the permit
        // establishes that cleanup, without guessing how long it takes.
        let permit = bastion.blocking_capacity.acquire().await.unwrap();
        drop(permit);
        assert!(bastion.blocking(|_| ()).await.is_ok());
    }

    #[tokio::test]
    async fn service_reclamation_expires_idle_audit_content() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(Arc::clone(&clock), Limits::default()).await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let entries = bastion.ledger().entries();
        assert!(entries.iter().any(|entry| entry.session == session.id));
        clock.advance(3_600_000);
        bastion.reclaim().await;
        let readable = bastion.ledger().entries();
        assert!(
            entries
                .iter()
                .all(|old| !readable.iter().any(|entry| entry.sequence == old.sequence))
        );
        assert!(bastion.verify_audit().unwrap().sealed > 0);
    }

    #[tokio::test]
    async fn approval_capacity_failure_does_not_require_another_human_answer() {
        for standing in [false, true] {
            let bastion = bastion_with(Arc::new(TestClock::at(1000)), Limits::default()).await;
            let session = session_for(&bastion, AccessClass::Privileged).await;
            let command = argv(&["sh", "-c", "true"]);
            if standing {
                bastion.approvals.grant_standing(
                    &session.id,
                    "fixture".into(),
                    60_000,
                    StandingCoverage::Session,
                );
            } else {
                let Executed::AwaitingApproval { asked, .. } = bastion
                    .exec(&alice(), &session.id, command.clone())
                    .await
                    .unwrap()
                else {
                    panic!("new work must wait for approval");
                };
                bastion
                    .decide(
                        &asked.asked().id,
                        Approver::Human {
                            who: "fixture".into(),
                        },
                        true,
                    )
                    .unwrap();
            }
            let mut blockers = Vec::new();
            loop {
                let decision = bastion
                    .engine
                    .decide(&session, Command::new(argv(&["true"])).unwrap());
                match bastion
                    .ledger
                    .record_intent(decision, CommandIntent::parse("capacity fixture").unwrap())
                {
                    Ok(intended) => blockers.push(intended),
                    Err(AuditError::Full) => break,
                    Err(error) => panic!("unexpected admission failure: {error}"),
                }
                assert!(
                    blockers.len() < 2048,
                    "proof admission must have a bounded limit"
                );
            }
            // A fresh standing-agreement operation needs a decision slot as
            // well as an approval slot; collection reuses its existing decision.
            if standing {
                drop(blockers.pop());
            }
            assert!(matches!(
                bastion.exec(&alice(), &session.id, command.clone()).await,
                Err(MediationError::NotStarted(AuditError::Full))
            ));
            assert!(bastion.outstanding_runs().is_empty());
            let answers_before = bastion
                .ledger
                .entries()
                .iter()
                .filter(|entry| matches!(entry.event, Event::Answered { .. }))
                .count();
            assert_eq!(answers_before, 1);
            drop(blockers);
            assert!(matches!(
                bastion.exec(&alice(), &session.id, command).await.unwrap(),
                Executed::Ran {
                    approved_by: Some(_),
                    ..
                }
            ));
            let entries = bastion.ledger.entries();
            assert_eq!(
                entries
                    .iter()
                    .filter(|entry| matches!(entry.event, Event::Answered { .. }))
                    .count(),
                answers_before
            );
            assert_eq!(
                entries
                    .iter()
                    .filter(|entry| matches!(entry.event, Event::Approved { .. }))
                    .count(),
                1
            );
        }
    }

    #[tokio::test]
    async fn cancellation_requires_the_owning_session_but_not_its_audit_record() {
        struct Boundary(AtomicBool);
        impl Records for Boundary {
            fn wrote(&self, entry: &Entry) -> Result<(), crate::audit::NotRecorded> {
                if matches!(
                    entry.event,
                    crate::audit::Event::CancellationRequested { .. }
                ) && self.0.load(Ordering::SeqCst)
                {
                    return Err(crate::audit::NotRecorded("disk full".to_owned()));
                }
                Ok(())
            }
        }
        let boundary = Arc::new(Boundary(AtomicBool::new(false)));
        let bastion = bastion_recording(
            Arc::new(SystemClock::new().unwrap()),
            Limits {
                wait: Duration::from_millis(10),
                ..Limits::default()
            },
            Some(boundary.clone()),
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let other = session_for(&bastion, AccessClass::ReadOnly).await;
        let Executed::Ran { outcome, .. } = bastion
            .exec(&alice(), &session.id, argv(&["sleep", "2"]))
            .await
            .unwrap()
        else {
            panic!("run starts");
        };
        let id = outcome.run();
        let stranger = PrincipalId::parse("stranger").unwrap();
        assert!(bastion.progress(&stranger, &session.id, id).is_err());
        assert!(bastion.cancel(&alice(), &other.id, id).await.is_err());
        assert!(bastion.progress(&alice(), &other.id, id).is_err());
        assert_eq!(
            bastion
                .progress(&alice(), &session.id, id)
                .unwrap()
                .cancellation,
            crate::run::Cancellation::NotRequested
        );
        boundary.0.store(true, Ordering::SeqCst);
        assert_eq!(
            bastion
                .cancel(&alice(), &session.id, id)
                .await
                .unwrap_err()
                .to_string(),
            "cancellation was requested but not recorded: \
             the audit record could not be written: disk full"
        );
        until_term_is_sent(&bastion, &session.id, id).await;
        boundary.0.store(false, Ordering::SeqCst);
        bastion.cancel(&alice(), &session.id, id).await.unwrap();
        assert!(bastion.ledger.entries().iter().any(|entry| matches!(entry.event, crate::audit::Event::CancellationRequested { ref run, .. } if run == id)));
        bastion.close_session(&alice(), &session.id).await.unwrap();
    }

    async fn until_term_is_sent(
        bastion: &Bastion<SystemClock, OneKey>,
        session: &SessionId,
        run: &RunId,
    ) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while bastion
                .progress(&alice(), session, run)
                .unwrap()
                .cancellation
                != crate::run::Cancellation::SignalSent
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the command was not told to stop");
    }

    #[tokio::test]
    async fn a_cancellation_reaches_the_command_while_its_record_is_stalled() {
        let (entered, reached) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let bastion = bastion_recording(
            Arc::new(SystemClock::new().unwrap()),
            Limits {
                wait: Duration::from_millis(10),
                ..Limits::default()
            },
            Some(Arc::new(Stalls {
                on: |event| matches!(event, crate::audit::Event::CancellationRequested { .. }),
                entered: Mutex::new(Some(entered)),
                release: Mutex::new(released),
                stalled: AtomicBool::new(false),
            })),
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let Executed::Ran { outcome, .. } = bastion
            .exec(&alice(), &session.id, argv(&["sleep", "2"]))
            .await
            .unwrap()
        else {
            panic!("run starts");
        };
        let (caller, id, run) = (bastion.clone(), session.id.clone(), outcome.run().clone());
        let cancelling = tokio::spawn(async move { caller.cancel(&alice(), &id, &run).await });
        reached.await.unwrap();
        until_term_is_sent(&bastion, &session.id, outcome.run()).await;
        release.send(()).unwrap();
        cancelling.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_known_stall_is_reported_without_waiting_for_a_worker() {
        let boundary = Arc::new(Stalls {
            on: |_| false,
            entered: Mutex::new(None),
            release: Mutex::new(std::sync::mpsc::channel().1),
            stalled: AtomicBool::new(false),
        });
        let mut bastion = bastion_recording(
            Arc::new(SystemClock::new().unwrap()),
            Limits {
                wait: Duration::from_millis(10),
                ..Limits::default()
            },
            Some(boundary.clone()),
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let Executed::Ran { outcome, .. } = bastion
            .exec(&alice(), &session.id, argv(&["sleep", "2"]))
            .await
            .unwrap()
        else {
            panic!("run starts");
        };
        bastion.blocking_capacity = Arc::new(tokio::sync::Semaphore::new(0));
        boundary.stalled.store(true, Ordering::SeqCst);

        let (who, soon) = (alice(), Duration::from_secs(1));
        let cancelled = bastion.cancel(&who, &session.id, outcome.run());
        assert!(matches!(
            tokio::time::timeout(soon, cancelled).await.unwrap(),
            Err(MediationError::CancellationNotRecorded(_))
        ));
        until_term_is_sent(&bastion, &session.id, outcome.run()).await;
        let closed = bastion.close_session(&who, &session.id);
        assert!(matches!(
            tokio::time::timeout(soon, closed).await.unwrap(),
            Err(MediationError::SessionEndNotRecorded(_))
        ));
        assert_eq!(bastion.held_connections(), 0);
    }

    #[tokio::test]
    async fn staged_upload_review_binds_both_paths_and_replacement_choice() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::Privileged).await;
        let path = crate::files::RemotePath::parse("/tmp/destination").unwrap();
        let intent = CommandIntent::parse("replace the report using a temporary file").unwrap();
        let input = || {
            crate::transfer::PreparedUpload::new("file://fixture".to_owned(), b"content".to_vec())
                .unwrap()
        };
        let mut ids = Vec::new();
        for stage in [
            Some("/tmp/stage-a"),
            Some("/tmp/stage-a"),
            Some("/tmp/../other//stage-b"),
            None,
        ] {
            let Executed::AwaitingApproval { asked, .. } = bastion
                .upload_with_staging_intended(
                    &alice(),
                    &session.id,
                    intent.clone(),
                    path.clone(),
                    input(),
                    true,
                    stage.map(|stage| crate::files::RemotePath::parse(stage).unwrap()),
                )
                .await
                .unwrap()
            else {
                panic!("review required");
            };
            if let Some(stage) = stage {
                assert_eq!(asked.asked().command.last().unwrap(), stage);
            }
            ids.push(asked.asked().id.clone());
        }
        assert_eq!(ids.first(), ids.get(1));
        assert_ne!(ids.first(), ids.get(2));
        assert_ne!(ids.first(), ids.get(3));
        for (stage, overwrite) in [("/tmp/destination", true), ("/tmp/stage-c", false)] {
            assert!(matches!(
                bastion
                    .upload_with_staging_intended(
                        &alice(),
                        &session.id,
                        intent.clone(),
                        path.clone(),
                        input(),
                        overwrite,
                        Some(crate::files::RemotePath::parse(stage).unwrap())
                    )
                    .await,
                Err(MediationError::InvalidStagingPath)
            ));
        }
        assert_eq!(bastion.waiting_for_approval().len(), 3);
    }

    #[tokio::test]
    async fn metadata_operations_have_distinct_review_identity_and_reject_foreign_owners() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::Privileged).await;
        let foreign = PrincipalId::parse("someone-else").unwrap();
        for operation in [
            crate::files::InfoOperation::Stat,
            crate::files::InfoOperation::List,
            crate::files::InfoOperation::Checksum,
        ] {
            let intent = CommandIntent::parse("inspect remote metadata").unwrap();
            let path = crate::files::RemotePath::parse("/report").unwrap();
            assert!(
                bastion
                    .file_info_intended(
                        &foreign,
                        &session.id,
                        intent.clone(),
                        path.clone(),
                        operation
                    )
                    .await
                    .is_err()
            );
            assert!(matches!(
                bastion
                    .file_info_intended(&alice(), &session.id, intent, path, operation)
                    .await
                    .unwrap(),
                Executed::AwaitingApproval { .. }
            ));
        }
        assert_eq!(bastion.waiting_for_approval().len(), 3);
        assert!(bastion.outstanding_runs().is_empty());
    }

    #[tokio::test]
    async fn file_operations_require_session_ownership_and_configured_review() {
        struct MustNotPublish;
        impl crate::transfer::DownloadSink for MustNotPublish {
            fn receive<'a>(
                &'a self,
                _: &'a mut (dyn tokio::io::AsyncRead + Unpin + Send),
            ) -> crate::transfer::TransferFuture<'a> {
                panic!("unapproved file effect")
            }
        }
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::Privileged).await;
        let path = crate::files::RemotePath::parse("/tmp/report").unwrap();
        let intent = CommandIntent::parse("inspect the report").unwrap();
        let foreign = PrincipalId::parse("someone-else").unwrap();
        assert!(
            bastion
                .download_intended(
                    &foreign,
                    &session.id,
                    intent.clone(),
                    path.clone(),
                    Arc::new(MustNotPublish)
                )
                .await
                .is_err()
        );
        assert!(bastion.waiting_for_approval().is_empty());
        assert!(matches!(
            bastion
                .download_intended(
                    &alice(),
                    &session.id,
                    intent.clone(),
                    path.clone(),
                    Arc::new(MustNotPublish)
                )
                .await
                .unwrap(),
            Executed::AwaitingApproval { .. }
        ));
        for uri in ["mcp-file://upload/first", "mcp-file://upload/remapped"] {
            let input = crate::transfer::PreparedUpload::new(uri.to_owned(), vec![0, 255]).unwrap();
            assert!(matches!(
                bastion
                    .upload_intended(
                        &alice(),
                        &session.id,
                        intent.clone(),
                        path.clone(),
                        input,
                        false
                    )
                    .await
                    .unwrap(),
                Executed::AwaitingApproval { .. }
            ));
        }
        assert_eq!(
            bastion.waiting_for_approval().len(),
            2,
            "temporary URI remapping must join the same content approval"
        );
        assert!(bastion.runs.outstanding().is_empty());
    }

    fn alice() -> PrincipalId {
        PrincipalId::parse("alice").unwrap()
    }

    #[tokio::test]
    async fn account_class_cannot_be_asserted_by_the_caller() {
        let bastion = bastion().await;
        let host = HostId::parse("dns1").unwrap();
        let role = RoleId::parse("readonly").unwrap();
        assert_eq!(
            bastion.check_account(&host, &role, crate::AccessClass::Privileged),
            Err(MediationError::AccountMismatch)
        );
        assert_eq!(bastion.held_connections(), 0);
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        assert_eq!(
            bastion.check_session_account(
                &alice(),
                &session.id,
                &host,
                &role,
                crate::AccessClass::Privileged
            ),
            Err(MediationError::AccountMismatch)
        );
        bastion
            .check_session_account(
                &alice(),
                &session.id,
                &host,
                &role,
                crate::AccessClass::ReadOnly,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn a_privileged_account_cannot_be_downgraded_before_connecting() {
        let (bastion, gate) = bastion_gated(Arc::new(TestClock::at(1_000))).await;
        gate.arm();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            bastion.open_session(
                alice(),
                HostId::parse("dns1").unwrap(),
                RoleId::parse("operator").unwrap(),
                Purpose::parse("inspect the target").unwrap(),
                AccessClass::ReadOnly,
            ),
        )
        .await
        .expect("account validation must precede credential retrieval");
        assert_eq!(result, Err(MediationError::AccountMismatch));
        assert_eq!(bastion.held_connections(), 0);
        assert!(bastion.ledger().entries().is_empty());
    }

    #[tokio::test]
    async fn pending_opens_refuse_excess_work_before_fetch_and_cancelled_opens_release_slots() {
        let clock = Arc::new(TestClock::at(1_000));
        let (mut bastion, gate) = bastion_gated(Arc::clone(&clock)).await;
        bastion.sessions = Arc::new(SessionStore::new(clock, LIFETIME, 1));
        let bastion = Arc::new(bastion);
        gate.arm();
        let opening = tokio::spawn({
            let bastion = Arc::clone(&bastion);
            async move { session_for(&bastion, AccessClass::ReadOnly).await }
        });
        gate.until_a_dial_waits().await;
        let refused = tokio::time::timeout(
            Duration::from_secs(1),
            bastion.open_session(
                alice(),
                HostId::parse("dns1").unwrap(),
                RoleId::parse("readonly").unwrap(),
                Purpose::parse("inspect another task").unwrap(),
                AccessClass::ReadOnly,
            ),
        )
        .await
        .expect("quota rejection must precede credential retrieval");
        assert!(matches!(refused, Err(MediationError::TooManySessions(_))));
        assert_eq!(bastion.held_connections(), 0);
        opening.abort();
        assert!(opening.await.unwrap_err().is_cancelled());
        gate.armed.store(false, Ordering::SeqCst);
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        bastion.close_session(&alice(), &session.id).await.unwrap();
    }

    async fn session_for<C: Clock + 'static>(
        bastion: &Bastion<C, OneKey>,
        access_class: AccessClass,
    ) -> Session {
        bastion
            .open_session(
                alice(),
                HostId::parse("dns1").unwrap(),
                RoleId::parse(match access_class {
                    AccessClass::ReadOnly => "readonly",
                    AccessClass::Privileged => "operator",
                })
                .unwrap(),
                Purpose::parse("find out why the deploy did not take effect").unwrap(),
                access_class,
            )
            .await
            .expect("opening a session")
    }

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_owned()).collect()
    }

    /// The same service with a wait too short for a slow command, so the
    /// outlived-the-wait path is reached without the test waiting for it.
    async fn impatient() -> Bastion<SystemClock, OneKey> {
        bastion_running(Limits {
            wait: Duration::from_millis(50),
            ..Limits::default()
        })
        .await
    }

    /// Waiting for running commands to be recorded is worth nothing if new
    /// ones can start behind the wait. A request accepted a moment before the
    /// stop is still being handled, so refusing at the door is not enough —
    /// the refusal has to be where a command would otherwise begin.
    #[tokio::test]
    async fn a_stopping_service_starts_nothing_new() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;

        bastion.stop();

        let refused = bastion
            .exec(&alice(), &session.id, argv(&["docker", "ps"]))
            .await
            .expect_err("a stopping service ran a command");
        assert!(
            matches!(refused, MediationError::Stopping),
            "unexpected error: {refused:?}"
        );
        assert!(
            bastion.runs_unrecorded().is_empty(),
            "a stopping service started a command anyway"
        );
    }

    /// A command can outlive the wait it was given, and that is an answer
    /// rather than a failure: the work has started, so the caller has to be
    /// handed something it can ask about again. Recording it as finished would
    /// be false, and refusing to return it would strand a command that is
    /// running on the target.
    #[tokio::test]
    async fn a_command_that_outlives_its_wait_is_returned_and_can_be_continued() {
        let bastion = impatient().await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;

        let executed = bastion
            .exec(&alice(), &session.id, argv(&["sleep", "5"]))
            .await
            .expect("a slow command is an answer, not an error");
        let Executed::Ran { outcome, .. } = executed else {
            panic!("expected a run, got {executed:?}");
        };
        assert!(outcome.still_running(), "the command should still be going");

        let correlated = bastion.runs_in_flight_with_authorization();
        let [(running, authorized)] = correlated.as_slice() else {
            panic!("expected one correlated run, got {correlated:?}");
        };
        assert_eq!(running, outcome.run());
        assert_eq!(authorized.session(), &session.id);
        assert!(
            bastion.ledger().entries().iter().any(|entry| {
                entry.sequence == authorized.sequence()
                    && &entry.digest == authorized.digest()
                    && entry.session == session.id
                    && matches!(entry.event, crate::audit::Event::Decided { .. })
            }),
            "the in-flight run could not be joined to its authorizing command"
        );

        // Nothing is recorded as completed while it is still going.
        assert!(
            !bastion
                .ledger()
                .entries()
                .iter()
                .any(|entry| matches!(entry.event, crate::audit::Event::Completed { .. })),
            "a running command was recorded as finished"
        );

        // And the same session can pick it up again.
        let again = bastion
            .poll(
                &alice(),
                &session.id,
                outcome.run(),
                Duration::from_millis(20),
            )
            .await
            .expect("the run should still be addressable");
        assert_eq!(again.run(), outcome.run());
    }

    /// A command can outlive everything the service remembers of the session that
    /// authorized it. After that nothing can reach it through `poll`, so
    /// without reclamation its completion would never be written and the run
    /// would be held for as long as the service runs.
    #[tokio::test]
    async fn work_outliving_its_session_is_still_accounted_for() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(
            Arc::clone(&clock),
            Limits {
                wait: Duration::from_millis(50),
                ..Limits::default()
            },
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;

        let executed = bastion
            .exec(&alice(), &session.id, argv(&["sleep", "1"]))
            .await
            .unwrap();
        let Executed::Ran { outcome, .. } = executed else {
            panic!("expected a run");
        };
        assert!(outcome.still_running(), "the run must outlive the wait");
        let run = outcome.run().clone();

        // The session lapses and is forgotten while the command is still going,
        // and the command then finishes.
        clock.advance(LIFETIME.max + LIFETIME.grace + 1);
        tokio::time::sleep(Duration::from_millis(1_400)).await;

        bastion.reclaim().await;

        assert!(
            bastion.outstanding_runs().is_empty(),
            "the abandoned run is still held: {:?}",
            bastion.outstanding_runs()
        );
        let completed = bastion.ledger().entries().into_iter().any(|entry| {
            matches!(entry.event, crate::audit::Event::Completed { run: ref id, .. } if *id == run)
        });
        assert!(
            completed,
            "the run finished with no completion in the record"
        );
    }

    /// A shell user's command does not die because a timer elsewhere ran out.
    /// Expiry refuses new commands, and leaves the running one its connection
    /// and its owner the result.
    #[tokio::test]
    async fn a_command_running_when_its_session_expires_finishes_and_can_be_read() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(
            Arc::clone(&clock),
            Limits {
                wait: Duration::from_millis(50),
                ..Limits::default()
            },
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let Executed::Ran { outcome, .. } = bastion
            .exec(
                &alice(),
                &session.id,
                argv(&["sh", "-c", "sleep 2; echo finished"]),
            )
            .await
            .unwrap()
        else {
            panic!("expected a run");
        };
        assert!(outcome.still_running());

        // Twice, so the command also outlasts the time a session without one
        // is remembered for.
        for _ in 0..2 {
            clock.advance(LIFETIME.max + LIFETIME.grace);
            bastion.reclaim().await;
        }
        assert_eq!(bastion.held_connections(), 1);
        let refused = bastion
            .exec(&alice(), &session.id, argv(&["true"]))
            .await
            .expect_err("an expired session started a command");
        assert!(
            refused.to_string().contains("its lifetime of 3600 seconds"),
            "{refused}"
        );

        for _ in 0..2 {
            let report = bastion
                .poll(
                    &alice(),
                    &session.id,
                    outcome.run(),
                    Duration::from_secs(10),
                )
                .await
                .unwrap();
            assert_eq!(report.state(), RunState::Exited { code: 0 });
            assert_eq!(report.stdout().text, "finished\n");
            bastion.reclaim().await;
        }
        assert_eq!(bastion.held_connections(), 0);

        clock.advance(LIFETIME.grace);
        bastion.reclaim().await;
        assert!(
            bastion
                .session_runs(&alice(), &session.id)
                .is_err_and(|why| why == MediationError::Session(SessionError::Unknown))
        );
    }

    /// Expiry no longer stops a command, so its owner needs to be able to.
    #[tokio::test]
    async fn the_owner_can_stop_a_command_in_an_expired_session() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(
            Arc::clone(&clock),
            Limits {
                wait: Duration::from_millis(50),
                ..Limits::default()
            },
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let Executed::Ran { outcome, .. } = bastion
            .exec(&alice(), &session.id, argv(&["sleep", "5"]))
            .await
            .unwrap()
        else {
            panic!("expected a run");
        };
        clock.advance(LIFETIME.max);
        bastion.reclaim().await;
        bastion
            .cancel(&alice(), &session.id, outcome.run())
            .await
            .unwrap();
        bastion.close_session(&alice(), &session.id).await.unwrap();
        assert_eq!(bastion.held_connections(), 0);
    }

    /// The configured size applies to the command as sent, and the largest one
    /// crosses a real SSH exec request whole.
    #[tokio::test]
    async fn a_command_is_limited_by_its_size_as_sent() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let limit = bastion.command_bytes();
        // `'echo' ''` takes nine bytes before the text.
        let text = "x".repeat(limit - 9);
        let Executed::Ran { outcome, .. } = bastion
            .exec(&alice(), &session.id, argv(&["echo", &text]))
            .await
            .unwrap()
        else {
            panic!("expected a run");
        };
        assert_eq!(outcome.state(), RunState::Exited { code: 0 });
        assert_eq!(outcome.stdout().text.trim_end(), text);

        let refused = bastion
            .exec(&alice(), &session.id, argv(&["echo", &text, ""]))
            .await
            .expect_err("a command over the limit was sent")
            .to_string();
        assert!(
            refused.contains("131074 bytes") && refused.contains("limit is 131071 bytes"),
            "{refused}"
        );
    }

    /// Opening a session publishes two things - the session and its connection
    /// - and reconciliation reads both. If either can happen halfway through
    /// the other, a session is told it is open and then has its connection
    /// closed underneath it by housekeeping that saw a connection nobody owned.
    ///
    /// A smoke rather than a pin: what makes this safe is that publishing and
    /// reconciling take the same lock and neither awaits under it, and no
    /// scheduling this can arrange proves the absence of an interleaving. Run
    /// on several threads so the parallelism is real rather than notional.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn opening_sessions_concurrently_does_not_close_their_connections() {
        let bastion = Arc::new(bastion().await);

        // Every open also reconciles, so these interleave with each other's
        // reconciliations - which is the window.
        let mut opening = Vec::new();
        for _ in 0..6 {
            let bastion = Arc::clone(&bastion);
            opening.push(tokio::spawn(async move {
                session_for(&*bastion, AccessClass::ReadOnly).await
            }));
        }
        let mut sessions = Vec::new();
        for task in opening {
            sessions.push(task.await.expect("opening should not panic"));
        }

        for session in sessions {
            bastion
                .exec(&alice(), &session.id, argv(&["uptime"]))
                .await
                .expect("a session that opened successfully lost its connection");
        }
    }

    /// A finished command is owed its entry when it finishes, not when someone
    /// next looks. An idle service is exactly when nobody is looking, so a
    /// completion that waits to be discovered can wait for ever.
    #[tokio::test]
    async fn a_command_that_finishes_is_recorded_without_anyone_asking() {
        let bastion = bastion_running(Limits {
            wait: Duration::from_millis(50),
            ..Limits::default()
        })
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;

        let executed = bastion
            .exec(&alice(), &session.id, argv(&["sleep", "0.3"]))
            .await
            .unwrap();
        let Executed::Ran { outcome, .. } = executed else {
            panic!("expected a run");
        };
        assert!(outcome.still_running(), "the command must outlive the wait");

        // Nothing is polled, nothing is opened or closed, and reclamation is
        // never called. The service simply sits there while the command ends.
        tokio::time::sleep(Duration::from_millis(900)).await;

        let completions = bastion
            .ledger()
            .entries()
            .into_iter()
            .filter(|entry| matches!(entry.event, crate::audit::Event::Completed { .. }))
            .count();
        assert_eq!(
            completions, 1,
            "an idle service left a finished command out of the record"
        );
    }

    /// Drops the transport under a live session, the way an inactivity timeout
    /// or a restarted target does, and leaves the session itself untouched.
    async fn lose_the_transport<C: Clock + 'static>(
        bastion: &Bastion<C, OneKey>,
        session: &SessionId,
    ) {
        let held = bastion
            .connections
            .lock()
            .unwrap()
            .get(session.as_str())
            .map(Arc::clone)
            .expect("the session has a connection");
        let _ = held.lock().await.close().await;
        // Closing asks the session task to stop; the handle admits it once it
        // has, and everything this is setting up starts from that point.
        let started = Instant::now();
        while !held.lock().await.is_closed() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the transport did not go away"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A session outlives the connection underneath it.
    ///
    /// A target that restarts ends the transport without ending the session,
    /// and so does a network that drops it or a target that stops answering.
    /// None of those is the work being over, so a caller that comes back to a
    /// session it still holds finds it usable: what ends a session is its own
    /// expiry or its owner closing it, and a lost connection is dialled again
    /// underneath.
    #[tokio::test]
    async fn a_session_outlives_the_connection_underneath_it() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        bastion
            .exec(&alice(), &session.id, argv(&["uptime"]))
            .await
            .expect("a session that just opened could not run anything");

        lose_the_transport(&bastion, &session.id).await;

        let executed = bastion
            .exec(&alice(), &session.id, argv(&["uptime"]))
            .await
            .expect("a lost transport ended a session that had not expired");
        let Executed::Ran { outcome, .. } = executed else {
            panic!("expected the command to run, got {executed:?}");
        };
        assert_eq!(
            outcome.state(),
            RunState::Exited { code: 0 },
            "the command was answered for without reaching the target"
        );
    }

    /// Dialling again replaces the session's one connection rather than
    /// leaving a second alongside it. A session holds exactly one, and a
    /// replacement that accumulated would mean every silence cost the service
    /// another open connection to a target for as long as the session lived.
    #[tokio::test]
    async fn dialling_again_replaces_the_session_connection_rather_than_adding_one() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        assert_eq!(bastion.held_connections(), 1);

        lose_the_transport(&bastion, &session.id).await;
        let executed = bastion
            .exec(&alice(), &session.id, argv(&["uptime"]))
            .await
            .expect("a lost transport ended a session that had not expired");
        // Asserted rather than assumed: a command refused before anything was
        // dialled would also leave the count at one, and say nothing at all
        // about what replacement does.
        assert!(
            matches!(executed, Executed::Ran { .. }),
            "nothing was dialled, so this says nothing about replacing: {executed:?}"
        );

        assert_eq!(
            bastion.held_connections(),
            1,
            "the session ended up holding more than one connection"
        );
    }

    /// Replacing a connection must not outlive the session it is for.
    ///
    /// Ending a session takes its connection out of the map and only then waits
    /// for the lock a replacement holds, so a command already waiting for that
    /// lock wakes holding a connection that is nobody's — and finds it closed,
    /// because ending the session is what closed it. Dialling on that reading
    /// would run the command for a session that had already ended, on a
    /// connection no later cleanup could reach.
    #[tokio::test]
    async fn a_session_that_ends_while_its_connection_is_replaced_runs_nothing() {
        let (bastion, gate) =
            bastion_gated(Arc::new(SystemClock::new().expect("a boot clock"))).await;
        let bastion = Arc::new(bastion);
        let session = session_for(&*bastion, AccessClass::ReadOnly).await;

        // The transport goes, so the next command has to dial rather than reuse.
        lose_the_transport(&bastion, &session.id).await;
        gate.arm();

        let running = {
            let bastion = Arc::clone(&bastion);
            let who = alice();
            let id = session.id.clone();
            tokio::spawn(async move { bastion.exec(&who, &id, argv(&["uptime"])).await })
        };
        // The command is now inside its dial, holding the session's connection.
        gate.until_a_dial_waits().await;

        // The owner closes the session while that replacement is in flight.
        // Closing ends by waiting for the very connection the dial is holding,
        // so it is spawned: what this window is about is the part that runs
        // before that wait, which is the session leaving the store and the map.
        let closing = {
            let bastion = Arc::clone(&bastion);
            let who = alice();
            let id = session.id.clone();
            tokio::spawn(async move { bastion.close_session(&who, &id).await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;

        gate.let_it_through();

        let outcome = running.await.expect("the command task panicked");
        let Err(why) = outcome else {
            panic!("a command ran for a session its owner had closed: {outcome:?}");
        };
        assert!(
            matches!(why, MediationError::Session(SessionError::Unknown)),
            "the caller was not told its session was gone: {why:?}"
        );

        closing
            .await
            .expect("the closing task panicked")
            .expect("closing a session its owner still held");
        // What this deliberately does not assert: that the replacement was
        // closed rather than dropped. Nothing here can see it. The connection
        // map is not the place to look — closing took this session's entry out
        // before the dial finished, so it is empty either way — and the only
        // thing that could tell the difference is the target, which would mean
        // teaching the loopback server to count live sessions for one cleanup
        // detail. That the replacement is closed is held by reading
        // `connection_for`, not by this test.
    }

    /// A stop that lands after a command was admitted still stops it dialling.
    ///
    /// The door is checked when a command arrives, and dialling happens after
    /// waits long enough for a stop to land in between. Opening a connection to
    /// a target then would spend a draining service's bounded wait on a command
    /// that is not going to run.
    #[tokio::test]
    async fn a_service_that_is_stopping_does_not_dial_a_replacement() {
        let bastion = Arc::new(bastion().await);
        let session = session_for(&*bastion, AccessClass::ReadOnly).await;
        // The transport goes, so the next command has to dial rather than reuse.
        lose_the_transport(&bastion, &session.id).await;

        let held = bastion
            .connections
            .lock()
            .unwrap()
            .get(session.id.as_str())
            .map(Arc::clone)
            .expect("the session has a connection");
        // Held so the command is past the door and waiting, which is where a
        // stop has to be able to reach it.
        let guard = held.lock().await;

        let running = {
            let bastion = Arc::clone(&bastion);
            let who = alice();
            let id = session.id.clone();
            tokio::spawn(async move { bastion.exec(&who, &id, argv(&["uptime"])).await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;

        bastion.stop();
        drop(guard);

        let outcome = running.await.expect("the command task panicked");
        assert!(
            matches!(outcome, Err(MediationError::Stopping)),
            "a stopping service dialled a target anyway: {outcome:?}"
        );
    }

    /// A deadline that passes while the replacement is being dialled ends the
    /// session, and the command must not run on what the dial produced.
    ///
    /// The dial is the longest wait on this path, so it is where a session is
    /// most likely to age out mid-flight — and the connection map cannot tell
    /// anyone it did. A session that has just expired keeps its entry: it is
    /// held so its owner can be told what happened to it, and its connection is
    /// let go of by a later reconciliation. Between those two the map still
    /// names a holder for a grant that is already over, which is why being live
    /// is asked of the store rather than read off the map.
    #[tokio::test]
    async fn a_session_that_expires_mid_dial_does_not_get_its_command_run() {
        let clock = Arc::new(TestClock::at(1_000));
        let (bastion, gate) = bastion_gated(Arc::clone(&clock)).await;
        let bastion = Arc::new(bastion);
        let session = session_for(&*bastion, AccessClass::ReadOnly).await;

        // The transport goes, so the next command has to dial rather than reuse.
        lose_the_transport(&bastion, &session.id).await;
        gate.arm();

        let running = {
            let bastion = Arc::clone(&bastion);
            let who = alice();
            let id = session.id.clone();
            tokio::spawn(async move { bastion.exec(&who, &id, argv(&["uptime"])).await })
        };

        // The command is now inside its dial, holding the session's own
        // connection slot, so nothing can reconcile the map underneath it.
        gate.until_a_dial_waits().await;
        clock.advance(LIFETIME.idle);
        gate.let_it_through();

        let outcome = running.await.expect("the command task panicked");
        let Err(why) = outcome else {
            panic!("a command ran for a session that expired while it dialled: {outcome:?}");
        };
        assert!(
            matches!(why, MediationError::Session(SessionError::Expired { .. })),
            "the caller was not told its session had lapsed: {why:?}"
        );
    }

    /// A finished command is owed its entry whether or not anyone came back
    /// for it. Waiting until its session ends leaves the record short of
    /// something that has already happened, for as long as the session lives.
    ///
    /// Its *output* is another matter: that is held until the session ends,
    /// because until then nothing can tell a caller that walked away from one
    /// that is about to come back.
    #[tokio::test]
    async fn an_abandoned_command_is_recorded_when_it_finishes_not_when_it_is_needed() {
        let bastion = bastion_running(Limits {
            wait: Duration::from_secs(30),
            ..Limits::default()
        })
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let who = alice();

        let abandoned = bastion.exec(&who, &session.id, argv(&["sleep", "0.3"]));
        assert!(
            tokio::time::timeout(Duration::from_millis(80), abandoned)
                .await
                .is_err(),
            "the call was supposed to be cancelled"
        );
        tokio::time::sleep(Duration::from_millis(900)).await;

        // The session is alive and nobody has asked for this run.
        bastion.reclaim().await;

        let completions = bastion
            .ledger()
            .entries()
            .into_iter()
            .filter(|entry| matches!(entry.event, crate::audit::Event::Completed { .. }))
            .count();
        assert_eq!(
            completions, 1,
            "a finished command was left out of the record"
        );

        // The output stays until the session does. Bounded by the session's
        // own lifetime and by what one run may retain, and unlike the entry it
        // is not something a later reader needs.
        assert_eq!(bastion.outstanding_runs().len(), 1);

        bastion.close_session(&who, &session.id).await.unwrap();
        assert!(
            bastion.outstanding_runs().is_empty(),
            "the run outlived the session that authorized it: {:?}",
            bastion.outstanding_runs()
        );
    }

    /// Recording a finished command promptly must not cost its caller the
    /// output. Housekeeping can reach a settled run before its owner polls -
    /// that is the point of recording on settlement - and the owner is still
    /// owed what the command did.
    #[tokio::test]
    async fn a_slow_command_polls_successfully_after_housekeeping_recorded_it() {
        let bastion = bastion_running(Limits {
            wait: Duration::from_millis(50),
            ..Limits::default()
        })
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;

        let executed = bastion
            .exec(&alice(), &session.id, argv(&["sleep", "0.4"]))
            .await
            .unwrap();
        let Executed::Ran { outcome, .. } = executed else {
            panic!("expected a run");
        };
        assert!(outcome.still_running(), "the command must outlive the wait");
        let run = outcome.run().clone();

        // It finishes, and housekeeping gets to it before its owner does.
        tokio::time::sleep(Duration::from_millis(900)).await;
        bastion.reclaim().await;

        let collected = bastion
            .poll(&alice(), &session.id, &run, Duration::from_millis(50))
            .await
            .expect("the owner was refused output that had been recorded early");
        assert!(!collected.still_running());
        assert_eq!(collected.run(), &run);

        // And exactly one completion, whoever wrote it.
        let completions = bastion
            .ledger()
            .entries()
            .into_iter()
            .filter(|entry| matches!(entry.event, crate::audit::Event::Completed { .. }))
            .count();
        assert_eq!(
            completions, 1,
            "the record says it finished {completions} times"
        );
    }

    /// Closing is one step. Split into a lookup, an append and a removal, two
    /// callers closing at once both find the session and both write that it
    /// closed - a record that verifies and says a session ended twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_session_closes_once_however_many_callers_ask() {
        let bastion = Arc::new(bastion().await);
        let session = session_for(&*bastion, AccessClass::ReadOnly).await;

        let mut closing = Vec::new();
        for _ in 0..6 {
            let bastion = Arc::clone(&bastion);
            let id = session.id.clone();
            closing.push(tokio::spawn(async move {
                bastion.close_session(&alice(), &id).await
            }));
        }
        let mut closed = 0;
        for task in closing {
            if task.await.expect("closing should not panic").is_ok() {
                closed += 1;
            }
        }

        assert_eq!(closed, 1, "more than one caller closed the session");
        let closures = bastion
            .ledger()
            .entries()
            .into_iter()
            .filter(|entry| matches!(entry.event, crate::audit::Event::SessionClosed))
            .count();
        assert_eq!(
            closures, 1,
            "the record says the session closed {closures} times"
        );
    }

    /// A caller can be cancelled after its command has been registered and sent
    /// but before anything here learns the identifier. That run is real, and
    /// reclaiming has to find it - which it can only do by asking the store
    /// what it holds rather than asking this service what it indexed.
    #[tokio::test]
    async fn a_run_nobody_indexed_is_still_reclaimed() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(
            Arc::clone(&clock),
            Limits {
                wait: Duration::from_secs(30),
                ..Limits::default()
            },
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;

        // Cancelled while the command is running, so the identifier it would
        // have returned is never handed over and never indexed.
        let who = alice();
        let abandoned = bastion.exec(&who, &session.id, argv(&["sleep", "1"]));
        assert!(
            tokio::time::timeout(Duration::from_millis(300), abandoned)
                .await
                .is_err(),
            "the call was supposed to be cancelled"
        );
        assert_eq!(bastion.outstanding_runs().len(), 1, "the run should exist");

        clock.advance(LIFETIME.max + LIFETIME.grace + 1);
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        bastion.reclaim().await;

        assert!(
            bastion.outstanding_runs().is_empty(),
            "an unindexed run was never reclaimed: {:?}",
            bastion.outstanding_runs()
        );
    }

    /// A foreign run must not be distinguishable from one that never existed,
    /// and *how long the answer takes* is part of the answer. Deciding after
    /// the wait would have a running foreign run take the caller's whole wait
    /// while a made-up identifier came back at once, which tells whoever asked
    /// that the run is real and still going.
    #[tokio::test]
    async fn a_foreign_run_and_a_made_up_one_answer_alike_and_as_quickly() {
        let bastion = impatient().await;
        let mine = session_for(&bastion, AccessClass::ReadOnly).await;
        let theirs = session_for(&bastion, AccessClass::ReadOnly).await;

        let executed = bastion
            .exec(&alice(), &mine.id, argv(&["sleep", "5"]))
            .await
            .unwrap();
        let Executed::Ran { outcome, .. } = executed else {
            panic!("expected a run");
        };
        assert!(outcome.still_running(), "the run must still be going");

        let wait = Duration::from_secs(2);
        let started = Instant::now();
        let foreign = bastion
            .poll(&alice(), &theirs.id, outcome.run(), wait)
            .await
            .expect_err("another session read this run");
        let took = started.elapsed();

        let started = Instant::now();
        let absent = bastion
            .poll(&alice(), &theirs.id, &RunId::from_raw("no-such-run"), wait)
            .await
            .expect_err("a run that does not exist");
        let absent_took = started.elapsed();

        // The same answer - each echoes back the identifier it was handed,
        // which is the caller's own input and says nothing about what exists.
        assert!(
            matches!(foreign, MediationError::Run(RunError::Unknown { .. })),
            "a foreign run answered differently: {foreign:?}"
        );
        assert!(
            matches!(absent, MediationError::Run(RunError::Unknown { .. })),
            "an absent run answered differently: {absent:?}"
        );
        assert!(
            took < wait / 4 && absent_took < wait / 4,
            "the answer waited on the run: foreign {took:?}, absent {absent_took:?}"
        );
    }

    /// A session can stop existing without anybody closing it, and each one
    /// holds a connection to a target. A caller that lets sessions lapse and
    /// opens new ones would otherwise leave a connection behind every time.
    #[tokio::test]
    async fn a_session_that_no_longer_exists_does_not_keep_its_connection() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(Arc::clone(&clock), Limits::default()).await;

        let lapsed = session_for(&bastion, AccessClass::ReadOnly).await;
        assert_eq!(bastion.held_connections(), 1);

        // Past its whole life and its grace, so the store gives up on it.
        clock.advance(LIFETIME.max + LIFETIME.grace + 1);
        let fresh = session_for(&bastion, AccessClass::ReadOnly).await;

        assert_ne!(fresh.id, lapsed.id);
        assert_eq!(
            bastion.held_connections(),
            1,
            "the lapsed session's connection is still held"
        );

        // And a session the store drops by another route - here, its owner
        // returning after the grace - is reconciled the same way, because what
        // is asked is which sessions exist rather than which just went away.
        clock.advance(LIFETIME.max + LIFETIME.grace + 1);
        assert!(
            bastion
                .exec(&alice(), &fresh.id, argv(&["uptime"]))
                .await
                .is_err()
        );
        let third = session_for(&bastion, AccessClass::ReadOnly).await;

        assert_ne!(third.id, fresh.id);
        assert_eq!(
            bastion.held_connections(),
            1,
            "a session dropped by another route kept its connection"
        );
    }

    /// A lapsed session is remembered past its expiry so its owner is told what
    /// happened, but it refuses every command from the instant it lapses. Its
    /// connection is therefore already good for nothing, and holding it until
    /// the store stops remembering keeps an authenticated connection to a
    /// target open for a session nothing can ever use.
    #[tokio::test]
    async fn a_lapsed_session_gives_up_its_connection_before_it_is_forgotten() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(Arc::clone(&clock), Limits::default()).await;

        let lapsed = session_for(&bastion, AccessClass::ReadOnly).await;
        assert_eq!(bastion.held_connections(), 1);

        // Idle past its bound but inside the grace, so the store still has it.
        clock.advance(LIFETIME.idle + 1);
        let fresh = session_for(&bastion, AccessClass::ReadOnly).await;

        assert_ne!(fresh.id, lapsed.id);
        assert_eq!(
            bastion.held_connections(),
            1,
            "a session that is remembered but unusable kept its connection"
        );

        // And it was still remembered when that happened: reaching it says it
        // lapsed and what it was for, which is the answer only a session the
        // store still holds can give.
        let err = bastion
            .exec(&alice(), &lapsed.id, argv(&["uptime"]))
            .await
            .expect_err("a lapsed session runs nothing");
        assert!(
            matches!(err, MediationError::Session(SessionError::Expired { .. })),
            "unexpected error: {err:?}"
        );
    }

    /// A run identifier is not a capability. Owning some session is not owning
    /// every run, and a caller holding an identifier from elsewhere learns
    /// nothing about it - not its output, and not that it exists.
    #[tokio::test]
    async fn a_run_belongs_to_the_session_that_started_it() {
        let bastion = impatient().await;
        let mine = session_for(&bastion, AccessClass::ReadOnly).await;
        let theirs = session_for(&bastion, AccessClass::ReadOnly).await;

        let executed = bastion
            .exec(&alice(), &mine.id, argv(&["sleep", "5"]))
            .await
            .unwrap();
        let Executed::Ran { outcome, .. } = executed else {
            panic!("expected a run, got {executed:?}");
        };

        let err = bastion
            .poll(
                &alice(),
                &theirs.id,
                outcome.run(),
                Duration::from_millis(20),
            )
            .await
            .expect_err("another session read this run");
        assert!(
            matches!(err, MediationError::Run(RunError::Unknown { .. })),
            "got {err:?}"
        );
    }

    /// A run is let go once it is recorded and delivered. Its authorization
    /// occupies one of the record's limited active proofs, so holding it while
    /// the result stays readable would end in refusing new commands.
    #[tokio::test]
    async fn a_finished_run_is_released_once_it_is_recorded() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;

        for _ in 0..3 {
            let executed = bastion
                .exec(&alice(), &session.id, argv(&["uptime"]))
                .await
                .unwrap();
            let Executed::Ran { outcome, .. } = executed else {
                panic!("expected a run");
            };
            assert!(!outcome.still_running());
        }

        assert!(
            bastion.outstanding_runs().is_empty(),
            "finished runs are still held: {:?}",
            bastion.outstanding_runs()
        );
    }

    /// A command approved once must not have to run again because a response
    /// was lost, so its result is readable until the budget or session ends it.
    #[tokio::test]
    async fn a_result_can_be_found_and_read_again_until_dropped_for_room() {
        let bastion = bastion_running(Limits {
            wait: Duration::from_secs(5),
            delivered_bytes: 10,
            ..Limits::default()
        })
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let (who, no_wait) = (alice(), Duration::ZERO);

        // Its caller never learns the identifier, and the output is larger
        // than the whole budget.
        let lost = bastion.exec(
            &who,
            &session.id,
            argv(&["sh", "-c", "sleep 0.3; printf unread-output"]),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), lost)
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(600)).await;

        let mut delivered = Vec::new();
        for output in ["first", "second"] {
            let Executed::Ran { outcome, .. } = bastion
                .exec(&who, &session.id, argv(&["printf", output]))
                .await
                .unwrap()
            else {
                panic!("expected a run");
            };
            for _ in 0..2 {
                let again = bastion
                    .poll(&who, &session.id, outcome.run(), no_wait)
                    .await
                    .unwrap();
                assert_eq!(again, outcome);
            }
            delivered.push(outcome.run().clone());
        }

        let dropped = bastion
            .poll(&who, &session.id, &delivered[0], no_wait)
            .await
            .unwrap_err();
        assert!(
            matches!(dropped, MediationError::Run(RunError::Dropped { .. })),
            "got {dropped:?}"
        );

        // Too late to cancel, which is not the same as never having run.
        assert!(
            bastion
                .cancel(&who, &session.id, &delivered[0])
                .await
                .is_ok()
        );

        let listed = bastion.session_runs(&who, &session.id).unwrap();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].run, delivered[1]);
        assert_eq!(listed[1].run, delivered[0]);
        assert!(listed[2].command.contains("unread-output"));
        let found = bastion
            .poll(&who, &session.id, &listed[2].run, no_wait)
            .await
            .unwrap();
        assert_eq!(found.stdout().text, "unread-output");
        // Too large to keep, so it must not push out what does fit.
        assert!(
            bastion
                .poll(&who, &session.id, &delivered[1], no_wait)
                .await
                .is_ok()
        );

        let completions = bastion
            .ledger()
            .entries()
            .into_iter()
            .filter(|entry| matches!(entry.event, Event::Completed { .. }))
            .count();
        assert_eq!(completions, 3, "reading again recorded another completion");

        bastion.close_session(&who, &session.id).await.unwrap();
        assert!(bastion.runs.of_session(&session.id).is_empty());
    }

    /// The worker that records an outcome outlives a caller that gave up, and
    /// must not count the result as read by somebody who never got it.
    #[tokio::test]
    async fn a_caller_gone_while_the_outcome_is_recorded_leaves_it_unread() {
        struct Slow;
        impl Records for Slow {
            fn wrote(&self, entry: &Entry) -> Result<(), crate::audit::NotRecorded> {
                if matches!(entry.event, Event::Completed { .. }) {
                    std::thread::sleep(Duration::from_secs(1));
                }
                Ok(())
            }
        }
        let clock = Arc::new(SystemClock::new().unwrap());
        let bastion = bastion_recording(clock, Limits::default(), Some(Arc::new(Slow))).await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let who = alice();
        let gone = bastion.exec(&who, &session.id, argv(&["printf", "kept"]));
        assert!(
            tokio::time::timeout(Duration::from_millis(500), gone)
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(bastion.outstanding_runs().len(), 1);
    }

    /// The whole promise, end to end: an agent names a host, a role and a
    /// purpose, asks for a read, and gets output from a real target it never
    /// held a credential for.
    #[tokio::test]
    async fn a_permitted_command_runs_and_is_recorded() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;

        let executed = bastion
            .exec(&alice(), &session.id, argv(&["uptime"]))
            .await
            .unwrap();
        let Executed::Ran { outcome, .. } = executed else {
            panic!("a read should have run: {executed:?}");
        };
        assert!(!outcome.stdout().text.is_empty(), "no output came back");

        // Opened, decided, completed — and the chain holds.
        let entries = bastion.ledger().entries();
        assert_eq!(entries.len(), 3);
        assert!(matches!(entries[0].event, Event::SessionOpened { .. }));
        assert!(matches!(entries[1].event, Event::Decided { .. }));
        assert!(matches!(entries[2].event, Event::Completed { .. }));
        assert!(bastion.ledger().verify().is_ok());
    }

    /// The human-in-the-loop path, end to end and against a real target: a
    /// command policy holds does not run, a human agrees, and the *service*
    /// then runs it. The agent holds nothing in between and presents nothing to
    /// collect the answer — it sends the same command again.
    /// A human refusing a command is a decision somebody made, and it is the
    /// one that leaves nothing else behind: no run, no completion, no
    /// agreement to spend. Recorded when it is given, or the only trace of an
    /// operator saying no would be a command that never appears again.
    #[tokio::test]
    async fn a_refusal_by_a_human_is_recorded_when_it_is_given() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::Privileged).await;

        let held = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        let Executed::AwaitingApproval { asked, .. } = held else {
            panic!("expected the command to be held, got {held:?}");
        };

        bastion
            .decide(
                &asked.asked().id,
                Approver::Override {
                    who: "chris".to_owned(),
                    because: "nobody on call answered".to_owned(),
                },
                false,
            )
            .unwrap();

        let entries = bastion.ledger().entries();
        let answer = entries
            .iter()
            .find_map(|entry| match &entry.event {
                Event::Answered {
                    decided,
                    approver,
                    override_of,
                    agreed,
                    ..
                } => Some((*decided, approver.clone(), override_of.clone(), *agreed)),
                _ => None,
            })
            .expect("a human's answer was not recorded at all");

        let (decided, approver, override_of, agreed) = answer;
        assert!(!agreed, "a refusal was recorded as an agreement");
        assert_eq!(approver, "chris");
        assert_eq!(
            override_of.as_deref(),
            Some("nobody on call answered"),
            "the reason a break-glass was taken was not kept"
        );
        assert!(
            matches!(
                entries[usize::try_from(decided).unwrap()].event,
                Event::Decided { .. }
            ),
            "the answer does not name the deliberation it answered"
        );
        assert!(bastion.ledger().verify().is_ok());
    }

    /// One click can answer for a whole session. The command in front of the
    /// operator is approved by them; their standing agreement then answers
    /// each later held command in that session - individually recorded and
    /// redeemed in their name - while another session still waits, and a
    /// withdrawal makes the next command wait for a person again.
    #[tokio::test]
    async fn a_standing_agreement_answers_for_its_session_alone() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::Privileged).await;

        let held = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        let Executed::AwaitingApproval { asked, .. } = held else {
            panic!("expected the command to be held, got {held:?}");
        };

        let agreement = bastion
            .approve_session(&asked.asked().id, "chris".to_owned(), None)
            .unwrap();

        // The triggering command redeems the operator's own approval: they
        // saw it, so it is theirs, not the agreement's.
        let retried = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        let Executed::Ran { approved_by, .. } = retried else {
            panic!("the approved command did not run: {retried:?}");
        };
        assert_eq!(
            approved_by,
            Some(Approver::Human {
                who: "chris".to_owned()
            })
        );

        // A command nobody was asked about runs on the standing agreement,
        // in the operator's name, and the record says so as a fact of its
        // own.
        let unasked = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "echo two"]))
            .await
            .unwrap();
        let Executed::Ran { approved_by, .. } = unasked else {
            panic!("the standing agreement did not answer: {unasked:?}");
        };
        assert_eq!(
            approved_by,
            Some(Approver::SessionStanding {
                who: "chris".to_owned(),
                agreement: agreement.clone()
            })
        );
        assert!(
            bastion.ledger().entries().iter().any(|entry| matches!(
                &entry.event,
                Event::Answered {
                    standing: true,
                    mode: crate::audit::ApprovalMode::Session,
                    agreement: Some(recorded),
                    agreed: true,
                    ..
                } if recorded == agreement.as_str()
            )),
            "no recorded answer names the standing agreement"
        );

        // Another session is not covered: the agreement is about one
        // session's work, not the operator's account.
        let other = session_for(&bastion, AccessClass::Privileged).await;
        let elsewhere = bastion
            .exec(&alice(), &other.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        assert!(
            matches!(elsewhere, Executed::AwaitingApproval { .. }),
            "a standing agreement crossed sessions: {elsewhere:?}"
        );

        // Withdrawn, the next held command waits for a person again.
        assert!(
            bastion
                .revoke_standing(&agreement, "chris".to_owned())
                .unwrap()
        );
        let after = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "echo three"]))
            .await
            .unwrap();
        assert!(
            matches!(after, Executed::AwaitingApproval { .. }),
            "a withdrawn agreement still answered: {after:?}"
        );
        assert!(bastion.ledger().verify().is_ok());
    }

    /// A standing agreement is bounded twice: by the time its grantor chose,
    /// and - whatever they chose - by when the session's own age will end it,
    /// so an agreement given late in a session cannot claim or display more
    /// time than the session has.
    #[tokio::test]
    async fn a_standing_agreement_expires_when_its_time_is_up() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(Arc::clone(&clock), Limits::default()).await;
        let session = session_for(&bastion, AccessClass::Privileged).await;

        // A third of the session's idle bound in, the default grant reaches
        // only to the session's end - not a full maximum lifetime from now.
        clock.advance(200_000);
        let held = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        let Executed::AwaitingApproval { asked, .. } = held else {
            panic!("expected the command to be held, got {held:?}");
        };
        let agreement = bastion
            .approve_session(&asked.asked().id, "chris".to_owned(), None)
            .unwrap();
        let remaining = bastion
            .standing_approvals()
            .first()
            .map(|(_, remaining)| *remaining)
            .expect("the agreement is not offered");
        assert_eq!(
            remaining,
            LIFETIME.max - 200_000,
            "the agreement claims more time than the session has"
        );
        bastion
            .revoke_standing(&agreement, "chris".to_owned())
            .unwrap();

        // A chosen time shorter than the session bounds it instead.
        let held = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "echo again"]))
            .await
            .unwrap();
        let Executed::AwaitingApproval { asked, .. } = held else {
            panic!("expected the command to be held, got {held:?}");
        };
        bastion
            .approve_session(&asked.asked().id, "chris".to_owned(), Some(60_000))
            .unwrap();

        clock.advance(60_001);
        let after = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "echo late"]))
            .await
            .unwrap();
        assert!(
            matches!(after, Executed::AwaitingApproval { .. }),
            "an expired agreement still answered: {after:?}"
        );
        assert!(
            bastion.standing_approvals().is_empty(),
            "an expired agreement was still offered for withdrawal"
        );
    }

    /// An agreement nothing collected in time is said out loud.
    ///
    /// The window is what the agreement meant, so nothing runs on one that has
    /// outlived it. What the attempt finding it gone is owed is the reason:
    /// handed a fresh request it cannot tell from the first, an agent asks
    /// again in silence, and the person who agreed is never told that what
    /// they allowed did not happen.
    #[tokio::test]
    async fn an_agreement_nothing_collected_in_time_is_reported_as_lapsed() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(Arc::clone(&clock), Limits::default()).await;
        let session = session_for(&bastion, AccessClass::Privileged).await;

        let held = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        let Executed::AwaitingApproval { asked, .. } = held else {
            panic!("expected the command to be held, got {held:?}");
        };
        bastion
            .decide(
                &asked.asked().id,
                Approver::Human {
                    who: "chris".to_owned(),
                },
                true,
            )
            .unwrap();

        // Past the window that agreement was redeemable in, then through the
        // housekeeping that runs on its own schedule, and then long enough
        // afterwards that no window of its own could still be holding the
        // record. Being told does not depend on an agent retrying inside some
        // interval it cannot see: a length of silence during which the answer
        // reads as never given is exactly what this reports, so there is no
        // defensible length. The session is the bound.
        clock.advance(60_001);
        bastion.reclaim().await;
        clock.advance(400_000);
        bastion.reclaim().await;
        let late = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        let Executed::ApprovalLapsed {
            asked: again,
            lapsed_from,
            ..
        } = late
        else {
            panic!("a lapsed agreement was not reported as one: {late:?}");
        };
        assert_eq!(
            lapsed_from,
            Approver::Human {
                who: "chris".to_owned()
            },
            "the lapse does not name who had agreed"
        );
        assert_ne!(
            again.asked().id,
            asked.asked().id,
            "a lapsed request was handed back instead of a fresh one to answer"
        );
        assert!(
            !bastion
                .ledger()
                .entries()
                .iter()
                .any(|entry| matches!(&entry.event, Event::Completed { .. })),
            "a lapsed agreement still ran the command"
        );

        // Said once. The attempt that was owed the answer has had it, and the
        // request now waiting is an ordinary one: repeating the lapse would
        // describe an agreement that is no longer anybody's business.
        let after = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        assert!(
            matches!(after, Executed::AwaitingApproval { .. }),
            "a lapse already reported was reported again: {after:?}"
        );
        assert!(bastion.ledger().verify().is_ok());
    }

    /// A standing agreement answers a retry whose own approval lapsed.
    ///
    /// Lapsing changes what a caller is told, never who may answer. An
    /// operator who agreed to the rest of the session has already answered
    /// this question, so putting it back in front of them because an earlier
    /// click went uncollected would be asking twice for one decision.
    #[tokio::test]
    async fn a_standing_agreement_answers_a_retry_whose_own_approval_lapsed() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(Arc::clone(&clock), Limits::default()).await;
        let session = session_for(&bastion, AccessClass::Privileged).await;

        let held = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        let Executed::AwaitingApproval { asked, .. } = held else {
            panic!("expected the command to be held, got {held:?}");
        };
        bastion
            .decide(
                &asked.asked().id,
                Approver::Human {
                    who: "chris".to_owned(),
                },
                true,
            )
            .unwrap();

        // That click goes uncollected, and the operator then agrees to the
        // rest of the session on a different command.
        clock.advance(60_001);
        let other = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "echo two"]))
            .await
            .unwrap();
        let Executed::AwaitingApproval { asked: other, .. } = other else {
            panic!("expected the second command to be held, got {other:?}");
        };
        let agreement = bastion
            .approve_session(&other.asked().id, "chris".to_owned(), None)
            .unwrap();

        let retried = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        let Executed::Ran { approved_by, .. } = retried else {
            panic!("the standing agreement did not answer a lapsed retry: {retried:?}");
        };
        assert_eq!(
            approved_by,
            Some(Approver::SessionStanding {
                who: "chris".to_owned(),
                agreement
            }),
            "the run is not attributed to the standing agreement"
        );
        assert!(bastion.ledger().verify().is_ok());
    }

    /// A request outlives nothing. Once the session it was asked about has
    /// gone, no retry can redeem an agreement about it, so continuing to offer
    /// it to a human is asking somebody to decide something that could not
    /// happen either way.
    #[tokio::test]
    async fn requests_about_a_closed_session_are_not_still_offered() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::Privileged).await;

        let held = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        assert!(
            matches!(held, Executed::AwaitingApproval { .. }),
            "expected the command to be held, got {held:?}"
        );
        assert_eq!(bastion.waiting_for_approval().len(), 1);

        bastion.close_session(&alice(), &session.id).await.unwrap();

        assert!(
            bastion.waiting_for_approval().is_empty(),
            "a request about a session that no longer exists was still offered"
        );
        assert_eq!(
            bastion.requests_held(),
            0,
            "a request nothing could redeem was kept anyway"
        );
    }

    /// A recording boundary the test can fail on demand, standing in for the
    /// flushed stdout write production selects.
    struct FlakyBoundary(std::sync::atomic::AtomicBool);

    struct GrantBoundary(std::sync::atomic::AtomicBool);

    impl Records for GrantBoundary {
        fn wrote(&self, entry: &crate::audit::Entry) -> Result<(), crate::audit::NotRecorded> {
            if self.0.load(std::sync::atomic::Ordering::SeqCst)
                && matches!(entry.event, Event::SessionApprovalGranted { .. })
            {
                Err(crate::audit::NotRecorded("disk full".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn a_failed_session_grant_preserves_the_recorded_answer_and_previous_authority() {
        let boundary = Arc::new(GrantBoundary(std::sync::atomic::AtomicBool::new(false)));
        let bastion = bastion_recording(
            Arc::new(TestClock::at(1_000)),
            Limits::default(),
            Some(boundary.clone()),
        )
        .await;
        let session = session_for(&bastion, AccessClass::Privileged).await;
        let Executed::AwaitingApproval { asked: first, .. } = bastion
            .exec(&alice(), &session.id, argv(&["true"]))
            .await
            .unwrap()
        else {
            panic!("expected review");
        };
        let Executed::AwaitingApproval { asked: second, .. } = bastion
            .exec(&alice(), &session.id, argv(&["printf", "two"]))
            .await
            .unwrap()
        else {
            panic!("expected review");
        };
        let original = bastion
            .approve_session(&first.asked().id, "chris".to_owned(), Some(60_000))
            .unwrap();
        boundary.0.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            bastion.approve_session(
                &second.asked().id,
                "another operator".to_owned(),
                Some(60_000)
            ),
            Err(MediationError::SessionApprovalNotActivated(_))
        ));
        assert_eq!(bastion.standing_approvals().first().unwrap().0.id, original);
        assert!(
            bastion
                .uncollected_approvals()
                .iter()
                .any(|(request, usable)| request.id == second.asked().id && *usable)
        );
        assert!(matches!(
            bastion
                .exec(&alice(), &session.id, argv(&["printf", "two"]))
                .await
                .unwrap(),
            Executed::Ran { .. }
        ));
    }

    #[tokio::test]
    async fn waiting_and_collecting_keep_one_operation_but_a_new_execution_is_distinct() {
        let bastion = bastion_with(Arc::new(TestClock::at(1_000)), Limits::default()).await;
        let session = session_for(&bastion, AccessClass::Privileged).await;
        let Executed::AwaitingApproval { asked, .. } = bastion
            .exec(&alice(), &session.id, argv(&["true"]))
            .await
            .unwrap()
        else {
            panic!("expected review");
        };
        for _ in 0..3 {
            let Executed::AwaitingApproval { asked: retry, .. } = bastion
                .exec(&alice(), &session.id, argv(&["true"]))
                .await
                .unwrap()
            else {
                panic!("expected the same request");
            };
            assert_eq!(retry.asked().id, asked.asked().id);
        }
        bastion
            .decide(
                &asked.asked().id,
                Approver::Human {
                    who: "chris".to_owned(),
                },
                true,
            )
            .unwrap();
        assert!(matches!(
            bastion
                .exec(&alice(), &session.id, argv(&["true"]))
                .await
                .unwrap(),
            Executed::Ran { .. }
        ));
        assert_eq!(
            bastion
                .ledger()
                .entries()
                .iter()
                .filter(|entry| matches!(entry.event, Event::Decided { .. }))
                .count(),
            1
        );
        let Executed::AwaitingApproval {
            asked: repeated, ..
        } = bastion
            .exec(&alice(), &session.id, argv(&["true"]))
            .await
            .unwrap()
        else {
            panic!("expected new review");
        };
        assert_ne!(repeated.asked().id, asked.asked().id);
        assert_eq!(
            bastion
                .ledger()
                .entries()
                .iter()
                .filter(|entry| matches!(entry.event, Event::Decided { .. }))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn a_withdrawal_stays_effective_when_its_history_record_fails() {
        let boundary = FlakyBoundary::healthy();
        let bastion = bastion_recording(
            Arc::new(TestClock::at(1_000)),
            Limits::default(),
            Some(boundary.clone()),
        )
        .await;
        let session = session_for(&bastion, AccessClass::Privileged).await;
        let Executed::AwaitingApproval { asked, .. } = bastion
            .exec(&alice(), &session.id, argv(&["true"]))
            .await
            .unwrap()
        else {
            panic!("expected review");
        };
        let agreement = bastion
            .approve_session(&asked.asked().id, "chris".to_owned(), Some(60_000))
            .unwrap();
        assert!(bastion.ledger().entries().iter().any(|entry| matches!(&entry.event, Event::SessionApprovalGranted { agreement: id, operator, .. } if id == agreement.as_str() && operator == "chris")));
        boundary.fail_now();
        assert!(matches!(
            bastion.revoke_standing(&agreement, "chris".to_owned()),
            Err(MediationError::Audit(_))
        ));
        assert!(bastion.standing_approvals().is_empty());
        boundary.recover();
        assert!(matches!(
            bastion
                .exec(&alice(), &session.id, argv(&["printf", "after withdrawal"]))
                .await
                .unwrap(),
            Executed::AwaitingApproval { .. }
        ));
    }

    impl FlakyBoundary {
        fn healthy() -> Arc<Self> {
            Arc::new(Self(std::sync::atomic::AtomicBool::new(false)))
        }
        fn fail_now(&self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        fn recover(&self) {
            self.0.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl Records for FlakyBoundary {
        fn wrote(&self, _entry: &crate::audit::Entry) -> Result<(), crate::audit::NotRecorded> {
            if self.0.load(std::sync::atomic::Ordering::SeqCst) {
                Err(crate::audit::NotRecorded("disk full".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn operator_termination_releases_only_its_session_and_survives_a_failed_record() {
        let boundary = FlakyBoundary::healthy();
        let bastion = bastion_recording(
            Arc::new(SystemClock::new().unwrap()),
            Limits::default(),
            Some(Arc::clone(&boundary) as Arc<dyn Records>),
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let other = session_for(&bastion, AccessClass::ReadOnly).await;
        let operator = PrincipalId::parse("operator").unwrap();
        bastion
            .terminate_session(&session.id, &operator)
            .await
            .unwrap();
        assert!(bastion.session_snapshot(&session.id).is_none());
        assert!(bastion.session_snapshot(&other.id).is_some());
        assert_eq!(bastion.held_connections(), 1);
        assert_eq!(bastion.session_usage(&alice()), (1, 8));
        assert!(
            bastion
                .exec(&alice(), &session.id, argv(&["true"]))
                .await
                .is_err()
        );
        assert!(
            bastion
                .terminate_session(&session.id, &operator)
                .await
                .is_err()
        );
        let records = bastion.ledger().entries();
        let terminations: Vec<_> = records
            .iter()
            .filter(|entry| matches!(entry.event, Event::SessionTerminated { .. }))
            .collect();
        assert_eq!(terminations.len(), 1);
        assert_eq!(terminations[0].principal, alice());
        assert!(
            matches!(&terminations[0].event, Event::SessionTerminated { operator: who } if who == &operator)
        );
        boundary.fail_now();
        assert!(matches!(
            bastion.terminate_session(&other.id, &operator).await,
            Err(MediationError::SessionEndNotRecorded(_))
        ));
        assert!(bastion.session_snapshot(&other.id).is_none());
        assert_eq!(bastion.held_connections(), 0);
    }

    /// While records are refused, callers are told why and nothing they asked
    /// for is left behind. A command that finished meanwhile stays owed to the
    /// record, so a stop can wait for it, and is recorded afterwards.
    #[tokio::test]
    async fn work_resumes_after_an_audit_outage_with_nothing_lost_or_left_behind() {
        let boundary = FlakyBoundary::healthy();
        let bastion = bastion_recording(
            Arc::new(SystemClock::new().unwrap()),
            Limits {
                wait: Duration::from_millis(10),
                ..Limits::default()
            },
            Some(Arc::clone(&boundary) as Arc<dyn Records>),
        )
        .await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let Executed::Ran { outcome, .. } = bastion
            .exec(&alice(), &session.id, argv(&["sleep", "0.3"]))
            .await
            .unwrap()
        else {
            panic!("run starts");
        };
        boundary.fail_now();
        let refused = bastion
            .exec(&alice(), &session.id, argv(&["true"]))
            .await
            .unwrap_err();
        assert_eq!(
            refused.to_string(),
            "the audit record could not be written: disk full; nothing was started"
        );
        bastion
            .open_session(
                alice(),
                HostId::parse("dns1").unwrap(),
                RoleId::parse("readonly").unwrap(),
                Purpose::parse("retry during the outage").unwrap(),
                AccessClass::ReadOnly,
            )
            .await
            .unwrap_err();
        assert_eq!(bastion.session_usage(&alice()), (1, 8));
        assert_eq!(bastion.held_connections(), 1);
        tokio::time::timeout(Duration::from_secs(3), async {
            while !bastion.runs.unfinished().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        bastion.reclaim().await;
        bastion
            .poll(&alice(), &session.id, outcome.run(), Duration::ZERO)
            .await
            .unwrap_err();
        assert!(matches!(bastion.runs_unrecorded().as_slice(), [(run, _)] if run == outcome.run()));

        boundary.recover();
        bastion.reclaim().await;
        assert!(bastion.runs_unrecorded().is_empty());
        let result = bastion
            .poll(&alice(), &session.id, outcome.run(), Duration::ZERO)
            .await
            .unwrap();
        assert!(!result.still_running());
        assert!(bastion.verify_audit().is_ok());
    }

    /// A human's agreement is worth nothing until the record has accepted the
    /// answer. When the recording boundary refuses it, the decision reports
    /// the audit failure, the agent's retry keeps waiting rather than
    /// collecting the agreement, and nothing reaches the target on the
    /// strength of an approval the record has no entry for. The request can
    /// then be approved again, and runs once.
    #[tokio::test]
    async fn an_agreement_the_record_refused_runs_nothing_and_can_be_given_again() {
        let boundary = FlakyBoundary::healthy();
        let bastion = bastion_recording(
            Arc::new(SystemClock::new().expect("a boot clock")),
            Limits::default(),
            Some(Arc::clone(&boundary) as Arc<dyn Records>),
        )
        .await;
        let session = session_for(&bastion, AccessClass::Privileged).await;

        let mut bytes = [0_u8; 8];
        rand::fill(&mut bytes);
        let probe = std::env::temp_dir().join(format!(
            "mcp-ssh-unrecorded-{}",
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ));
        let argv = argv(&["sh", "-c", &format!("touch {}", probe.display())]);

        let held = bastion
            .exec(&alice(), &session.id, argv.clone())
            .await
            .unwrap();
        let Executed::AwaitingApproval { asked, .. } = held else {
            panic!("expected the command to be held, got {held:?}");
        };

        // The boundary goes down at exactly the moment the answer arrives.
        boundary.fail_now();
        let refused = bastion
            .decide(
                &asked.asked().id,
                Approver::Human {
                    who: "chris".to_owned(),
                },
                true,
            )
            .unwrap_err();
        assert!(
            matches!(refused, MediationError::Audit(_)),
            "the refused record was reported as something else: {refused:?}"
        );

        // The boundary recovers, but the unrecorded agreement is worthless:
        // the retry is told to keep waiting, and nothing has run.
        boundary.recover();
        let retry = bastion
            .exec(&alice(), &session.id, argv.clone())
            .await
            .unwrap();
        assert!(
            matches!(retry, Executed::AwaitingApproval { .. }),
            "a retry collected an agreement the record refused: {retry:?}"
        );
        assert!(
            !probe.exists(),
            "a command ran on an approval the record has no entry for"
        );
        assert!(
            bastion
                .ledger()
                .entries()
                .iter()
                .all(|entry| !matches!(entry.event, Event::Answered { .. })),
            "the record holds an answer it refused"
        );

        bastion
            .decide(
                &asked.asked().id,
                Approver::Human {
                    who: "chris".to_owned(),
                },
                true,
            )
            .expect("the same request can be approved again");
        let ran = bastion
            .exec(&alice(), &session.id, argv.clone())
            .await
            .unwrap();
        assert!(matches!(ran, Executed::Ran { .. }), "did not run: {ran:?}");
        assert!(probe.exists());
        std::fs::remove_file(&probe).unwrap();
        let again = bastion.exec(&alice(), &session.id, argv).await.unwrap();
        assert!(
            matches!(again, Executed::AwaitingApproval { .. }) && !probe.exists(),
            "one approval ran the command twice: {again:?}"
        );
    }

    /// A request nobody answered stops occupying the service. Asking collects
    /// what has lapsed, but a service nobody is asking anything is exactly when
    /// that never runs — and until it does, a request keeps a command line and
    /// the identity of whoever wanted it run.
    #[tokio::test]
    async fn requests_nobody_answered_are_let_go_of() {
        let clock = Arc::new(TestClock::at(1_000));
        let bastion = bastion_with(Arc::clone(&clock), Limits::default()).await;
        let session = session_for(&bastion, AccessClass::Privileged).await;

        let held = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", "true"]))
            .await
            .unwrap();
        assert!(
            matches!(held, Executed::AwaitingApproval { .. }),
            "expected the command to be held, got {held:?}"
        );
        assert_eq!(bastion.requests_held(), 1);

        // Nobody answers, and the window to answer closes.
        clock.advance(300_001);
        assert!(
            bastion.waiting_for_approval().is_empty(),
            "a request past its window was still offered for an answer"
        );

        bastion.reclaim().await;
        assert_eq!(
            bastion.requests_held(),
            0,
            "a request nobody can answer was kept anyway"
        );
    }

    /// Whether an ask created the request survives mediation: whatever
    /// announces a held command must be able to tell a fresh hold from a
    /// retry joining one, or every retry would page a human again.
    #[tokio::test]
    async fn a_retry_joins_the_request_rather_than_creating_one() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::Privileged).await;
        let argv = argv(&["sh", "-c", "true"]);

        let held = bastion
            .exec(&alice(), &session.id, argv.clone())
            .await
            .unwrap();
        let Executed::AwaitingApproval { asked, .. } = held else {
            panic!("expected the command to be held, got {held:?}");
        };
        assert!(asked.is_new());

        let again = bastion.exec(&alice(), &session.id, argv).await.unwrap();
        let Executed::AwaitingApproval { asked: retry, .. } = again else {
            panic!("expected the retry to keep waiting, got {again:?}");
        };
        assert!(
            !retry.is_new(),
            "a retry claimed to have created the request"
        );
        assert_eq!(retry.asked().id, asked.asked().id);
    }

    #[tokio::test]
    async fn a_held_command_runs_once_a_human_agrees_and_not_twice() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::Privileged).await;

        // Named freshly, so what this observes is this command's effect rather
        // than a leftover from an earlier run.
        let mut bytes = [0_u8; 8];
        rand::fill(&mut bytes);
        let probe = std::env::temp_dir().join(format!(
            "mcp-ssh-approved-{}",
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ));
        let argv = argv(&["sh", "-c", &format!("touch {}", probe.display())]);

        let held = bastion
            .exec(&alice(), &session.id, argv.clone())
            .await
            .unwrap();
        let Executed::AwaitingApproval { asked, .. } = held else {
            panic!("expected the command to be held, got {held:?}");
        };
        assert!(
            !probe.exists(),
            "the command ran before anybody had agreed to it"
        );
        assert_eq!(bastion.waiting_for_approval().len(), 1);

        bastion
            .decide(
                &asked.asked().id,
                Approver::Human {
                    who: "chris".to_owned(),
                },
                true,
            )
            .unwrap();

        // The agent asks again, and this time the service runs it.
        let ran = bastion
            .exec(&alice(), &session.id, argv.clone())
            .await
            .unwrap();
        let Executed::Ran { approved_by, .. } = ran else {
            panic!("expected the approved command to run, got {ran:?}");
        };
        assert!(
            approved_by.is_some(),
            "an approved run should name who agreed"
        );
        let ran_at_all = probe.exists();
        let _ = std::fs::remove_file(&probe);
        assert!(ran_at_all, "the approved command did not run");

        // And the agreement is spent: asking again holds afresh rather than
        // running a second time under the same one.
        let again = bastion.exec(&alice(), &session.id, argv).await.unwrap();
        assert!(
            matches!(again, Executed::AwaitingApproval { .. }),
            "an approval was redeemed twice: {again:?}"
        );
    }

    /// Work that needs a human does not run, and the fact that it was asked for
    /// is recorded anyway. What was attempted is usually the more interesting
    /// half of an incident.
    #[tokio::test]
    async fn work_needing_approval_does_not_run_but_is_still_recorded() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::Privileged).await;

        // Named freshly each run, so what this observes is this command's
        // effect. A fixed name would let a leftover from an earlier run, or
        // another test running beside this one, decide the answer.
        let mut bytes = [0_u8; 8];
        rand::fill(&mut bytes);
        let untouched = std::env::temp_dir().join(format!(
            "mcp-ssh-should-not-exist-{}",
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ));
        let touch = format!("touch {}", untouched.display());

        let executed = bastion
            .exec(&alice(), &session.id, argv(&["sh", "-c", &touch]))
            .await
            .unwrap();
        assert!(
            matches!(executed, Executed::AwaitingApproval { .. }),
            "got {executed:?}"
        );
        // Removed either way: if approval leaked and the command ran, the file
        // is this test's to clean up rather than the next run's to trip over.
        let ran = untouched.exists();
        let _ = std::fs::remove_file(&untouched);
        assert!(!ran, "the command ran while waiting for approval");

        let entries = bastion.ledger().entries();
        assert!(
            matches!(entries[1].event, Event::Decided { .. }),
            "the attempt was not recorded"
        );
        assert_eq!(entries.len(), 2, "nothing was recorded as having completed");
    }

    /// Invariant 3 at the surface a caller actually touches: holding another
    /// principal's session identifier is not enough to use it, and the answer
    /// is the same one given for a session that never existed.
    #[tokio::test]
    async fn another_principal_cannot_drive_the_session() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        let bob = PrincipalId::parse("bob").unwrap();

        let err = bastion
            .exec(&bob, &session.id, argv(&["uptime"]))
            .await
            .unwrap_err();
        assert_eq!(err, MediationError::Session(SessionError::Unknown));

        // And nothing was decided, recorded, or run on their behalf.
        assert_eq!(
            bastion.ledger().entries().len(),
            1,
            "only the session opening should be recorded"
        );
    }

    /// A host that cannot be verified fails while the caller is still asking
    /// for access, not in the middle of work it believed was authorized.
    #[tokio::test]
    async fn a_host_that_cannot_be_reached_fails_at_open() {
        let bastion = bastion().await;
        let err = bastion
            .open_session(
                alice(),
                HostId::parse("nowhere").unwrap(),
                RoleId::parse("readonly").unwrap(),
                Purpose::parse("check something").unwrap(),
                AccessClass::ReadOnly,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, MediationError::Resolve(_)), "got {err:?}");
    }

    /// Closing releases the session and its connection, and the record says the
    /// session ended.
    #[tokio::test]
    async fn closing_ends_the_session_and_records_it() {
        let bastion = bastion().await;
        let session = session_for(&bastion, AccessClass::ReadOnly).await;
        bastion.close_session(&alice(), &session.id).await.unwrap();

        let entries = bastion.ledger().entries();
        assert!(matches!(
            entries[entries.len() - 1].event,
            Event::SessionClosed
        ));
        // `Executed` is not comparable - it carries a decision and an outcome,
        // neither of which is a value to compare - so the error is matched.
        let err = bastion
            .exec(&alice(), &session.id, argv(&["uptime"]))
            .await
            .unwrap_err();
        assert!(
            matches!(err, MediationError::Session(SessionError::Unknown)),
            "got {err:?}"
        );
    }

    /// Discovery reports what is configured, which is what a caller needs in
    /// order to name a host at all.
    #[tokio::test]
    async fn discovery_reports_configured_hosts_and_roles() {
        let bastion = bastion().await;
        let inventory = bastion.inventory();
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].0.as_str(), "dns1");
        let roles: std::collections::BTreeSet<_> =
            inventory[0].1.iter().map(|role| role.as_str()).collect();
        assert_eq!(
            roles,
            std::collections::BTreeSet::from(["operator", "readonly"])
        );
    }
}
