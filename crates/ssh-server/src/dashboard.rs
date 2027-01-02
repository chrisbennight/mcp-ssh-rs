//! Where a human answers a request the policy held.
//!
//! This is the approval surface, not a view over one: a request is answered
//! here, the answer is what the service acts on, and who gave it is recorded.
//! That is what makes an approval a decision a second party can check later
//! rather than a message somebody replied to.
//!
//! # Who is allowed in
//!
//! Gateway deployments use a reverse proxy credential and the operator name
//! established by that proxy. Standalone deployments use HTTP Basic login
//! with a separately configured operator name and password.
//!
//! The credential is *not* the gateway's. The gateway is how the agent whose
//! command was held reaches this service, and container networks do not
//! separate the two: an agent that could reach this port with the gateway's
//! credential and a forged operator header would approve its own work. Two
//! different values mean reaching one surface confers nothing on the other.

use std::collections::HashMap;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse as _, Redirect, Response};
use axum::routing::get;
use axum::{Form, Router};
use base64::Engine as _;
use serde::Deserialize;
use ssh_core::approval::{AgreementId, Approver, Asked, StandingApproval, StandingCoverage};
use ssh_core::clock::Clock;
use ssh_core::connect::CredentialSource;
use ssh_core::mediate::{Bastion, MediationError};
use ssh_core::run::RunId;
use ssh_core::session::{Expiry, SessionId, SessionSnapshot, SessionStatus};
use ssh_core::{AccessClass, HostId, PrincipalId};

use crate::audit_history::{self, ReadsAudit};
use crate::ingress::SharedBearer;

#[path = "dashboard_activity.rs"]
mod activity;

#[path = "dashboard_supervision.rs"]
mod supervision;

#[path = "dashboard_files.rs"]
mod files;

#[path = "dashboard_state.rs"]
mod state;

/// Where the dashboard is mounted.
pub const DASHBOARD_PATH: &str = "/dashboard";

/// Most cards one operations response may render.
const OPERATIONS_RESULT_LIMIT: usize = 100;

/// Most retained bytes from each completed-command stream shown or searched.
const OPERATIONS_OUTPUT_PREVIEW_BYTES: usize = 2 << 10;

/// Header the proxy's authenticator puts the signed-in operator's name in.
///
/// Default operator identity header set by the authenticated reverse proxy.
/// It is trusted only alongside the proxy's separate credential.
pub(crate) const OPERATOR_HEADER: &str = "x-mcp-operator";

/// Header a browser stamps on every request with how the initiating page
/// relates to the destination.
///
/// The proxy authenticates the *operator*, not the *page*: any site open in a
/// signed-in operator's browser can auto-submit a form here and arrive wearing
/// the proxy's credential and the operator's name - and the agent whose
/// command is held learns its request identifier from the tool result, which
/// is everything such a form needs. The browser's own `Sec-Fetch-Site` header
/// says whether the submission came from this origin, and no page content can
/// forge it. Absent or non-`same-origin` is refused: this surface exists for a
/// human in a current browser behind the proxy, so failing closed costs no
/// supported caller.
const FETCH_SITE_HEADER: &str = "sec-fetch-site";

/// The human who is answering, as the proxy authenticated them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operator(String);

impl Operator {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// What the dashboard needs to admit a request.
#[derive(Clone)]
pub struct Proxy {
    bearers: Arc<SharedBearer>,
    local_operator: Option<String>,
    operator_header: axum::http::HeaderName,
}

impl Proxy {
    pub fn with_operator_header(mut self, header: axum::http::HeaderName) -> Self {
        self.operator_header = header;
        self
    }

    #[must_use]
    pub const fn new(bearers: Arc<SharedBearer>) -> Self {
        Self {
            bearers,
            local_operator: None,
            operator_header: axum::http::HeaderName::from_static(OPERATOR_HEADER),
        }
    }

    #[must_use]
    pub const fn standalone(password: Arc<SharedBearer>, operator: String) -> Self {
        Self {
            bearers: password,
            local_operator: Some(operator),
            operator_header: axum::http::HeaderName::from_static(OPERATOR_HEADER),
        }
    }
}

/// Authenticates the operator through the configured proxy or standalone login.
pub async fn require_operator(
    State(proxy): State<Proxy>,
    mut request: Request,
    next: Next,
) -> Response {
    let who = if let Some(operator) = &proxy.local_operator {
        if !local_credentials_match(request.headers(), operator, &proxy.bearers) {
            return (
                StatusCode::UNAUTHORIZED,
                [
                    (
                        header::WWW_AUTHENTICATE,
                        "Basic realm=\"mcp-ssh operator\", charset=\"UTF-8\"",
                    ),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                Html("<p>Sign in with the configured operator name and password.</p>"),
            )
                .into_response();
        }
        operator.clone()
    } else {
        let Some(presented) = bearer(request.headers()) else {
            return refused();
        };
        if !proxy.bearers.accepts(presented.as_bytes()) {
            return refused();
        }
        let Some(who) = single_header(request.headers(), proxy.operator_header.as_str()) else {
            return refused();
        };
        if who.trim().is_empty() {
            return refused();
        }
        who.to_owned()
    };
    request.extensions_mut().insert(Operator(who));
    let mut response = next.run(request).await;
    // A framed approvals page defeats the same-origin submission guard from
    // inside: a hostile site frames the real page and induces a click on the
    // real Approve control, and the resulting submission is genuinely
    // same-origin. So no dashboard response may be framed at all; both
    // spellings, because older browsers read only the second.
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        axum::http::HeaderValue::from_static("DENY"),
    );
    response
}

fn local_credentials_match(headers: &HeaderMap, operator: &str, password: &SharedBearer) -> bool {
    let Some(raw) = single_header(headers, header::AUTHORIZATION.as_str()) else {
        return false;
    };
    let Some((scheme, encoded)) = raw.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") || encoded.len() > 4096 {
        return false;
    }
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return false;
    };
    let Some(separator) = decoded.iter().position(|byte| *byte == b':') else {
        return false;
    };
    let (name, remainder) = decoded.split_at(separator);
    let Some((_, presented)) = remainder.split_first() else {
        return false;
    };
    name == operator.as_bytes() && password.accepts(presented)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = single_header(headers, header::AUTHORIZATION.as_str())?;
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return None;
    }
    Some(token)
}

/// A header's value, or nothing if it was sent more than once.
///
/// A repeated header is ambiguous, and the ambiguity here decides whose name
/// is recorded against an approval.
fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn refused() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Html("<p>This page is reached through the proxy.</p>"),
    )
        .into_response()
}

/// One waiting request, as the page shows it.
///
/// A view rather than the core type: the template then holds no opinion about
/// how a principal or an account class is spelled, and escaping applies to plain strings
/// whatever those types become.
pub struct Pending {
    pub operation: String,
    pub id: String,
    pub session: String,
    pub principal: String,
    pub host: String,
    pub role: String,
    pub purpose: String,
    pub access_class: String,
    /// The calling agent's explanation, visibly untrusted on the page.
    pub agent_intent: String,
    /// Why the command waits, in the decision's words. Passed through
    /// `visible` like every agent-adjacent string: the text embeds the
    /// program name the agent chose.
    pub why: String,
    pub command: Vec<String>,
    pub age: String,
    pub deadline: String,
    pub session_remaining: String,
    pub file: Option<files::FileShown>,
}

impl From<Asked> for Pending {
    fn from(asked: Asked) -> Self {
        Self {
            file: files::describe(asked.operation.as_str(), &asked.command, None),
            operation: asked.operation.as_str().to_owned(),
            id: asked.id.as_str().to_owned(),
            session: asked.session.as_str().to_owned(),
            principal: visible(asked.principal.as_str()),
            host: asked.host.as_str().to_owned(),
            role: asked.role.as_str().to_owned(),
            purpose: visible(asked.purpose.as_str()),
            access_class: access_class_name(asked.access_class).to_owned(),
            agent_intent: visible(asked.agent_intent.as_str()),
            why: visible(&asked.why),
            command: asked
                .command
                .iter()
                .map(|arg| visible_argument(arg))
                .collect(),
            age: String::new(),
            deadline: String::new(),
            session_remaining: String::new(),
        }
    }
}

/// Renders untrusted text on one line so nothing in it is hidden or reordered.
///
/// HTML escaping stops markup, not deception: an argument holding a
/// zero-width or direction-changing character could *display* as something
/// other than what would run. Those characters are shown as `\u{...}` codes;
/// everything else displays as written. Display-only; the value is untouched.
///
/// A backslash is itself shown as a code only where the text spells the start
/// of a code, so spelled-out text never looks like the character it names.
pub(crate) fn visible(text: &str) -> String {
    use std::fmt::Write as _;
    let mut shown = String::with_capacity(text.len());
    let mut rest = text.chars();
    while let Some(ch) = rest.next() {
        if shows_nothing(ch) || (ch == '\\' && rest.as_str().starts_with("u{")) {
            // Infallible for String; written out to avoid unwrap in rendering.
            let _ = write!(shown, "\\u{{{:x}}}", u32::from(ch));
        } else {
            shown.push(ch);
        }
    }
    shown
}

/// Whether a character is a control, has no mark of its own, changes text
/// direction, or passes for an ordinary space. Tab is the one exception.
///
/// The standard library identifies controls and white space. The ranges are
/// Unicode's `Default_Ignorable_Code_Point` set, the remaining invisible
/// format controls, and the symbols and fillers drawn as blanks.
fn shows_nothing(ch: char) -> bool {
    !matches!(ch, ' ' | '\t')
        && (ch.is_control()
            || ch.is_whitespace()
            || matches!(ch,
                '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}' | '\u{13430}'..='\u{1343f}'
                | '\u{16fe4}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d159}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'))
}

/// `visible` for text whose line breaks are displayed.
fn visible_output(text: &str) -> String {
    text.split('\n').map(visible).collect::<Vec<_>>().join("\n")
}

/// `visible_output` for one argument. A final line break has nothing after it
/// to move down, so it is shown as a code.
fn visible_argument(text: &str) -> String {
    match text.strip_suffix('\n') {
        Some(body) => format!("{}\\u{{a}}", visible_output(body)),
        None => visible_output(text),
    }
}

const fn access_class_name(access_class: AccessClass) -> &'static str {
    match access_class {
        AccessClass::ReadOnly => "read_only",
        AccessClass::Privileged => "privileged",
    }
}

#[derive(Template)]
#[template(path = "approvals.html")]
struct ApprovalsPage {
    operator: String,
    /// Where the decision form posts, so the template does not build the mount
    /// path out of a constant it cannot see.
    action: String,
    waiting: Vec<Pending>,
    standing: Vec<StandingShown>,
    tab: String,
    sort: String,
    history: Vec<AuditShown>,
    outcome: String,
    reviewed_url: String,
}

/// One standing agreement, as the page shows it.
pub struct StandingShown {
    pub id: String,
    pub session: String,
    pub who: String,
    pub remaining: String,
    pub coverage: String,
    pub detail: String,
    pub context: String,
    pub work: supervision::WorkShown,
    pub uses: usize,
    pub last_use: String,
    pub expiring: bool,
}

impl StandingShown {
    fn from(agreement: StandingApproval, remaining_ms: u64) -> Self {
        let minutes = remaining_ms / 60_000;
        let (coverage, detail) = match &agreement.coverage {
            StandingCoverage::Session => (
                "Session-wide".to_owned(),
                "Operations requiring review in this session".to_owned(),
            ),
        };
        Self {
            id: agreement.id.as_str().to_owned(),
            session: agreement.session.as_str().to_owned(),
            who: visible(&agreement.who),
            coverage,
            detail,
            remaining: if minutes >= 60 {
                format!("{} h {} min", minutes / 60, minutes % 60)
            } else {
                format!("{minutes} min")
            },
            context: String::new(),
            work: supervision::WorkShown::default(),
            uses: 0,
            last_use: "No retained use".to_owned(),
            expiring: remaining_ms <= 600_000,
        }
    }
}

/// What a form submission says.
#[derive(Debug, Deserialize)]
pub struct Decision {
    decision: String,
    /// How long a standing agreement should answer for, in minutes;
    /// absent or `session` means as long as the session itself can last.
    /// Read only for session-wide approval.
    duration: Option<String>,
}

pub struct SessionShown {
    pub id: String,
    pub principal: String,
    pub host: String,
    pub role: String,
    pub purpose: String,
    pub access_class: String,
    pub status: String,
    pub opened_at: String,
    pub last_used: String,
    pub idle_by: String,
    pub ends_by: String,
    pub history_url: String,
    pub running: usize,
    pub waiting: usize,
    pub slots: usize,
    pub limit: usize,
    pub work: supervision::WorkShown,
}

pub struct InventoryShown {
    pub host: String,
    pub live_sessions: usize,
    pub history_url: String,
    pub sessions_url: String,
    pub accounts: Vec<supervision::AccountShown>,
}

pub struct AuditShown {
    pub sequence: u64,
    pub at: String,
    pub principal: String,
    pub session: String,
    pub session_url: String,
    pub host: String,
    pub role: String,
    pub event: String,
    pub summary: String,
    pub command: Vec<String>,
    pub outputs: Vec<OutputShown>,
    pub previous: String,
    pub digest: String,
}

pub struct OutputShown {
    pub label: &'static str,
    pub preview: String,
    pub note: String,
    pub inspect_url: String,
}

#[derive(Default)]
pub struct EvaluationShown {
    /// A saved record on this page that could not be read as an assessment.
    pub unreadable: Option<AuditShown>,
    pub id: String,
    pub recorded_at: String,
    pub verdict: String,
    pub confidence: u8,
    pub evaluator: String,
    pub model: String,
    pub prompt_version: String,
    pub rationale: String,
    pub side_effects: Vec<String>,
    pub decision_digest: String,
    pub access_class: String,
    pub principal: String,
    pub session: String,
    pub command: Vec<String>,
    pub agent_intent: String,
    pub purpose: String,
    pub session_url: String,
}

pub struct JourneyEvaluationShown {
    pub verdict: String,
    pub confidence: u8,
    pub evaluator: String,
    pub rationale: String,
    pub side_effects: Vec<String>,
}

pub struct JourneyShown {
    pub decision: u64,
    pub decision_digest: String,
    pub access_class: String,
    pub verdict: String,
    pub command: Vec<String>,
    pub agent_intent: String,
    pub purpose: String,
    pub human_answer: String,
    pub authorization: String,
    pub outcome: String,
    pub outputs: Vec<OutputShown>,
    pub evaluation: Option<JourneyEvaluationShown>,
    pub status: String,
    pub approval: String,
    pub when: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionsQuery {
    #[serde(default)]
    view: String,
    role: Option<String>,
    host: Option<String>,
    principal: Option<String>,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ActivitySource {
    #[default]
    Auto,
    Current,
    History,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    principal: Option<String>,
    session: Option<String>,
    host: Option<String>,
    event: Option<String>,
    access_class: Option<String>,
    verdict: Option<String>,
    window: Option<String>,
    q: Option<String>,
    before: Option<String>,
    start: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    return_to: Option<String>,
    before: Option<String>,
    start: Option<String>,
    end: Option<String>,
    #[serde(default)]
    source: ActivitySource,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluationQuery {
    access_class: Option<String>,
    verdict: Option<String>,
    window: Option<String>,
    before: Option<String>,
    start: Option<String>,
}

struct Filters {
    principal: String,
    session: String,
    host: String,
    event: String,
    access_class: String,
    verdict: String,
    window: String,
    q: String,
    view: String,
    role: String,
}

#[derive(Template)]
#[template(path = "operations.html")]
struct OperationsPage {
    operator: String,
    title: String,
    inventory_active: bool,
    sessions_active: bool,
    transcript_active: bool,
    output_active: bool,
    audit_active: bool,
    evaluations_active: bool,
    inventory: Vec<InventoryShown>,
    sessions: Vec<SessionShown>,
    journeys: Vec<JourneyShown>,
    transcript_session: String,
    output_run: String,
    output: Option<OutputShown>,
    output_back_url: String,
    audit: Vec<AuditShown>,
    evaluations: Vec<EvaluationShown>,
    filters: Filters,
    verification: String,
    verification_ok: bool,
    result_limit: usize,
    source_notice: String,
    source_available: bool,
    next_url: String,
    page_size: usize,
    current: Option<SessionShown>,
    standing: Vec<StandingShown>,
    current_activity: bool,
}

impl OperationsPage {
    fn new(operator: String, title: impl Into<String>) -> Self {
        Self {
            operator,
            title: title.into(),
            inventory_active: false,
            sessions_active: false,
            transcript_active: false,
            output_active: false,
            audit_active: false,
            evaluations_active: false,
            inventory: Vec::new(),
            sessions: Vec::new(),
            journeys: Vec::new(),
            transcript_session: String::new(),
            output_run: String::new(),
            output: None,
            output_back_url: String::new(),
            audit: Vec::new(),
            evaluations: Vec::new(),
            filters: blank_filters(),
            verification: String::new(),
            verification_ok: true,
            result_limit: OPERATIONS_RESULT_LIMIT,
            source_notice: String::new(),
            source_available: true,
            next_url: String::new(),
            page_size: audit_history::PAGE_SIZE,
            current: None,
            standing: Vec::new(),
            current_activity: false,
        }
    }
}

fn elapsed_time(millis: u64) -> String {
    let seconds = millis / 1_000;
    if seconds < 60 {
        "less than a minute".to_owned()
    } else if seconds < 3_600 {
        format!("{} min", seconds / 60)
    } else if seconds < 86_400 {
        format!("{} h {} min", seconds / 3_600, seconds % 3_600 / 60)
    } else {
        format!("{} days", seconds / 86_400)
    }
}

fn retained_prefix(text: &str) -> &str {
    if text.len() <= OPERATIONS_OUTPUT_PREVIEW_BYTES {
        return text;
    }
    if let Some(prefix) = text.get(..OPERATIONS_OUTPUT_PREVIEW_BYTES) {
        return prefix;
    }
    let end = text
        .char_indices()
        .map(|(index, _)| index)
        .take_while(|index| *index < OPERATIONS_OUTPUT_PREVIEW_BYTES)
        .last()
        .unwrap_or_default();
    text.get(..end).unwrap_or_default()
}

fn wire_string<'a>(value: &'a serde_json::Value, field: &str) -> Option<&'a str> {
    value.get(field)?.as_str()
}

fn wire_u64(value: &serde_json::Value, field: &str) -> Option<u64> {
    value.get(field)?.as_u64()
}

fn wire_event_name(event: &serde_json::Value) -> &str {
    if event.is_string() {
        return "Unreadable record";
    }
    wire_string(event, "event").unwrap_or("unrecognized")
}

fn wire_summary(event: &serde_json::Value) -> String {
    if event.is_string() {
        return format!(
            "This saved record does not match the audit format, so its contents could not be interpreted: {}. Its saved text is shown.",
            visible(&audit_history::unreadable_because(
                event.as_str().unwrap_or_default()
            ))
        );
    }
    match wire_event_name(event) {
        "session_approval_granted" => format!(
            "{} granted session approval {}{}",
            visible(wire_string(event, "operator").unwrap_or("unavailable")),
            visible(wire_string(event, "agreement").unwrap_or("unavailable")),
            wire_string(event, "supersedes")
                .map(|previous| format!("; superseded {}", visible(previous)))
                .unwrap_or_default()
        ),
        "session_approval_revoked" => format!(
            "{} revoked session approval {}",
            visible(wire_string(event, "operator").unwrap_or("unavailable")),
            visible(wire_string(event, "agreement").unwrap_or("unavailable"))
        ),
        "session_opened" => format!(
            "Opened for {} with account class {}",
            visible(wire_string(event, "purpose").unwrap_or("unavailable")),
            wire_string(event, "access_class").unwrap_or("unavailable")
        ),
        "decided" => format!(
            "{} · {} · intent: {}",
            wire_string(event, "verdict").unwrap_or("unavailable"),
            wire_string(event, "access_class").unwrap_or("unavailable"),
            visible(wire_string(event, "agent_intent").unwrap_or("unavailable"))
        ),
        "approved" => format!(
            "{} approved decision {} via {}",
            visible(wire_string(event, "approver").unwrap_or("unavailable")),
            event
                .get("decided")
                .and_then(serde_json::Value::as_u64)
                .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
            wire_string(event, "mode").unwrap_or("unavailable")
        ),
        "answered" => format!(
            "{} {} decision {} via {}",
            visible(wire_string(event, "approver").unwrap_or("unavailable")),
            if event.get("agreed").and_then(serde_json::Value::as_bool) == Some(true) {
                "accepted"
            } else {
                "refused"
            },
            event
                .get("decided")
                .and_then(serde_json::Value::as_u64)
                .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
            wire_string(event, "mode").unwrap_or("unavailable")
        ),
        "completed" => format!(
            "Run {} completed: {} · authorization entry #{}",
            wire_string(event, "run").unwrap_or("unavailable"),
            visible(wire_string(event, "state").unwrap_or("unavailable")),
            event
                .get("decided")
                .and_then(serde_json::Value::as_u64)
                .map_or_else(|| "unavailable".to_owned(), |value| value.to_string())
        ),
        "session_closed" => "Session closed".to_owned(),
        "session_terminated" => format!(
            "Session terminated by {}",
            visible(wire_string(event, "operator").unwrap_or("unknown operator"))
        ),
        "evaluated" => {
            let artifact = event.get("artifact").unwrap_or(&serde_json::Value::Null);
            format!(
                "{} assessed decision {} as {} ({}%)",
                visible(wire_string(artifact, "evaluator").unwrap_or("unavailable")),
                wire_string(artifact, "decision_digest").unwrap_or("unavailable"),
                wire_string(artifact, "verdict")
                    .unwrap_or("unavailable")
                    .replace('_', " "),
                artifact
                    .get("confidence")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or_default()
            )
        }
        other => format!("Unrecognized audit event: {}", visible(other)),
    }
}

fn wire_output(label: &'static str, output: &serde_json::Value) -> Option<OutputShown> {
    match wire_string(output, "kind")? {
        "kept" => {
            let text = wire_string(output, "text")?;
            let retained = retained_prefix(text);
            let mut note = format!(
                "{} of {} retained bytes shown; target produced {} bytes",
                retained.len(),
                text.len(),
                output
                    .get("bytes")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or_default()
            );
            if retained.len() < text.len() {
                note.push_str("; dashboard preview truncated");
            }
            if output.get("truncated").and_then(serde_json::Value::as_bool) == Some(true) {
                note.push_str("; recorded output truncated");
            }
            Some(OutputShown {
                label,
                preview: if retained.is_empty() {
                    "(empty)".to_owned()
                } else {
                    visible_output(retained)
                },
                note,
                inspect_url: String::new(),
            })
        }
        "withheld" => Some(OutputShown {
            label,
            preview: "[withheld]".to_owned(),
            note: format!(
                "{} bytes produced; content not retained because it matched {}",
                output
                    .get("bytes")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or_default(),
                visible(wire_string(output, "matched").unwrap_or("a secret pattern"))
            ),
            inspect_url: String::new(),
        }),
        _ => None,
    }
}

fn wire_retained_output(label: &'static str, output: &serde_json::Value) -> Option<OutputShown> {
    if wire_string(output, "kind") != Some("kept") {
        return wire_output(label, output);
    }
    let text = wire_string(output, "text")?;
    let produced = output
        .get("bytes")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_default();
    let mut note = format!(
        "{} retained bytes shown; target produced {produced} bytes",
        text.len()
    );
    if output.get("truncated").and_then(serde_json::Value::as_bool) == Some(true) {
        note.push_str("; recorded output truncated");
    }
    Some(OutputShown {
        label,
        preview: if text.is_empty() {
            "(empty)".to_owned()
        } else {
            visible_output(text)
        },
        note,
        inspect_url: String::new(),
    })
}

fn wire_outputs(event: &serde_json::Value) -> Vec<OutputShown> {
    if let Some(record) = event.as_str() {
        // Shown whole: unlike command output, it has no page of its own.
        return vec![OutputShown {
            label: "Saved text",
            preview: visible_output(record),
            note: format!("{} bytes", record.len()),
            inspect_url: String::new(),
        }];
    }
    if wire_event_name(event) != "completed" {
        return Vec::new();
    }
    [("stdout", "stdout"), ("stderr", "stderr")]
        .into_iter()
        .filter_map(|(label, field)| event.get(field).and_then(|value| wire_output(label, value)))
        .collect()
}

fn wire_command(event: &serde_json::Value) -> Vec<String> {
    if wire_event_name(event) != "decided" {
        return Vec::new();
    }
    wire_argv(event)
}

fn wire_argv(event: &serde_json::Value) -> Vec<String> {
    event
        .get("argv")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .map(visible_argument)
        .collect()
}

fn wire_journeys(
    entries: &[audit_history::Entry],
    before: u64,
    start: u64,
    end: u64,
) -> Vec<JourneyShown> {
    entries
        .iter()
        .filter(|entry| wire_event_name(&entry.event) == "decided")
        .map(|decision| {
            let answer = entries.iter().find(|entry| {
                entry.session == decision.session
                    && wire_event_name(&entry.event) == "answered"
                    && wire_u64(&entry.event, "decided") == Some(decision.sequence)
            });
            let approval = entries.iter().find(|entry| {
                entry.session == decision.session
                    && wire_event_name(&entry.event) == "approved"
                    && wire_u64(&entry.event, "decided") == Some(decision.sequence)
            });
            let verdict = wire_string(&decision.event, "verdict").unwrap_or("unavailable");
            let mut authorizations = Vec::with_capacity(2);
            if verdict == "permit" {
                authorizations.push(decision.sequence);
            }
            if let Some(approval) = approval {
                authorizations.push(approval.sequence);
            }
            let completion = entries.iter().find(|entry| {
                entry.session == decision.session
                    && wire_event_name(&entry.event) == "completed"
                    && wire_u64(&entry.event, "decided")
                        .is_some_and(|sequence| authorizations.contains(&sequence))
            });
            let evaluation = entries.iter().find_map(|entry| {
                if entry.session != decision.session || wire_event_name(&entry.event) != "evaluated"
                {
                    return None;
                }
                let artifact = entry.event.get("artifact")?;
                (wire_string(artifact, "decision_digest") == Some(decision.digest.as_str()))
                    .then_some(artifact)
            });

            let human_answer = answer.map_or_else(
                || "No human answer is recorded for this command.".to_owned(),
                |entry| {
                    format!(
                        "{} {} via {}{}",
                        visible(wire_string(&entry.event, "approver").unwrap_or("unavailable")),
                        if entry
                            .event
                            .get("agreed")
                            .and_then(serde_json::Value::as_bool)
                            == Some(true)
                        {
                            "accepted"
                        } else {
                            "refused"
                        },
                        wire_string(&entry.event, "mode").unwrap_or("unavailable"),
                        if entry
                            .event
                            .get("standing")
                            .and_then(serde_json::Value::as_bool)
                            == Some(true)
                        {
                            " standing agreement"
                        } else {
                            ""
                        }
                    )
                },
            );
            let authorization = approval.map_or_else(
                || match verdict {
                    "permit" => format!("Policy decision entry #{}", decision.sequence),
                    "deny" => "Not authorized · policy denied".to_owned(),
                    _ => "No authorization is recorded for this command.".to_owned(),
                },
                |entry| {
                    format!(
                        "Approval entry #{} · {} via {}",
                        entry.sequence,
                        visible(wire_string(&entry.event, "approver").unwrap_or("unavailable")),
                        wire_string(&entry.event, "mode").unwrap_or("unavailable")
                    )
                },
            );
            let outcome = completion.map_or_else(
                || "No observed completion is recorded for this command.".to_owned(),
                |entry| {
                    format!(
                        "Run {} · {}",
                        visible(wire_string(&entry.event, "run").unwrap_or("unavailable")),
                        visible(wire_string(&entry.event, "state").unwrap_or("unavailable"))
                    )
                },
            );
            let outputs = completion.map_or_else(Vec::new, |entry| {
                let run = wire_string(&entry.event, "run").unwrap_or_default();
                wire_outputs(&entry.event)
                    .into_iter()
                    .map(|mut output| {
                        if entry
                            .event
                            .get(output.label)
                            .and_then(|stream| wire_string(stream, "kind"))
                            == Some("kept")
                        {
                            output.inspect_url = retained_output_url(
                                decision.session.as_str(),
                                run,
                                output.label,
                                before,
                                start,
                                end,
                            );
                        }
                        output
                    })
                    .collect()
            });
            let evaluation = evaluation.map(|artifact| JourneyEvaluationShown {
                verdict: wire_string(artifact, "verdict")
                    .unwrap_or("unavailable")
                    .replace('_', " "),
                confidence: artifact
                    .get("confidence")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|value| u8::try_from(value).ok())
                    .unwrap_or_default(),
                evaluator: visible(wire_string(artifact, "evaluator").unwrap_or("unavailable")),
                rationale: visible(wire_string(artifact, "rationale").unwrap_or("unavailable")),
                side_effects: artifact
                    .get("side_effects")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                    .map(visible)
                    .collect(),
            });

            JourneyShown {
                status: completion.map_or_else(
                    || {
                        if verdict == "deny"
                            || answer.is_some_and(|entry| {
                                entry
                                    .event
                                    .get("agreed")
                                    .and_then(serde_json::Value::as_bool)
                                    == Some(false)
                            })
                        {
                            "Refused".to_owned()
                        } else if approval.is_some() || verdict == "permit" {
                            "Completion not recorded".to_owned()
                        } else if answer.is_some() {
                            "Approval recorded".to_owned()
                        } else {
                            "Approval requested".to_owned()
                        }
                    },
                    |entry| {
                        let state = wire_string(&entry.event, "state").unwrap_or("Unknown outcome");
                        match state {
                            "exit 0" | "Exited { code: 0 }" => "Succeeded".to_owned(),
                            "Running" => "Running".to_owned(),
                            _ => visible(state),
                        }
                    },
                ),
                approval: approval.map_or_else(
                    || {
                        if verdict == "permit" {
                            "No approval required".to_owned()
                        } else {
                            "No execution approval recorded".to_owned()
                        }
                    },
                    |entry| {
                        let who = visible(
                            wire_string(&entry.event, "approver").unwrap_or("unknown operator"),
                        );
                        if entry
                            .event
                            .get("standing")
                            .and_then(serde_json::Value::as_bool)
                            == Some(true)
                        {
                            format!("Session approved by {who}")
                        } else {
                            format!("Approved by {who}")
                        }
                    },
                ),
                when: source_time(decision.source_nanos),
                decision: decision.sequence,
                decision_digest: decision.digest.clone(),
                access_class: wire_string(&decision.event, "access_class")
                    .unwrap_or("unavailable")
                    .to_owned(),
                verdict: verdict.replace('_', " "),
                command: wire_command(&decision.event),
                agent_intent: visible(
                    wire_string(&decision.event, "agent_intent").unwrap_or("unavailable"),
                ),
                purpose: visible(wire_string(&decision.event, "purpose").unwrap_or("unavailable")),
                human_answer,
                authorization,
                outcome,
                outputs,
                evaluation,
            }
        })
        .collect()
}

fn source_time(nanos: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        });
    let at = nanos / 1_000_000;
    if at > now {
        format!("in {} (source clock)", elapsed_time(at.saturating_sub(now)))
    } else {
        format!("{} ago", elapsed_time(now.saturating_sub(at)))
    }
}

fn audit_shown(entry: audit_history::Entry) -> AuditShown {
    let event = wire_event_name(&entry.event).to_owned();
    AuditShown {
        sequence: entry.sequence,
        at: source_time(entry.source_nanos),
        principal: visible(&entry.principal),
        session_url: session_history_url(&entry.session),
        session: visible(&entry.session),
        host: visible(&entry.host),
        role: visible(&entry.role),
        summary: wire_summary(&entry.event),
        command: if matches!(event.as_str(), "decided" | "evaluated") {
            wire_command(&entry.event)
        } else {
            Vec::new()
        },
        outputs: wire_outputs(&entry.event),
        event,
        previous: entry.previous,
        digest: entry.digest,
    }
}

fn session_history_url(session: &str) -> String {
    format!("/dashboard/activity?session={}", visible(session))
}

fn retained_output_url(
    session: &str,
    run: &str,
    stream: &str,
    before: u64,
    start: u64,
    end: u64,
) -> String {
    format!(
        "/dashboard/sessions/{}/runs/{}/{}?before={before}&start={start}&end={end}",
        visible(session),
        visible(run),
        visible(stream)
    )
}

fn transcript_page_url(session: &str, before: u64, start: u64, end: u64) -> String {
    format!(
        "/dashboard/sessions/{}?source=history&before={before}&start={start}&end={end}",
        visible(session)
    )
}

fn host_activity_url(host: &str) -> String {
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    encoded.append_pair("host", host);
    format!("/dashboard/activity?{}", encoded.finish())
}

fn next_audit_url(filters: &Filters, before: Option<u64>, start: u64) -> String {
    let Some(before) = before else {
        return String::new();
    };
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in [
        ("principal", filters.principal.as_str()),
        ("session", filters.session.as_str()),
        ("host", filters.host.as_str()),
        ("event", filters.event.as_str()),
        ("access_class", filters.access_class.as_str()),
        ("verdict", filters.verdict.as_str()),
        ("window", filters.window.as_str()),
        ("q", filters.q.as_str()),
    ] {
        if !value.is_empty() {
            encoded.append_pair(name, value);
        }
    }
    encoded.append_pair("before", &before.to_string());
    encoded.append_pair("start", &start.to_string());
    format!("/dashboard/audit?{}", encoded.finish())
}

fn next_evaluations_url(filters: &Filters, before: Option<u64>, start: u64) -> String {
    let Some(before) = before else {
        return String::new();
    };
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in [
        ("access_class", filters.access_class.as_str()),
        ("verdict", filters.verdict.as_str()),
        ("window", filters.window.as_str()),
    ] {
        if !value.is_empty() {
            encoded.append_pair(name, value);
        }
    }
    encoded.append_pair("before", &before.to_string());
    encoded.append_pair("start", &start.to_string());
    format!("/dashboard/evaluations?{}", encoded.finish())
}

fn query_value(value: Option<String>, max: usize) -> Result<String, ()> {
    let value = value.unwrap_or_default();
    (value.len() <= max).then_some(value).ok_or(())
}

fn cursor_value(value: Option<String>) -> Result<Option<u64>, ()> {
    match value {
        None => Ok(None),
        Some(raw) if raw.len() <= 20 => raw
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .map(Some)
            .ok_or(()),
        Some(_) => Err(()),
    }
}

fn page_bounds(
    before: Option<String>,
    start: Option<String>,
) -> Result<(Option<u64>, Option<u64>), ()> {
    let before = cursor_value(before)?;
    let start = cursor_value(start)?;
    match (before, start) {
        (None, None) => Ok((None, None)),
        (Some(before), Some(start)) if start <= before => Ok((Some(before), Some(start))),
        _ => Err(()),
    }
}

struct TranscriptBounds {
    before: Option<u64>,
    start: Option<u64>,
    end: Option<u64>,
}

fn transcript_bounds(
    before: Option<String>,
    start: Option<String>,
    end: Option<String>,
) -> Result<TranscriptBounds, ()> {
    let before = cursor_value(before)?;
    let start = cursor_value(start)?;
    let end = cursor_value(end)?;
    match (before, start, end) {
        (None, None, None) => Ok(TranscriptBounds {
            before: None,
            start: None,
            end: None,
        }),
        (Some(before), Some(start), Some(end)) if start <= before && before <= end => {
            Ok(TranscriptBounds {
                before: Some(before),
                start: Some(start),
                end: Some(end),
            })
        }
        _ => Err(()),
    }
}

fn choice_value(value: Option<String>, choices: &[&str]) -> Result<String, ()> {
    let value = value.unwrap_or_default();
    (value.is_empty() || choices.contains(&value.as_str()))
        .then_some(value)
        .ok_or(())
}

fn window_value(value: Option<String>) -> Result<(String, audit_history::Window), ()> {
    match value.as_deref().unwrap_or("30d") {
        "1h" => Ok(("1h".to_owned(), audit_history::Window::Hour)),
        "24h" => Ok(("24h".to_owned(), audit_history::Window::Day)),
        "7d" => Ok(("7d".to_owned(), audit_history::Window::Week)),
        "30d" => Ok(("30d".to_owned(), audit_history::Window::Month)),
        _ => Err(()),
    }
}

fn blank_filters() -> Filters {
    Filters {
        principal: String::new(),
        session: String::new(),
        host: String::new(),
        event: String::new(),
        access_class: String::new(),
        verdict: String::new(),
        window: "30d".to_owned(),
        q: String::new(),
        view: String::new(),
        role: String::new(),
    }
}

fn render_operations(page: OperationsPage) -> Response {
    match page.render() {
        Ok(html) => Html(html).into_response(),
        Err(why) => {
            tracing::error!(%why, "an operations page could not be rendered");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                message_html(&format!(
                    "The operations page could not be rendered: {why}."
                )),
            )
                .into_response()
        }
    }
}

#[derive(Template)]
#[template(path = "message.html")]
struct MessagePage<'a> {
    message: &'a str,
}

fn message_html(message: &str) -> Html<String> {
    match (MessagePage { message }).render() {
        Ok(html) => Html(html),
        Err(why) => {
            tracing::error!(%why, "a dashboard message could not be rendered");
            Html(format!(
                "<p>The dashboard could not be rendered: {}. Return to the review queue.</p>",
                askama::filters::escape(&why.to_string(), askama::filters::Html)
                    .map_or_else(|error| error.to_string(), |text| text.to_string())
            ))
        }
    }
}

/// Routes for the approval surface.
///
/// Generic over the bastion's clock and credential source for the same reason
/// the rest of the crate is: the tests drive time by hand, and the process does
/// not.
pub fn routes<C, S>(bastion: Arc<Bastion<C, S>>) -> Router
where
    C: Clock + 'static,
    S: CredentialSource + 'static,
{
    routes_with_audit(bastion, Arc::new(audit_history::Unavailable))
}

pub fn routes_with_audit<C, S>(
    bastion: Arc<Bastion<C, S>>,
    audit_reader: Arc<dyn ReadsAudit>,
) -> Router
where
    C: Clock + 'static,
    S: CredentialSource + 'static,
{
    Router::new()
        .route("/assets/{name}", get(brand_asset))
        .route("/activity", get(activity::activity::<C, S>))
        .route("/activity/export", get(activity::export_activity::<C, S>))
        .route("/activity/view", get(activity::export_view))
        .route("/approvals", get(supervision::queue::<C, S>))
        .route("/inventory", get(inventory::<C, S>))
        .route("/sessions", get(sessions::<C, S>))
        .route(
            "/sessions/{id}/runs/{run}/{stream}",
            get(retained_output::<C, S>),
        )
        .route("/sessions/{id}", get(session_transcript::<C, S>))
        .route(
            "/sessions/{id}/terminate",
            axum::routing::post(terminate::<C, S>),
        )
        .route("/audit", get(audit::<C, S>))
        .route("/evaluations", get(evaluations::<C, S>))
        .route("/approvals/{id}", axum::routing::post(answer::<C, S>))
        .route(
            "/approvals/standing/{agreement}",
            axum::routing::post(revoke::<C, S>),
        )
        .with_state(bastion)
        .layer(axum::Extension(audit_reader))
}

pub(crate) async fn home() -> Redirect {
    Redirect::to(&format!("{DASHBOARD_PATH}/approvals"))
}

fn script_version() -> &'static str {
    use sha2::{Digest as _, Sha256};
    static VERSION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let mut digest = Sha256::new();
        digest.update(include_bytes!("../static/activity.js"));
        digest.update(include_bytes!("../static/investigations.js"));
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.finalize())
    });
    VERSION.as_str()
}

/// Embedded files share the dashboard's operator authentication boundary.
async fn brand_asset(Path(name): Path<String>) -> Response {
    let (mime, bytes): (&str, &[u8]) = match name.as_str() {
        "brand.svg" => ("image/svg+xml", include_bytes!("../static/brand.svg")),
        "icons.svg" => ("image/svg+xml", include_bytes!("../static/icons.svg")),
        "investigations.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../static/investigations.js"),
        ),
        "activity.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../static/activity.js"),
        ),
        "Manrope.ttf" => ("font/ttf", include_bytes!("../static/fonts/Manrope.ttf")),
        "IBMPlexMono-Regular.ttf" => (
            "font/ttf",
            include_bytes!("../static/fonts/IBMPlexMono-Regular.ttf"),
        ),
        "OFL-Manrope.txt" => (
            "text/plain; charset=utf-8",
            include_bytes!("../static/fonts/OFL-Manrope.txt"),
        ),
        "OFL-IBMPlexMono.txt" => (
            "text/plain; charset=utf-8",
            include_bytes!("../static/fonts/OFL-IBMPlexMono.txt"),
        ),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [
            (header::CONTENT_TYPE, mime),
            (
                header::CACHE_CONTROL,
                if name.ends_with(".js") {
                    "no-store"
                } else {
                    "private, max-age=3600"
                },
            ),
        ],
        bytes,
    )
        .into_response()
}

fn state_unavailable(why: &dyn std::fmt::Display) -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        message_html(&format!("Service state could not be read: {why}.")),
    )
        .into_response()
}

async fn inventory<C, S>(
    State(bastion): State<Arc<Bastion<C, S>>>,
    axum::Extension(operator): axum::Extension<Operator>,
) -> Response
where
    C: Clock + 'static,
    S: CredentialSource,
{
    let inventory = match bastion
        .blocking(|bastion| {
            let observation = supervision::Observation::read(&bastion);
            bastion
                .account_inventory()
                .into_iter()
                .map(|(host, roles)| InventoryShown {
                    host: visible(host.as_str()),
                    live_sessions: observation
                        .counts
                        .iter()
                        .filter(|((target, _), _)| target == host)
                        .map(|(_, count)| count)
                        .sum(),
                    accounts: roles
                        .iter()
                        .map(|(role, access_class)| supervision::AccountShown {
                            access_class: access_class_name(*access_class).to_owned(),
                            role: visible(role.as_str()),
                            sessions_url: format!(
                                "/dashboard/sessions?{}",
                                url::form_urlencoded::Serializer::new(String::new())
                                    .append_pair("host", host.as_str())
                                    .append_pair("role", role.as_str())
                                    .finish()
                            ),
                            sessions: observation
                                .counts
                                .get(&(host.clone(), (*role).clone()))
                                .copied()
                                .unwrap_or_default(),
                            work: observation.account(host.as_str(), role.as_str()),
                            activity_url: format!(
                                "/dashboard/activity?{}",
                                url::form_urlencoded::Serializer::new(String::new())
                                    .append_pair("host", host.as_str())
                                    .append_pair("role", role.as_str())
                                    .finish()
                            ),
                        })
                        .collect(),
                    history_url: host_activity_url(host.as_str()),
                    sessions_url: format!(
                        "/dashboard/sessions?{}",
                        url::form_urlencoded::Serializer::new(String::new())
                            .append_pair("host", host.as_str())
                            .finish()
                    ),
                })
                .collect()
        })
        .await
    {
        Ok(inventory) => inventory,
        Err(why) => return state_unavailable(&why),
    };
    let mut page = OperationsPage::new(operator.0, "Hosts");
    page.inventory_active = true;
    page.inventory = inventory;
    page.source_notice =
        "Choose a host to inspect its sessions. Account permissions are configured on the target."
            .to_owned();
    render_operations(page)
}

async fn sessions<C, S>(
    State(bastion): State<Arc<Bastion<C, S>>>,
    axum::Extension(operator): axum::Extension<Operator>,
    Query(query): Query<SessionsQuery>,
) -> Response
where
    C: Clock + 'static,
    S: CredentialSource,
{
    if !matches!(
        query.view.as_str(),
        "" | "running" | "waiting" | "waiting_agent" | "quiet"
    ) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let role = query
        .role
        .as_deref()
        .filter(|role| !role.is_empty())
        .map(ssh_core::RoleId::parse)
        .transpose();
    let Ok(role) = role else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let role_label = query.role.clone().unwrap_or_default();
    let view = query.view.clone();
    let host = query
        .host
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(HostId::parse)
        .transpose();
    let principal = query
        .principal
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(PrincipalId::parse)
        .transpose();
    let (Ok(host), Ok(principal)) = (host, principal) else {
        return (
            StatusCode::BAD_REQUEST,
            message_html("Choose a valid host or principal."),
        )
            .into_response();
    };
    let sessions = match bastion
        .blocking(move |bastion| {
            let observation = supervision::Observation::read(&bastion);
            bastion
                .session_snapshots_matching(
                    OPERATIONS_RESULT_LIMIT,
                    host.as_ref(),
                    principal.as_ref(),
                    |session| {
                        observation.matches(session.id.as_str(), &query.view)
                            && role.as_ref().is_none_or(|role| role == &session.role)
                    },
                )
                .into_iter()
                .map(|snapshot| session_shown_observed(&bastion, snapshot, &observation))
                .collect()
        })
        .await
    {
        Ok(sessions) => sessions,
        Err(why) => return state_unavailable(&why),
    };
    let mut page = OperationsPage::new(operator.0, "Sessions");
    page.sessions_active = true;
    page.sessions = sessions;
    page.filters.view = view;
    page.filters.role = role_label;
    page.filters.host = query.host.unwrap_or_default();
    page.filters.principal = query.principal.unwrap_or_default();
    page.source_notice = "Sessions held by this service. Limits apply per principal across all hosts. Open a session to inspect its work or end it.".to_owned();
    render_operations(page)
}

fn session_shown<C: Clock + 'static, S: CredentialSource>(
    bastion: &Bastion<C, S>,
    snapshot: SessionSnapshot,
) -> SessionShown {
    let observation = supervision::Observation::counts_only(bastion);
    session_shown_observed(bastion, snapshot, &observation)
}

fn session_shown_observed<C: Clock + 'static, S: CredentialSource>(
    bastion: &Bastion<C, S>,
    snapshot: SessionSnapshot,
    observation: &supervision::Observation,
) -> SessionShown {
    let session = &snapshot.session;
    let (slots, limit) = bastion.session_usage(&session.principal);
    let work = observation.session(session.id.as_str());
    SessionShown {
        id: session.id.as_str().to_owned(),
        principal: visible(session.principal.as_str()),
        host: visible(session.host.as_str()),
        role: visible(session.role.as_str()),
        purpose: visible(session.purpose.as_str()),
        access_class: access_class_name(session.access_class).to_owned(),
        status: match snapshot.status {
            SessionStatus::Live => "Open",
            SessionStatus::Lapsed(Expiry::Idle) => "Expired (idle)",
            SessionStatus::Lapsed(Expiry::MaxLifetime) => "Expired",
        }
        .to_owned(),
        opened_at: format!(
            "{} ago",
            elapsed_time(snapshot.observed_at.saturating_sub(snapshot.opened_at))
        ),
        last_used: format!(
            "{} ago",
            elapsed_time(snapshot.observed_at.saturating_sub(snapshot.last_used))
        ),
        idle_by: elapsed_time(snapshot.idle_by.saturating_sub(snapshot.observed_at)),
        ends_by: elapsed_time(
            snapshot
                .ends_by
                .min(snapshot.idle_by)
                .saturating_sub(snapshot.observed_at),
        ),
        running: work.running,
        waiting: work.waiting,
        slots,
        limit,
        history_url: session_history_url(session.id.as_str()),
        work,
    }
}

async fn terminate<C, S>(
    State(bastion): State<Arc<Bastion<C, S>>>,
    axum::Extension(operator): axum::Extension<Operator>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Decision>,
) -> Response
where
    C: Clock + 'static,
    S: CredentialSource,
{
    if single_header(&headers, FETCH_SITE_HEADER) != Some("same-origin") {
        return (
            StatusCode::FORBIDDEN,
            message_html("End sessions from this dashboard."),
        )
            .into_response();
    }
    if form.decision != "terminate" {
        return (
            StatusCode::BAD_REQUEST,
            message_html("Confirm which session to end."),
        )
            .into_response();
    }
    let (Ok(session), Ok(operator)) = (SessionId::parse(&id), PrincipalId::parse(&operator.0))
    else {
        return (
            StatusCode::BAD_REQUEST,
            message_html("The session or operator identity is invalid."),
        )
            .into_response();
    };
    match bastion.terminate_session(&session, &operator).await {
        Ok(()) => Redirect::to("/dashboard/sessions").into_response(),
        Err(MediationError::Session(_)) => (
            StatusCode::CONFLICT,
            message_html(
                "This session has already ended. Return to Sessions for the current list.",
            ),
        )
            .into_response(),
        Err(MediationError::SessionEndNotRecorded(why)) => {
            tracing::error!(%why, session = %id, "a session was ended without its audit record");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                message_html(&format!(
                    "The session has ended, but this is not in the audit record, because {why}."
                )),
            )
                .into_response()
        }
        Err(why) => {
            tracing::error!(%why, session = %id, "operator session termination failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                message_html(&format!(
                    "Could not end the session, because {why}. Refresh its status before retrying."
                )),
            )
                .into_response()
        }
    }
}

async fn session_transcript<C, S>(
    State(bastion): State<Arc<Bastion<C, S>>>,
    axum::Extension(operator): axum::Extension<Operator>,
    axum::Extension(audit_reader): axum::Extension<Arc<dyn ReadsAudit>>,
    Path(raw_session): Path<String>,
    Query(query): Query<PageQuery>,
) -> Response
where
    C: Clock + 'static,
    S: CredentialSource + 'static,
{
    let (Ok(before), Ok(start), Ok(end)) = (
        cursor_value(query.before),
        cursor_value(query.start),
        cursor_value(query.end),
    ) else {
        return (
            StatusCode::BAD_REQUEST,
            message_html("Invalid activity window."),
        )
            .into_response();
    };
    activity::activity(
        State(bastion),
        axum::Extension(operator),
        axum::Extension(audit_reader),
        Query(activity::ActivityQuery {
            session: raw_session,
            before,
            start,
            end,
            window: if start.is_some() {
                "30d".to_owned()
            } else {
                String::new()
            },
            source: match query.source {
                ActivitySource::Auto => "",
                ActivitySource::Current => "current",
                ActivitySource::History => "history",
            }
            .to_owned(),
            ..Default::default()
        }),
    )
    .await
}

fn current_entry(
    entry: &ssh_core::audit::Entry,
) -> Result<audit_history::Entry, serde_json::Error> {
    serde_json::from_value(serde_json::to_value(entry)?)
}

async fn retained_output<C, S>(
    State(bastion): State<Arc<Bastion<C, S>>>,
    axum::Extension(operator): axum::Extension<Operator>,
    axum::Extension(audit_reader): axum::Extension<Arc<dyn ReadsAudit>>,
    Path((raw_session, raw_run, raw_stream)): Path<(String, String, String)>,
    Query(query): Query<PageQuery>,
) -> Response
where
    C: Clock + 'static,
    S: CredentialSource,
{
    let return_to = match query
        .return_to
        .as_deref()
        .map(activity::investigation_return)
    {
        Some(Some(url)) => Some(url),
        Some(None) => return StatusCode::BAD_REQUEST.into_response(),
        None => None,
    };
    let Ok(session) = SessionId::parse(&raw_session) else {
        return (StatusCode::NOT_FOUND, message_html("That session, run, or output stream could not be identified. Open a current view to continue.")).into_response();
    };
    let Ok(run) = RunId::parse(&raw_run) else {
        return (StatusCode::NOT_FOUND, message_html("That session, run, or output stream could not be identified. Open a current view to continue.")).into_response();
    };
    let stream = match raw_stream.as_str() {
        "stdout" => "stdout",
        "stderr" => "stderr",
        _ => return (StatusCode::NOT_FOUND, message_html("That session, run, or output stream could not be identified. Open a current view to continue.")).into_response(),
    };
    if query.source == ActivitySource::Current {
        let mut page = OperationsPage::new(operator.0, format!("Command output · {stream}"));
        page.output_active = true;
        page.output_run = run.as_str().to_owned();
        page.output_back_url = return_to
            .unwrap_or_else(|| format!("/dashboard/sessions/{}?source=current", session.as_str()));
        page.source_notice = "Output held by this service. The capture limit is shown below if any output was discarded.".to_owned();
        page.verification = "Current service".to_owned();
        let output = match bastion
            .blocking(move |bastion| bastion.ledger().session_output(&session, &run))
            .await
        {
            Ok(output) => output,
            Err(why) => return state_unavailable(&why),
        };
        match output.as_deref().map(current_entry).transpose() {
            Ok(Some(entry)) => {
                page.output = entry
                    .event
                    .get(stream)
                    .and_then(|output| wire_retained_output(stream, output))
            }
            Ok(None) => {
                page.verification_ok = false;
                page.source_notice = "This output is no longer held by the service. Check Saved history for a collected copy.".to_owned();
            }
            Err(why) => {
                tracing::error!(%why, "held command output could not be read");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    message_html(&format!("Could not read the command output: {why}.")),
                )
                    .into_response();
            }
        }
        return render_operations(page);
    }
    let Ok(bounds) = transcript_bounds(query.before, query.start, query.end) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let (Some(before), Some(start), Some(end)) = (bounds.before, bounds.start, bounds.end) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let read = audit_reader
        .output(&audit_history::OutputQuery {
            start,
            end,
            session: session.clone(),
            run: run.clone(),
        })
        .await;
    let mut page = OperationsPage::new(
        operator.0,
        format!("Retained {stream} · run {}", visible(run.as_str())),
    );
    page.output_active = true;
    page.output_run = visible(run.as_str());
    page.output_back_url =
        return_to.unwrap_or_else(|| transcript_page_url(session.as_str(), before, start, end));
    match read {
        Ok(Some(entry)) => {
            page.output = entry
                .event
                .get(stream)
                .and_then(|value| wire_retained_output(stream, value));
            if page.output.is_some() {
                page.source_notice =
                    "Saved command output. Any capture limit is described below.".to_owned();
                page.verification = "Saved history".to_owned();
            } else {
                page.source_available = false;
                page.verification_ok = false;
                page.verification = "Unreadable output".to_owned();
                page.source_notice =
                    "The saved command result contains no readable output.".to_owned();
            }
        }
        Ok(None) => {
            page.verification_ok = false;
            page.verification = "Output not found".to_owned();
            page.source_notice =
                "No saved output was found for this command in the selected time range.".to_owned();
        }
        Err(why) => {
            tracing::warn!(%why, session = %session.as_str(), run = %run.as_str(), stream, "retained command output is unavailable");
            page.source_available = false;
            page.verification_ok = false;
            page.verification = "History unavailable".to_owned();
            page.source_notice = format!(
                "This output could not be read: {}. Try Current service for a copy still held by this service.",
                visible(&why.to_string())
            );
        }
    }
    render_operations(page)
}

async fn audit<C, S>(
    State(_bastion): State<Arc<Bastion<C, S>>>,
    axum::Extension(operator): axum::Extension<Operator>,
    axum::Extension(audit_reader): axum::Extension<Arc<dyn ReadsAudit>>,
    Query(query): Query<AuditQuery>,
) -> Response
where
    C: Clock + 'static,
    S: CredentialSource,
{
    let Ok(principal) = query_value(query.principal, 256) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok(session) = query_value(query.session, 32) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok(host) = query_value(query.host, 253) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok(event) = query_value(query.event, 32) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok(access_class) = choice_value(query.access_class, &["read_only", "privileged"]) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok(verdict) = choice_value(
        query.verdict,
        &[
            "permit",
            "needs_approval",
            "deny",
            "supports_intent",
            "does_not_support_intent",
            "uncertain",
        ],
    ) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok((window_label, window)) = window_value(query.window) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok(q) = query_value(query.q, 128) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok((before, start)) = page_bounds(query.before, query.start) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let filters = Filters {
        principal,
        session,
        host,
        event,
        access_class,
        verdict,
        window: window_label,
        q,
        view: String::new(),
        role: String::new(),
    };
    let read_query = audit_history::Query {
        before,
        start,
        window,
        principal: filters.principal.clone(),
        session: filters.session.clone(),
        host: filters.host.clone(),
        event: filters.event.clone(),
        access_class: filters.access_class.clone(),
        verdict: filters.verdict.clone(),
        text: filters.q.clone(),
    };
    let (entries, next_url, source_notice, source_available, verification, verification_ok) =
        match audit_reader.page(&read_query).await {
            Ok(page) => {
                let entries = page.entries.into_iter().map(audit_shown).collect();
                (
                    entries,
                    next_audit_url(&filters, page.next_before, page.window_start),
                    "Search saved events by host, session, principal, or command text.".to_owned(),
                    true,
                    "History connected".to_owned(),
                    true,
                )
            }
            Err(why) => {
                tracing::warn!(%why, "the durable audit page is unavailable");
                (
                    Vec::new(),
                    String::new(),
                    format!(
                        "Saved events could not be read: {}.",
                        visible(&why.to_string())
                    ),
                    false,
                    "History unavailable".to_owned(),
                    false,
                )
            }
        };
    let mut page = OperationsPage::new(operator.0, "Audit log");
    page.audit_active = true;
    page.audit = entries;
    page.filters = filters;
    page.verification = verification;
    page.verification_ok = verification_ok;
    page.source_notice = source_notice;
    page.source_available = source_available;
    page.next_url = next_url;
    render_operations(page)
}

async fn evaluations<C, S>(
    State(_bastion): State<Arc<Bastion<C, S>>>,
    axum::Extension(operator): axum::Extension<Operator>,
    axum::Extension(audit_reader): axum::Extension<Arc<dyn ReadsAudit>>,
    Query(query): Query<EvaluationQuery>,
) -> Response
where
    C: Clock + 'static,
    S: CredentialSource,
{
    let Ok((before, start)) = page_bounds(query.before, query.start) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok(access_class) = choice_value(query.access_class, &["read_only", "privileged"]) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok(verdict) = choice_value(
        query.verdict,
        &["supports_intent", "does_not_support_intent", "uncertain"],
    ) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let Ok((window_label, window)) = window_value(query.window) else {
        return (StatusCode::BAD_REQUEST, message_html("The filters or time range are invalid. Open a current view and choose supported values.")).into_response();
    };
    let mut filters = blank_filters();
    filters.access_class = access_class;
    filters.verdict = verdict;
    filters.window = window_label;
    let read = audit_reader
        .page(&audit_history::Query {
            before,
            start,
            window,
            event: "evaluated".to_owned(),
            access_class: filters.access_class.clone(),
            verdict: filters.verdict.clone(),
            ..audit_history::Query::default()
        })
        .await;
    let (evaluations, source_notice, source_available, next_url) = match read {
        Ok(page) => {
            let decisions: HashMap<_, _> = page
                .entries
                .iter()
                .filter(|entry| wire_event_name(&entry.event) == "decided")
                .map(|entry| {
                    (
                        entry.digest.clone(),
                        (
                            wire_command(&entry.event),
                            visible(
                                wire_string(&entry.event, "agent_intent").unwrap_or("unavailable"),
                            ),
                            visible(wire_string(&entry.event, "purpose").unwrap_or("unavailable")),
                        ),
                    )
                })
                .collect();
            let evaluations = page
                .entries
                .iter()
                .filter_map(|entry| {
                    if entry.event.is_string() {
                        return Some(EvaluationShown {
                            unreadable: Some(audit_shown(entry.clone())),
                            ..Default::default()
                        });
                    }
                    if wire_event_name(&entry.event) != "evaluated" {
                        return None;
                    }
                    let artifact = entry.event.get("artifact")?;
                    let decision_digest = wire_string(artifact, "decision_digest")?.to_owned();
                    let context = decisions.get(&decision_digest);
                    let recorded_command = wire_argv(&entry.event);
                    Some(EvaluationShown {
                        unreadable: None,
                        id: visible(
                            wire_string(artifact, "evaluation_id").unwrap_or("unavailable"),
                        ),
                        recorded_at: source_time(entry.source_nanos),
                        verdict: wire_string(artifact, "verdict")
                            .unwrap_or("unavailable")
                            .replace('_', " "),
                        confidence: artifact
                            .get("confidence")
                            .and_then(serde_json::Value::as_u64)
                            .and_then(|value| u8::try_from(value).ok())
                            .unwrap_or_default(),
                        evaluator: visible(
                            wire_string(artifact, "evaluator").unwrap_or("unavailable"),
                        ),
                        model: visible(wire_string(artifact, "model").unwrap_or("unavailable")),
                        prompt_version: visible(
                            wire_string(artifact, "prompt_version").unwrap_or("unavailable"),
                        ),
                        rationale: visible(
                            wire_string(artifact, "rationale").unwrap_or("unavailable"),
                        ),
                        side_effects: artifact
                            .get("side_effects")
                            .and_then(serde_json::Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(serde_json::Value::as_str)
                            .map(visible)
                            .collect(),
                        decision_digest,
                        access_class: visible(
                            wire_string(&entry.event, "access_class").unwrap_or("unavailable"),
                        ),
                        principal: visible(&entry.principal),
                        session: visible(&entry.session),
                        command: if recorded_command.is_empty() {
                            context.map_or_else(Vec::new, |item| item.0.clone())
                        } else {
                            recorded_command
                        },
                        agent_intent: wire_string(&entry.event, "agent_intent")
                            .map(visible)
                            .or_else(|| context.map(|item| item.1.clone()))
                            .unwrap_or_else(|| "unavailable".to_owned()),
                        purpose: wire_string(&entry.event, "purpose")
                            .map(visible)
                            .or_else(|| context.map(|item| item.2.clone()))
                            .unwrap_or_else(|| "unavailable".to_owned()),
                        session_url: session_history_url(&entry.session),
                    })
                })
                .collect();
            let next_url = next_evaluations_url(&filters, page.next_before, page.window_start);
            (
                evaluations,
                "External assessments of commands. These assessments do not approve execution."
                    .to_owned(),
                true,
                next_url,
            )
        }
        Err(why) => {
            tracing::warn!(%why, "the durable evaluation page is unavailable");
            (
                Vec::new(),
                format!(
                    "Saved assessments could not be read: {}.",
                    visible(&why.to_string())
                ),
                false,
                String::new(),
            )
        }
    };
    let mut page = OperationsPage::new(operator.0, "Evaluations");
    page.evaluations_active = true;
    page.evaluations = evaluations;
    page.filters = filters;
    page.source_notice = source_notice;
    page.source_available = source_available;
    page.next_url = next_url;
    render_operations(page)
}

async fn answer<C, S>(
    State(bastion): State<Arc<Bastion<C, S>>>,
    axum::Extension(operator): axum::Extension<Operator>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Decision>,
) -> Response
where
    C: Clock + 'static,
    S: CredentialSource,
{
    // Only a submission from this page is a decision; see FETCH_SITE_HEADER
    // for why anything else may be another site borrowing the operator's
    // browser.
    if single_header(&headers, FETCH_SITE_HEADER) != Some("same-origin") {
        return (
            StatusCode::FORBIDDEN,
            message_html("Decisions are made from the approvals page, not from another site."),
        )
            .into_response();
    }
    let id = match ssh_core::approval::RequestId::parse(&id) {
        Ok(id) => id,
        Err(_) => return (StatusCode::NOT_FOUND, message_html("No such request.")).into_response(),
    };

    let agreed = match form.decision.as_str() {
        "approve" => true,
        "refuse" => false,

        "approve-session" => {
            // The command in front of the operator is approved by them
            // directly; their standing agreement then answers for the rest of
            // the session, for as long as they chose - never longer than the
            // session itself can last.
            let Ok(for_millis) = standing_duration(form.duration.as_deref()) else {
                return (
                    StatusCode::BAD_REQUEST,
                    message_html("That is not a duration."),
                )
                    .into_response();
            };
            let request = id.clone();
            let who = operator.0.clone();
            let result = bastion
                .blocking(move |bastion| bastion.approve_session(&request, who, for_millis))
                .await
                .and_then(|result| result);
            return match result {
                Ok(agreement) => {
                    tracing::info!(
                        operator = operator.0,
                        request = id.as_str(),
                        agreement = agreement.as_str(),
                        "a request was approved with a standing agreement for its session"
                    );
                    Redirect::to(&format!(
                        "{DASHBOARD_PATH}/approvals?request={}",
                        id.as_str()
                    ))
                    .into_response()
                }
                Err(why) => decision_failure(&id, true, &why),
            };
        }
        // No recognised button. Nothing is a safe default here: agreeing by
        // accident runs a command a policy flagged, and refusing by accident
        // discards a decision the operator did not make.
        _ => return (StatusCode::BAD_REQUEST, message_html("Approve or refuse.")).into_response(),
    };

    // The operator's name goes into the record with the decision, which is the
    // point of requiring one.
    let by = Approver::Human {
        who: operator.0.clone(),
    };
    let request = id.clone();
    match bastion
        .blocking(move |bastion| bastion.decide(&request, by, agreed))
        .await
        .and_then(|result| result)
    {
        Ok(()) => {
            tracing::info!(
                operator = operator.0,
                request = id.as_str(),
                agreed,
                "a request was answered"
            );
            // Answered with a redirect rather than a rendered page, so a
            // reloaded browser re-reads the queue instead of re-submitting the
            // decision.
            Redirect::to(&format!(
                "{DASHBOARD_PATH}/approvals?request={}",
                id.as_str()
            ))
            .into_response()
        }
        Err(why) => decision_failure(&id, agreed, &why),
    }
}

/// How long a standing agreement should answer for, from the form's words.
///
/// The page's vocabulary, exactly: three short choices and an explicit
/// remaining-session choice. A value the page never offers did not come from an operator
/// reading it, so it is refused rather than interpreted.
fn standing_duration(duration: Option<&str>) -> Result<Option<u64>, NotADuration> {
    match duration {
        None | Some("session") => Ok(None),
        Some("15") => Ok(Some(900_000)),
        Some("30") => Ok(Some(1_800_000)),
        Some("60") => Ok(Some(3_600_000)),
        Some(_) => Err(NotADuration),
    }
}

/// The form named a duration the page never offers.
struct NotADuration;

/// Withdraws one standing agreement.
///
/// Guarded like a decision - same origin, named operator - because it changes
/// what the service will do with held commands, even though it grants nothing:
/// after it, they wait for a person again.
async fn revoke<C, S>(
    State(bastion): State<Arc<Bastion<C, S>>>,
    axum::Extension(operator): axum::Extension<Operator>,
    Path(agreement): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Decision>,
) -> Response
where
    C: Clock + 'static,
    S: CredentialSource,
{
    if single_header(&headers, FETCH_SITE_HEADER) != Some("same-origin") {
        return (
            StatusCode::FORBIDDEN,
            message_html("Decisions are made from the approvals page, not from another site."),
        )
            .into_response();
    }
    if form.decision != "revoke" {
        return (StatusCode::BAD_REQUEST, message_html("Revoke or leave it.")).into_response();
    }
    let Ok(agreement) = AgreementId::parse(&agreement) else {
        return (
            StatusCode::NOT_FOUND,
            message_html("No such standing agreement."),
        )
            .into_response();
    };
    let requested = agreement.clone();
    let who = operator.0.clone();
    let revoked = match bastion
        .blocking(move |bastion| bastion.revoke_standing(&requested, who))
        .await
    {
        Ok(Ok(revoked)) => revoked,
        Ok(Err(MediationError::Approval(ssh_core::approval::ApprovalError::Unattributed))) => {
            return StatusCode::BAD_REQUEST.into_response();
        }
        Ok(Err(error)) => {
            tracing::error!(%error, "session approval revoked but its outcome could not be recorded");
            return (StatusCode::INTERNAL_SERVER_ERROR, message_html(&format!("Session approval revoked, and it remains revoked. Its history could not be recorded, because {error}."))).into_response();
        }
        Err(why) => return state_unavailable(&why),
    };
    if revoked {
        tracing::info!(
            operator = operator.0,
            agreement = agreement.as_str(),
            "a standing agreement was withdrawn"
        );
        Redirect::to(&format!("{DASHBOARD_PATH}/approvals")).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            message_html("No such standing agreement."),
        )
            .into_response()
    }
}

/// Reports a failed decision as what actually happened.
///
/// Most failures mean the request was never acted on - it lapsed, was already
/// answered, or named nothing - and the queue is simply behind, which a
/// conflict says. A refused *record* is different. An approval was taken back
/// and has to be given again, while a refusal stands with no record naming who
/// made it. Reporting either as "no longer waiting" would hide that.
fn decision_failure(
    id: &ssh_core::approval::RequestId,
    agreed: bool,
    why: &MediationError,
) -> Response {
    if let MediationError::SessionApprovalNotActivated(error) = why {
        tracing::error!(%error, request=id.as_str(), "one-time approval recorded but session approval not activated");
        return (StatusCode::INTERNAL_SERVER_ERROR, message_html(&format!("This request was approved and its answer was recorded. The session approval was not activated, because {error}. Any previous session approval was not changed by this attempt. Inspect the request and current session activity before trying another action."))).into_response();
    }
    if let MediationError::Audit(why) = why {
        let told = if agreed {
            format!(
                "Your approval was not applied, because {why}. Nothing can run on it. \
                 You can answer the request again until it expires."
            )
        } else {
            format!("Your refusal stands, but it is not in the audit record, because {why}.")
        };
        return (StatusCode::INTERNAL_SERVER_ERROR, message_html(&told)).into_response();
    }
    tracing::warn!(%why, request = id.as_str(), "a request could not be answered");
    let told = match why {
        MediationError::Approval(late @ ssh_core::approval::ApprovalError::Undecided { .. }) => {
            format!("That request is no longer waiting: {late}.")
        }
        _ => format!("That request could not be answered: {why}."),
    };
    (StatusCode::CONFLICT, message_html(&told)).into_response()
}

#[cfg(test)]
#[path = "dashboard_demo.rs"]
mod demo;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;

    #[tokio::test]
    async fn embedded_assets_include_font_licenses_and_reject_unknown_names() {
        for (name, mime) in [
            ("brand.svg", "image/svg+xml"),
            ("icons.svg", "image/svg+xml"),
            ("activity.js", "text/javascript; charset=utf-8"),
            ("investigations.js", "text/javascript; charset=utf-8"),
            ("Manrope.ttf", "font/ttf"),
            ("IBMPlexMono-Regular.ttf", "font/ttf"),
            ("OFL-Manrope.txt", "text/plain; charset=utf-8"),
            ("OFL-IBMPlexMono.txt", "text/plain; charset=utf-8"),
        ] {
            let response = routes(operations_bastion())
                .oneshot(
                    HttpRequest::builder()
                        .uri(format!("/assets/{name}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], mime);
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                if name.ends_with(".js") {
                    "no-store"
                } else {
                    "private, max-age=3600"
                }
            );
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            assert!(!body.is_empty());
            if name.starts_with("OFL-") {
                assert!(
                    String::from_utf8(body.to_vec())
                        .unwrap()
                        .contains("SIL OPEN FONT LICENSE")
                );
            }
        }
        assert_eq!(
            brand_asset(Path("Cargo.toml".to_owned())).await.status(),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn feedback_escapes_text_and_links_to_the_current_queue() {
        let html = message_html("<script>alert(1)</script>").0;
        assert!(!html.contains("<script>"));
        assert!(html.contains("&#60;script&#62;") || html.contains("&lt;script&gt;"));
        assert!(html.contains("href=\"/dashboard/approvals\""));
        assert!(html.contains("Skip to content"));
    }

    /// Development fixture export, separate from live product screenshots.
    #[tokio::test]
    #[ignore = "writes synthetic pages for manual browser review; see docs/branding/verification.md"]
    async fn export_visual_review_fixtures() {
        let directory =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/branding-fixtures");
        std::fs::create_dir_all(&directory).unwrap();
        let assets = directory.join("dashboard/assets");
        std::fs::create_dir_all(&assets).unwrap();
        for name in [
            "brand.svg",
            "icons.svg",
            "Manrope.ttf",
            "IBMPlexMono-Regular.ttf",
            "OFL-Manrope.txt",
            "OFL-IBMPlexMono.txt",
            "activity.js",
            "investigations.js",
        ] {
            let response = brand_asset(Path(name.to_owned())).await;
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            std::fs::write(assets.join(name), body).unwrap();
        }
        let reader: Arc<dyn ReadsAudit> = Arc::new(SessionJourneyPage);
        for (name, path, reader) in [
            (
                "audit",
                "/audit",
                Arc::new(DurablePage) as Arc<dyn ReadsAudit>,
            ),
            (
                "evaluations",
                "/evaluations?window=7d&access_class=read_only&verdict=supports_intent",
                Arc::new(EvaluationPage) as Arc<dyn ReadsAudit>,
            ),
            (
                "transcript",
                "/sessions/0123456789abcdef0123456789abcdef",
                Arc::clone(&reader),
            ),
            (
                "output",
                "/sessions/0123456789abcdef0123456789abcdef/runs/0123456789abcdef-0123456789abcdef0123456789abcdef/stdout?before=1800000000000000000&start=1600000000000000000&end=1800000000000000000",
                reader,
            ),
            (
                "empty-sessions",
                "/sessions",
                Arc::new(audit_history::Unavailable) as Arc<dyn ReadsAudit>,
            ),
            (
                "current-activity",
                "/activity?source=current",
                Arc::new(audit_history::Unavailable) as Arc<dyn ReadsAudit>,
            ),
        ] {
            let response = routes_with_audit(operations_bastion(), reader)
                .layer(axum::Extension(Operator("visual-review".to_owned())))
                .oneshot(
                    HttpRequest::builder()
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            std::fs::write(directory.join(format!("{name}.html")), body).unwrap();
        }
        let long_argument = "a".repeat(1024);
        std::fs::write(
            directory.join("long-command.html"),
            page(vec![
                asked(&["printf", &long_argument]),
                asked(&["journalctl", "--rotate"]),
            ]),
        )
        .unwrap();
        std::fs::write(
            directory.join("conflict.html"),
            message_html("That request is no longer waiting.").0,
        )
        .unwrap();
    }
    use ssh_core::approval::{Approvals, Standing, Windows};
    use ssh_core::audit::Ledger;
    use ssh_core::clock::TestClock;
    use ssh_core::command::Command;
    use ssh_core::policy::Engine;
    use ssh_core::session::{Lifetime, Purpose, SessionStore};
    use ssh_core::{HostId, PrincipalId, RoleId};
    use tower::ServiceExt as _;

    const PROXY_BEARER: &str = "89abcdef0123456789abcdef01234567";

    /// Builds a request that is waiting, without standing up a whole bastion:
    /// what the page renders is an `Asked`, and that is what this produces.
    fn asked(argv: &[&str]) -> Asked {
        asked_for(argv, "find out why resolution is failing")
    }

    fn asked_for(argv: &[&str], purpose: &str) -> Asked {
        asked_for_account(argv, purpose, AccessClass::Privileged)
    }

    fn asked_for_account(argv: &[&str], purpose: &str, access_class: AccessClass) -> Asked {
        let clock = Arc::new(TestClock::at(1_000));
        let sessions = SessionStore::new(
            Arc::clone(&clock),
            Lifetime {
                idle: 60_000,
                max: 600_000,
                grace: 60_000,
            },
            4,
        );
        let session = sessions
            .open(
                PrincipalId::parse("agent-clawde").unwrap(),
                HostId::parse("dns1").unwrap(),
                RoleId::parse("readonly").unwrap(),
                Purpose::parse(purpose).unwrap(),
                access_class,
            )
            .unwrap();
        let approvals = Approvals::new(
            Arc::clone(&clock),
            Windows {
                decide_within: 300_000,
                redeem_within: 60_000,
            },
            4,
        );
        let command = Command::new(argv.iter().map(|a| (*a).to_owned()).collect()).unwrap();
        let decision = Engine::new(ssh_core::policy::ReviewMode::Privileged)
            .decide(&session, (command).clone());
        let held = Ledger::new(Arc::clone(&clock))
            .record_intent(
                decision,
                ssh_core::command::CommandIntent::parse("exercise the dashboard").unwrap(),
            )
            .unwrap();
        match approvals.ask(&held).unwrap() {
            Standing::Waiting(asked) => asked.into_asked(),
            other => panic!("expected a waiting request, got {other:?}"),
        }
    }

    fn page(waiting: Vec<Asked>) -> String {
        ApprovalsPage {
            operator: "chris".to_owned(),
            action: format!("{DASHBOARD_PATH}/approvals"),
            waiting: waiting.into_iter().map(Pending::from).collect(),
            standing: Vec::new(),
            tab: String::new(),
            sort: String::new(),
            history: Vec::new(),
            outcome: String::new(),
            reviewed_url: String::new(),
        }
        .render()
        .unwrap()
    }

    /// The approval page explains the configured account review requirement.
    #[test]
    fn the_page_says_why_the_account_requires_review() {
        let waiting = asked_for_account(
            &["tar", "-cf", "/tmp/x", "/etc"],
            "archive a directory",
            AccessClass::Privileged,
        );
        let rendered = page(vec![waiting]);
        assert!(
            rendered.contains("This account requires human approval."),
            "the page does not explain the review requirement: {rendered}"
        );
    }

    /// A decision made from a command alone is not a decision. Everything that
    /// changes what the same command means has to be on the page.
    #[test]
    fn the_page_shows_what_a_decision_needs() {
        let waiting = asked(&["systemctl", "restart", "unbound"]);
        // Show the account class recorded with the request.
        let access_class = access_class_name(waiting.access_class).to_owned();
        // The card carries the request's identifier, so the fragment link in
        // notes and in the agent's held answer lands the reader on it.
        let anchor = format!(r#"id="{}""#, waiting.id.as_str());
        let session = waiting.session.as_str().to_owned();
        let rendered = page(vec![waiting]);
        assert!(
            rendered.contains(&anchor),
            "the card cannot be landed on by fragment: {anchor}"
        );
        for needed in [
            "agent-clawde",
            session.as_str(),
            "dns1",
            "readonly",
            "find out why resolution is failing",
            access_class.as_str(),
            "systemctl",
            "restart",
            "unbound",
            "Session purpose",
            "Agent-supplied intent:",
            "exercise the dashboard",
        ] {
            assert!(rendered.contains(needed), "the page omits {needed}");
        }
    }

    /// Identity is required decision context, including at the largest valid
    /// unbroken identifier size on a narrow screen.
    #[test]
    fn identity_context_can_wrap_inside_the_card_header() {
        let rendered = page(vec![asked(&["systemctl", "restart", "unbound"])]);
        assert!(rendered.contains(".request-head > div { min-width:0; }"));
        assert!(rendered.contains(
            ".request-head h3 { margin:0 0 .3rem; font-size:1rem; overflow-wrap:anywhere; }"
        ));
    }

    /// The command is written by the agent whose request this is, so it is the
    /// one thing on the page an attacker controls. Rendering it unescaped would
    /// let a held command run script in the approver's browser - on the page
    /// whose whole purpose is deciding whether to trust that agent.
    #[test]
    fn an_argument_cannot_become_markup() {
        // The hostile words are command operands:
        // only a classified command can be held, and operands are the part an
        // agent writes freely.
        let rendered = page(vec![asked(&[
            "systemctl",
            "restart",
            "<script>alert('x')</script>",
            "\" onmouseover=\"alert(1)",
        ])]);
        assert!(
            !rendered.contains("<script>alert"),
            "an argument was rendered as markup"
        );
        assert!(
            rendered.contains("&#60;script&#62;") || rendered.contains("&lt;script&gt;"),
            "the argument was not rendered at all: {rendered}"
        );
    }

    #[test]
    fn an_empty_queue_says_so_rather_than_rendering_nothing() {
        let rendered = page(Vec::new());
        assert!(rendered.contains("Nothing is waiting for a decision."));
    }

    /// HTML escaping stops markup, not deception: a bidirectional control
    /// reorders what the eye reads and a zero-width character hides content,
    /// so either could make the page display something other than what would
    /// run. Nothing invisible or reordering may reach the rendered page from
    /// agent-written text - the command or the purpose - only its written-out
    /// escape may.
    #[test]
    fn an_invisible_character_cannot_survive_into_the_page() {
        let mut request = asked_for(
            &["systemctl", "restart", "evil\u{202e}txt.\u{200b}sh"],
            "looks\u{2066}fine",
        );
        request.agent_intent =
            ssh_core::command::CommandIntent::parse("do what looks\u{2067}safe").unwrap();
        request.principal = PrincipalId::parse("agent\u{200b}clawde").unwrap();
        let rendered = page(vec![request]);
        for raw in ['\u{202e}', '\u{200b}', '\u{2066}', '\u{2067}'] {
            assert!(
                !rendered.contains(raw),
                "U+{:04X} reached the page unescaped",
                u32::from(raw)
            );
        }
        assert!(rendered.contains("evil\\u{202e}txt.\\u{200b}sh"));
        assert!(rendered.contains("looks\\u{2066}fine"));
        assert!(rendered.contains("looks\\u{2067}safe"));
        assert!(rendered.contains("agent\\u{200b}clawde"));
    }

    #[test]
    fn readable_text_displays_as_written_and_hidden_characters_as_codes() {
        let readable = "café cafe\u{301} हिन्दी 日本 😀 ├──┤ C:\\dir ^\\d+\\.log$\tend";
        assert_eq!(visible(readable), readable);
        for hidden in [
            '\0',
            '\r',
            '\u{1b}',
            '\u{a0}',
            '\u{ad}',
            '\u{200b}',
            '\u{200d}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0041}',
        ] {
            assert_eq!(
                visible(&format!("a{hidden}b")),
                format!("a\\u{{{:x}}}b", u32::from(hidden))
            );
        }
        assert_eq!(visible("a\nb"), "a\\u{a}b");
        assert_eq!(visible_output("a\nb"), "a\nb");
    }

    /// The escape alphabet must be its own: an argument that *spells* an
    /// escape may not render identically to the character it spells, or the
    /// agent could dress a hidden character as a harmless-looking escape and
    /// vice versa.
    #[test]
    fn text_that_spells_an_escape_is_not_the_character_it_spells() {
        let spelled = page(vec![asked(&["systemctl", "restart", "a\\u{202e}b"])]);
        let real = page(vec![asked(&["systemctl", "restart", "a\u{202e}b"])]);
        assert_ne!(spelled, real);
        // A backslash that would start a code renders as one.
        assert!(spelled.contains("a\\u{5c}u{202e}b"));
        assert!(real.contains("a\\u{202e}b"));
    }

    /// An argument may contain a newline, so argument boundaries must come
    /// from page structure rather than from line breaks: an operator shown
    /// `a\nb` as two lines would approve two arguments that are really one.
    /// One list item per argument is the contract; content can never add an
    /// item.
    #[test]
    fn an_embedded_newline_cannot_pose_as_an_argument_boundary() {
        let one_argument = page(vec![asked(&["systemctl", "restart", "a\nb"])]);
        let two_arguments = page(vec![asked(&["systemctl", "restart", "a", "b"])]);
        assert_ne!(one_argument, two_arguments);
        assert_eq!(one_argument.matches("<li>").count(), 3);
        assert!(one_argument.contains("<li>a\nb</li>"));
        assert!(page(vec![asked(&["cat", "a\n"])]).contains("<li>a\\u{a}</li>"));
        assert!(activity::preview(&["a\nb".to_owned()], "execute").contains("a\\u{a}b"));
        assert_eq!(two_arguments.matches("<li>").count(), 4);
    }

    /// One decision can cover the session, so the control has to be on the
    /// page - beside the per-command buttons, with the duration choices, and
    /// never pre-selected to anything shorter than the session default.
    #[test]
    fn the_page_offers_a_session_wide_approval() {
        let rendered = page(vec![asked(&["systemctl", "restart", "unbound"])]);
        assert!(rendered.contains(r#"value="approve-session""#));
        assert!(!rendered.contains(r#"value="approve-matching""#));
        assert!(rendered.contains(r#"value="session" selected"#));
        for minutes in ["15", "30", "60"] {
            assert!(
                rendered.contains(&format!(r#"value="{minutes}""#)),
                "the {minutes}-minute choice is missing"
            );
        }
    }

    #[test]
    fn every_pending_request_exposes_its_decision_controls_without_disclosure() {
        let rendered = page(vec![
            asked(&["systemctl", "status", "unbound"]),
            asked(&["journalctl", "--rotate"]),
        ]);
        let requests = rendered
            .split(r#"<details class="review-request""#)
            .skip(1)
            .collect::<Vec<_>>();
        assert_eq!(requests.len(), 2);
        for request in requests {
            let (attributes, _) = request.split_once('>').unwrap();
            assert!(
                attributes
                    .split_ascii_whitespace()
                    .any(|attribute| attribute == "open")
            );
            let (_, form) = request.split_once(r#"<form class="actions""#).unwrap();
            let (controls, _) = form.split_once("</form>").unwrap();
            for decision in ["approve", "refuse", "approve-session"] {
                assert!(controls.contains(&format!(r#"value="{decision}""#)));
            }
            assert!(controls.contains(r#"value="session" selected"#));
            assert!(!request.contains(r#"<details class="session-approval""#));
        }
    }

    #[test]
    fn command_family_approval_is_not_offered() {
        let rendered = page(vec![asked(&["journalctl", "--rotate"])]);
        assert!(!rendered.contains(r#"value="approve-matching""#));
        assert!(!rendered.contains("Matching coverage:"));
        assert!(rendered.contains(r#"value="approve-session""#));
    }

    #[test]
    fn file_inspection_details_keep_the_request_identity() {
        let mut request = asked(&["file.stat", "/srv/report"]);
        request.operation = ssh_core::action::ActionKind::Stat;
        let id = request.id.as_str().to_owned();
        let rendered = page(vec![request]);
        assert!(rendered.contains(&format!(r#"<details id="representation-{id}">"#)));
    }

    /// A standing agreement is visible and withdrawable where decisions are
    /// made, and the grantor's name passes the same visibility rules as any
    /// other text shown to an operator.
    #[test]
    fn standing_agreements_are_shown_and_withdrawable() {
        let rendered = ApprovalsPage {
            operator: "chris".to_owned(),
            action: format!("{DASHBOARD_PATH}/approvals"),
            waiting: Vec::new(),
            standing: vec![StandingShown {
                id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                session: "0123456789abcdef0123456789abcdef".to_owned(),
                who: visible("chris\u{202e}"),
                remaining: "3 h 59 min".to_owned(),
                coverage: "Session-wide".to_owned(),
                detail: "Operations requiring review in this session".to_owned(),
                context: String::new(),
                work: supervision::WorkShown::default(),
                uses: 0,
                last_use: String::new(),
                expiring: false,
            }],
            tab: "standing".to_owned(),
            sort: String::new(),
            history: Vec::new(),
            outcome: String::new(),
            reviewed_url: String::new(),
        }
        .render()
        .unwrap();
        assert!(rendered.contains("Session approvals"));
        assert!(rendered.contains("0123456789abcdef0123456789abcdef"));
        assert!(rendered.contains("3 h 59 min"));
        assert!(rendered.contains(r#"value="revoke""#));
        assert!(rendered.contains(r#"<details id="revoke-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">"#));
        assert!(
            rendered.contains("/approvals/standing/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            "the withdrawal form does not name the agreement"
        );
        assert!(!rendered.contains('\u{202e}'));
    }

    /// The duration control's vocabulary is closed: the session default, a
    /// shorter number of minutes, and nothing else.
    #[test]
    fn a_duration_the_page_never_offers_is_refused() {
        assert!(matches!(standing_duration(None), Ok(None)));
        assert!(matches!(standing_duration(Some("session")), Ok(None)));
        assert!(matches!(standing_duration(Some("30")), Ok(Some(1_800_000))));
        for bad in ["0", "17", "45", "240", "-5", "an hour", ""] {
            assert!(
                standing_duration(Some(bad)).is_err(),
                "{bad:?} was accepted as a duration"
            );
        }
    }

    fn proxy() -> Proxy {
        Proxy::new(Arc::new(
            SharedBearer::new(PROXY_BEARER.to_owned(), None).unwrap(),
        ))
    }

    /// Just enough of an app to exercise admission: the layer, and a route that
    /// reports who got through it.
    fn guarded() -> Router {
        guarded_by(proxy())
    }

    fn guarded_by(proxy: Proxy) -> Router {
        Router::new()
            .route(
                "/approvals",
                get(
                    |axum::Extension(operator): axum::Extension<Operator>| async move {
                        operator.name().to_owned()
                    },
                ),
            )
            .layer(axum::middleware::from_fn_with_state(
                proxy,
                require_operator,
            ))
    }

    #[tokio::test]
    async fn standalone_approval_requires_its_own_password_and_fixed_operator() {
        let app = guarded_by(Proxy::standalone(
            Arc::new(SharedBearer::new(PROXY_BEARER.to_owned(), None).unwrap()),
            "owner".to_owned(),
        ));
        let credential =
            base64::engine::general_purpose::STANDARD.encode(format!("owner:{PROXY_BEARER}"));
        let response = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/approvals")
                    .header(header::AUTHORIZATION, format!("Basic {credential}"))
                    .header(OPERATOR_HEADER, "someone-else")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"owner");

        for authorization in [
            "Basic malformed!".to_owned(),
            format!("Bearer {PROXY_BEARER}"),
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("owner:wrong")
            ),
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("other:{PROXY_BEARER}"))
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri("/approvals")
                        .header(header::AUTHORIZATION, authorization)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
        }
    }

    /// An answer whose record failed is not the harmless "queue is behind"
    /// conflict every other failure amounts to: an approval has to be given
    /// again and a refusal stands, and the operator is told which.
    #[tokio::test]
    async fn an_unrecorded_answer_says_what_became_of_it() {
        let id = ssh_core::approval::RequestId::parse("0123456789abcdef0123456789abcdef").unwrap();
        let unrecorded = MediationError::Audit(ssh_core::audit::AuditError::NotRecorded {
            reason: "disk full".to_owned(),
        });
        let not_activated =
            MediationError::SessionApprovalNotActivated(Box::new(unrecorded.clone()));
        for (agreed, why, told) in [
            (true, &unrecorded, "You can answer the request again"),
            (false, &unrecorded, "Your refusal stands"),
            (
                true,
                &not_activated,
                "The session approval was not activated",
            ),
        ] {
            let response = decision_failure(&id, agreed, why);
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let body = axum::body::to_bytes(response.into_body(), 64 << 10)
                .await
                .unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(body.contains(told) && body.contains("disk full"), "{body}");
        }
        let never_acted_on = MediationError::Approval(ssh_core::approval::ApprovalError::Unknown);
        assert_eq!(
            decision_failure(&id, true, &never_acted_on).status(),
            StatusCode::CONFLICT
        );
    }

    /// The same-origin submission guard is judged from inside the page's own
    /// origin, so a framed copy of the real page would pass it; the page must
    /// therefore refuse framing outright, in both spellings browsers read.
    #[tokio::test]
    async fn the_page_cannot_be_framed() {
        let response = guarded()
            .oneshot(
                HttpRequest::builder()
                    .uri("/approvals")
                    .header("authorization", "Bearer 89abcdef0123456789abcdef01234567")
                    .header(OPERATOR_HEADER, "chris")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("frame-ancestors 'none'")
        );
        assert_eq!(
            response
                .headers()
                .get(header::X_FRAME_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
    }

    async fn admit(headers: Vec<(&'static str, &'static str)>) -> (StatusCode, String) {
        let mut builder = HttpRequest::builder().uri("/approvals");
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let response = guarded()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// A request identifier arrives from a form submission, so the surface has
    /// to be sure about what it does with one it cannot act on. None of these
    /// may be mistaken for agreement.
    #[tokio::test]
    async fn a_decision_that_cannot_be_acted_on_is_not_taken_as_agreement() {
        let bastion = Arc::new(Bastion::new(
            Arc::new(TestClock::at(1_000)),
            ssh_core::registry::Registry::from_json("{}").unwrap(),
            ssh_core::policy::Engine::new(ssh_core::policy::ReviewMode::Privileged),
            NoCredentials,
            crate::settings::bounds(),
        ));
        let known_shape = "0123456789abcdef0123456789abcdef";

        for (what, id, form, expected) in [
            (
                "an identifier of the wrong shape",
                "not-an-identifier",
                "decision=approve",
                StatusCode::NOT_FOUND,
            ),
            (
                "a request that is not waiting",
                known_shape,
                "decision=approve",
                StatusCode::CONFLICT,
            ),
            (
                "neither button",
                known_shape,
                "decision=maybe",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let app =
                routes(Arc::clone(&bastion)).layer(axum::Extension(Operator("chris".to_owned())));
            let response = app
                .oneshot(
                    HttpRequest::builder()
                        .method("POST")
                        .uri(format!("/approvals/{id}"))
                        .header("content-type", "application/x-www-form-urlencoded")
                        .header(FETCH_SITE_HEADER, "same-origin")
                        .body(Body::from(form))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{what}");
        }
    }

    /// The proxy authenticates the operator, not the page: any site open in a
    /// signed-in browser can auto-submit this form, and the agent knows its
    /// request identifier. Only the browser's own statement that the
    /// submission came from this origin is accepted; see FETCH_SITE_HEADER.
    #[tokio::test]
    async fn a_submission_not_made_from_this_page_is_refused() {
        let bastion = Arc::new(Bastion::new(
            Arc::new(TestClock::at(1_000)),
            ssh_core::registry::Registry::from_json("{}").unwrap(),
            ssh_core::policy::Engine::new(ssh_core::policy::ReviewMode::Privileged),
            NoCredentials,
            crate::settings::bounds(),
        ));

        for (what, sites) in [
            ("another site's form", vec!["cross-site"]),
            ("a browser too old to say", vec![]),
            (
                "an ambiguous repeated header",
                vec!["same-origin", "same-origin"],
            ),
        ] {
            let app =
                routes(Arc::clone(&bastion)).layer(axum::Extension(Operator("chris".to_owned())));
            let mut builder = HttpRequest::builder()
                .method("POST")
                .uri("/approvals/0123456789abcdef0123456789abcdef")
                .header("content-type", "application/x-www-form-urlencoded");
            for site in sites {
                builder = builder.header(FETCH_SITE_HEADER, site);
            }
            let response = app
                .oneshot(builder.body(Body::from("decision=approve")).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "admitted {what}");
        }
    }

    fn operations_bastion() -> Arc<Bastion<TestClock, NoCredentials>> {
        operations_bastion_with_registry("{}")
    }

    fn operations_bastion_with_registry(registry: &str) -> Arc<Bastion<TestClock, NoCredentials>> {
        Arc::new(Bastion::new(
            Arc::new(TestClock::at(1_000)),
            ssh_core::registry::Registry::from_json(registry).unwrap(),
            ssh_core::policy::Engine::new(ssh_core::policy::ReviewMode::Privileged),
            NoCredentials,
            crate::settings::bounds(),
        ))
    }

    #[tokio::test]
    async fn inventory_lists_configured_boundaries_without_promising_permission() {
        let bastion = operations_bastion_with_registry(
            r#"{
              "dns1": {
                "address": "dns1.internal:22",
                "host_key": "SHA256:AAAA1111",
                "roles": {
                  "readonly": {"user": "mcp-ro", "access_class": "read_only", "credential": "mcp-ssh/dns1/readonly"},
                  "operator": {"user": "mcp-op", "access_class": "privileged", "credential": "mcp-ssh/dns1/operator"}
                }
              }
            }"#,
        );
        let response = routes(bastion)
            .layer(axum::Extension(Operator("chris".to_owned())))
            .oneshot(
                HttpRequest::builder()
                    .uri("/inventory")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("dns1"));
        assert!(body.contains("readonly"));
        assert!(body.contains("operator"));
        assert!(body.contains("Account permissions are configured on the target"));
        assert!(body.contains("/dashboard/sessions?host=dns1"));
        assert!(body.contains("/dashboard/activity?host=dns1"));
        assert!(!body.contains("mcp-ssh/dns1/readonly"));
    }

    struct DurablePage;

    fn no_transcript<'a>() -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<audit_history::TranscriptPage, audit_history::ReadError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async { Err(audit_history::ReadError::NotConfigured) })
    }

    impl ReadsAudit for DurablePage {
        fn page<'a>(
            &'a self,
            _query: &'a audit_history::Query,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<audit_history::Page, audit_history::ReadError>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async {
                Ok(audit_history::Page {
                    entries: vec![audit_history::Entry {
                        source_nanos: 1_800_000_000_123_000_000,
                        sequence: 7,
                        at: 500,
                        session: "session-1".to_owned(),
                        principal: "agent-clawde".to_owned(),
                        host: "dns1".to_owned(),
                        role: "readonly".to_owned(),
                        event: serde_json::json!({
                            "event": "decided", "operation": "execute",
                            "argv": ["systemctl", "status", "unbound"],
                            "agent_intent": "inspect dns health",
                            "access_class": "read_only",
                            "verdict": "permit"
                        }),
                        previous: "b".repeat(64),
                        digest: "a".repeat(64),
                    }],
                    next_before: Some(1_799_999_999_999_999_999),
                    window_start: 1_700_000_000_000_000_000,
                })
            })
        }

        fn transcript<'a>(
            &'a self,
            _query: &'a audit_history::TranscriptQuery,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<audit_history::TranscriptPage, audit_history::ReadError>,
                    > + Send
                    + 'a,
            >,
        > {
            no_transcript()
        }
    }

    #[tokio::test]
    async fn durable_audit_rows_link_to_session_history_and_the_older_page() {
        let response = routes_with_audit(operations_bastion(), Arc::new(DurablePage))
            .layer(axum::Extension(Operator("chris".to_owned())))
            .oneshot(
                HttpRequest::builder()
                    .uri("/audit?window=7d&access_class=read_only&verdict=permit")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("Search saved events"));
        assert!(body.contains("systemctl"));
        assert!(body.contains(r#"value="7d" selected"#));
        assert!(body.contains(r#"value="read_only" selected"#));
        assert!(body.contains(r#"value="permit" selected"#));
        assert!(
            body.contains("/dashboard/activity?session=session-1"),
            "session link missing: {body}"
        );
        assert!(
            body.contains("before=1799999999999999999"),
            "older-page link missing: {body}"
        );
        assert!(
            body.contains("start=1700000000000000000"),
            "fixed window boundary missing: {body}"
        );
    }

    struct EvaluationPage;

    impl ReadsAudit for EvaluationPage {
        fn page<'a>(
            &'a self,
            query: &'a audit_history::Query,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<audit_history::Page, audit_history::ReadError>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                assert_eq!(query.window, audit_history::Window::Week);
                assert_eq!(query.event, "evaluated");
                assert_eq!(query.access_class, "read_only");
                assert_eq!(query.verdict, "supports_intent");
                Ok(audit_history::Page {
                    entries: vec![audit_history::Entry {
                        source_nanos: 1_800_000_000_123_000_000,
                        sequence: 8,
                        at: 500,
                        session: "0123456789abcdef0123456789abcdef".to_owned(),
                        principal: "agent-clawde".to_owned(),
                        host: "dns1".to_owned(),
                        role: "readonly".to_owned(),
                        event: serde_json::json!({
                            "event": "evaluated",
                            "artifact": {
                                "evaluation_id": "eval-8",
                                "decision_digest": "d".repeat(64),
                                "evaluator": "shadow-reviewer",
                                "model": "review-model",
                                "prompt_version": "intent-v1",
                                "verdict": "supports_intent",
                                "confidence": 91,
                                "rationale": "The read-only command supports the diagnosis.",
                                "side_effects": ["Reads service metadata"]
                            },
                            "decided": 7,
                            "argv": ["systemctl", "status", "unbound"],
                            "agent_intent": "inspect dns health",
                            "purpose": "diagnose dns",
                            "access_class": "read_only"
                        }),
                        previous: "b".repeat(64),
                        digest: "a".repeat(64),
                    }],
                    next_before: Some(1_799_999_999_999_999_999),
                    window_start: 1_700_000_000_000_000_000,
                })
            })
        }

        fn transcript<'a>(
            &'a self,
            _query: &'a audit_history::TranscriptQuery,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<audit_history::TranscriptPage, audit_history::ReadError>,
                    > + Send
                    + 'a,
            >,
        > {
            no_transcript()
        }
    }

    #[tokio::test]
    async fn filtered_evaluations_keep_recorded_decision_context() {
        let response = routes_with_audit(operations_bastion(), Arc::new(EvaluationPage))
            .layer(axum::Extension(Operator("chris".to_owned())))
            .oneshot(
                HttpRequest::builder()
                    .uri("/evaluations?window=7d&access_class=read_only&verdict=supports_intent")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        for expected in [
            r#"value="read_only" selected"#,
            r#"value="supports_intent" selected"#,
            "Account class",
            "inspect dns health",
            "diagnose dns",
            "systemctl",
            "Reads service metadata",
            "access_class=read_only",
            "verdict=supports_intent",
        ] {
            assert!(
                body.contains(expected),
                "evaluation omitted {expected}: {body}"
            );
        }
    }

    struct SessionJourneyPage;

    impl ReadsAudit for SessionJourneyPage {
        fn operations<'a>(
            &'a self,
            query: &'a audit_history::OperationQuery,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<audit_history::TranscriptPage, audit_history::ReadError>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                self.transcript(&audit_history::TranscriptQuery {
                    session: SessionId::parse("0123456789abcdef0123456789abcdef").unwrap(),
                    start: query.filters.start,
                    before: query.filters.before,
                    end: query.end,
                })
                .await
            })
        }

        fn page<'a>(
            &'a self,
            _query: &'a audit_history::Query,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<audit_history::Page, audit_history::ReadError>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async {
                let session = "0123456789abcdef0123456789abcdef";
                let decision_digest = "d".repeat(64);
                let entry = |sequence, event, digest: String| audit_history::Entry {
                    source_nanos: 1_800_000_000_000_000_000_u64
                        .saturating_sub(100)
                        .saturating_add(sequence),
                    sequence,
                    at: sequence,
                    session: session.to_owned(),
                    principal: "agent-clawde".to_owned(),
                    host: "dns1".to_owned(),
                    role: "readonly".to_owned(),
                    event,
                    previous: "a".repeat(64),
                    digest,
                };
                Ok(audit_history::Page {
                    entries: vec![
                        entry(
                            21,
                            serde_json::json!({
                                "event": "completed",
                                "run": "0123456789abcdef-0123456789abcdef0123456789abcdef",
                                "decided": 20,
                                "state": "exit 0",
                                "stdout": {"kind": "kept", "text": "automatic", "truncated": false, "bytes": 9},
                                "stderr": {"kind": "kept", "text": "", "truncated": false, "bytes": 0}
                            }),
                            "9".repeat(64),
                        ),
                        entry(
                            20,
                            serde_json::json!({
                                "event": "decided", "operation": "execute",
                                "argv": ["uname", "-a"],
                                "agent_intent": "inspect kernel",
                                "purpose": "diagnose dns",
                                "access_class": "read_only",
                                "verdict": "permit"
                            }),
                            "8".repeat(64),
                        ),
                        entry(
                            14,
                            serde_json::json!({
                                "event": "evaluated",
                                "artifact": {
                                    "evaluation_id": "eval-14",
                                    "decision_digest": decision_digest,
                                    "evaluator": "shadow-reviewer",
                                    "model": "review-model",
                                    "prompt_version": "intent-v1",
                                    "verdict": "supports_intent",
                                    "confidence": 91,
                                    "rationale": "The read-only command supports the stated diagnosis.",
                                    "side_effects": ["May reveal service metadata"]
                                }
                            }),
                            "e".repeat(64),
                        ),
                        entry(
                            13,
                            serde_json::json!({
                                "event": "completed",
                                "run": "abcdef0123456789-abcdef0123456789abcdef0123456789",
                                "decided": 12,
                                "state": "exit 0",
                                "stdout": {"kind": "kept", "text": "active", "truncated": false, "bytes": 6},
                                "stderr": {"kind": "kept", "text": "", "truncated": false, "bytes": 0}
                            }),
                            "c".repeat(64),
                        ),
                        entry(
                            12,
                            serde_json::json!({
                                "event": "approved",
                                "decided": 10,
                                "request": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                "approver": "chris",
                                "override_of": null,
                                "standing": true,
                                "mode": "session",
                                "agreement": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            }),
                            "b".repeat(64),
                        ),
                        entry(
                            11,
                            serde_json::json!({
                                "event": "answered",
                                "decided": 10,
                                "request": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                "approver": "chris",
                                "override_of": null,
                                "standing": true,
                                "mode": "session",
                                "agreement": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                                "agreed": true
                            }),
                            "a".repeat(64),
                        ),
                        entry(
                            10,
                            serde_json::json!({
                                "event": "decided", "operation": "execute",
                                "argv": ["systemctl", "status", "unbound"],
                                "agent_intent": "inspect dns health",
                                "purpose": "diagnose dns",
                                "access_class": "read_only",
                                "verdict": "needs_approval"
                            }),
                            "d".repeat(64),
                        ),
                    ],
                    next_before: Some(1_700_000_000_000_000_000),
                    window_start: 1_600_000_000_000_000_000,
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
                let page = self.page(&audit_history::Query::default()).await?;
                Ok(audit_history::TranscriptPage {
                    evidence_limited: false,
                    entries: page.entries,
                    next_before: page.next_before,
                    window_start: page.window_start,
                    window_end: query.end.unwrap_or(1_800_000_000_000_000_000),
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
                assert_eq!(query.session.as_str(), "0123456789abcdef0123456789abcdef");
                assert_eq!(
                    query.run.as_str(),
                    "0123456789abcdef-0123456789abcdef0123456789abcdef"
                );
                assert_eq!(query.start, 1_600_000_000_000_000_000);
                assert_eq!(query.end, 1_800_000_000_000_000_000);
                Ok(Some(audit_history::Entry {
                    source_nanos: query.end,
                    sequence: 21,
                    at: 21,
                    session: query.session.as_str().to_owned(),
                    principal: "agent-clawde".to_owned(),
                    host: "dns1".to_owned(),
                    role: "readonly".to_owned(),
                    event: serde_json::json!({
                        "event": "completed",
                        "run": query.run.as_str(),
                        "decided": 20,
                        "state": "exit 0",
                        "stdout": {
                            "kind": "kept",
                            "text": format!("{}TAIL", "x".repeat(OPERATIONS_OUTPUT_PREVIEW_BYTES + 1)),
                            "truncated": true,
                            "bytes": 9_000
                        },
                        "stderr": {"kind": "kept", "text": "", "truncated": false, "bytes": 0}
                    }),
                    previous: "a".repeat(64),
                    digest: "9".repeat(64),
                }))
            })
        }
    }

    #[tokio::test]
    async fn a_session_transcript_joins_decision_authorization_outcome_and_evaluation() {
        let session = "0123456789abcdef0123456789abcdef";
        let response = routes_with_audit(operations_bastion(), Arc::new(SessionJourneyPage))
            .layer(axum::Extension(Operator("chris".to_owned())))
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/sessions/{session}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        for expected in [
            "data-operation=",
            "Exact arguments",
            "Policy decision entry #20",
            "automatic",
            "chris accepted via session standing agreement",
            "Approval entry #12",
            "Run abcdef0123456789-abcdef0123456789abcdef0123456789 · exit 0",
            "The read-only command supports the stated diagnosis.",
            "May reveal service metadata",
            "active",
            "Older operations",
            "Inspect retained stdout",
            "Completed · exit 0",
        ] {
            assert!(
                body.contains(expected),
                "transcript omitted {expected}: {body}"
            );
        }
    }

    #[tokio::test]
    async fn global_activity_uses_operation_details_and_rejects_invalid_filters() {
        let response = routes_with_audit(operations_bastion(), Arc::new(SessionJourneyPage))
            .layer(axum::Extension(Operator("chris".to_owned())))
            .oneshot(
                HttpRequest::builder()
                    .uri("/activity?source=history&session=0123456789abcdef0123456789abcdef")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("operation-row"));
        assert!(body.contains("systemctl"));
        assert!(body.contains("Completed · exit 0"));
        assert!(body.contains("Approval entry #12"));
        assert!(body.contains("View related audit events"));
        for uri in [
            "/activity?source=unrecognized",
            "/activity?kind=delete",
            "/activity?session=not-a-session",
        ] {
            let response = routes(operations_bastion())
                .layer(axum::Extension(Operator("chris".to_owned())))
                .oneshot(HttpRequest::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn identifier_search_output_links_open_the_retained_output_handler() {
        let app = routes_with_audit(operations_bastion(), Arc::new(SessionJourneyPage))
            .layer(axum::Extension(Operator("chris".into())));
        let response = app.clone().oneshot(HttpRequest::builder().uri("/activity?source=history&session=0123456789abcdef0123456789abcdef&run=0123456789abcdef-0123456789abcdef0123456789abcdef").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let link = body
            .split("href=\"")
            .filter_map(|value| value.split_once('"').map(|(link, _)| link))
            .find(|link| link.starts_with("/dashboard/sessions/") && link.contains("/stdout?"))
            .unwrap()
            .replace("&#38;", "&")
            .replace("&amp;", "&");
        let response = app
            .oneshot(
                HttpRequest::builder()
                    .uri(link.strip_prefix("/dashboard").unwrap())
                    .body(Body::empty())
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
        assert!(body.contains("TAIL"));
    }

    #[tokio::test]
    async fn a_fixed_observation_keeps_its_original_service_instance_when_unavailable() {
        let bastion = operations_bastion();
        let mut old = bastion.ledger().instance_id().to_owned();
        old.replace_range(..1, if old.starts_with('0') { "1" } else { "0" });
        let app = routes(bastion).layer(axum::Extension(Operator("chris".into())));
        let response = app
            .oneshot(
                HttpRequest::builder()
                    .uri(format!(
                        "/activity?source=current&instance={old}&service_start=1&service_end=2"
                    ))
                    .body(Body::empty())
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
        assert!(body.contains("belongs to an earlier service instance"));
        assert!(body.contains(&format!("instance={old}")));
    }

    #[tokio::test]
    async fn an_unresolved_saved_run_does_not_export_ready_empty_evidence() {
        let app = routes_with_audit(operations_bastion(), Arc::new(SessionJourneyPage))
            .layer(axum::Extension(Operator("chris".into())));
        let query=url::form_urlencoded::Serializer::new(String::new()).append_pair("investigation","/dashboard/activity?source=history&time_basis=requested&run=1111111111111111-11111111111111111111111111111111").append_pair("scope","range").finish();
        let response = app
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/activity/export?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn saved_live_state_exports_are_explicitly_unsupported() {
        let app = routes_with_audit(operations_bastion(), Arc::new(SessionJourneyPage))
            .layer(axum::Extension(Operator("chris".into())));
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair(
                "investigation",
                "/dashboard/activity?source=history&view=waiting",
            )
            .append_pair("scope", "range")
            .finish();
        let response = app
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/activity/export?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("cannot be established from saved history"));
        assert!(!body.contains("ready"));
    }

    /// One readable page of history, then the given answer to every later read.
    struct FailsAfterOnePage {
        pages: std::sync::atomic::AtomicUsize,
        then: audit_history::ReadError,
        damaged: bool,
    }

    impl ReadsAudit for FailsAfterOnePage {
        fn operations<'a>(
            &'a self,
            query: &'a audit_history::OperationQuery,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<audit_history::TranscriptPage, audit_history::ReadError>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                let left = self.pages.fetch_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |left| left.checked_sub(1),
                );
                if left.is_err() {
                    return Err(self.then.clone());
                }
                let mut page = SessionJourneyPage.operations(query).await?;
                if self.damaged {
                    page.entries.first_mut().unwrap().event =
                        serde_json::Value::String("damaged".to_owned());
                    page.next_before = Some(1);
                }
                Ok(page)
            })
        }

        fn page<'a>(
            &'a self,
            _query: &'a audit_history::Query,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<audit_history::Page, audit_history::ReadError>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Err(self.then.clone()) })
        }

        fn transcript<'a>(
            &'a self,
            _query: &'a audit_history::TranscriptQuery,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<audit_history::TranscriptPage, audit_history::ReadError>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Err(self.then.clone()) })
        }
    }

    #[tokio::test]
    async fn an_export_without_output_keeps_the_warnings_about_missing_evidence() {
        for output in ["false", "true"] {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair(
                    "investigation",
                    "/dashboard/activity?source=history&time_basis=completed&session=0123456789abcdef0123456789abcdef",
                )
                .append_pair("scope", "range")
                .append_pair("format", "json")
                .append_pair("output", output)
                .finish();
            let reader = FailsAfterOnePage {
                pages: std::sync::atomic::AtomicUsize::new(1),
                then: audit_history::ReadError::TimedOut,
                damaged: true,
            };
            let response = routes_with_audit(operations_bastion(), Arc::new(reader))
                .layer(axum::Extension(Operator("chris".into())))
                .oneshot(
                    HttpRequest::builder()
                        .uri(format!("/activity/export?{query}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 3 << 20)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let coverage = body.pointer("/manifest/coverage").unwrap().to_string();
            for warning in [
                "Incomplete saved results",
                "Some saved records could not be read",
                "Matching examines at most 100 source records",
            ] {
                assert!(coverage.contains(warning), "{output}: {warning}: {body}");
            }
        }
    }

    #[tokio::test]
    async fn an_export_without_output_gives_the_cause_without_the_saved_text() {
        use audit_history::ReadError;
        let saved = "stdout of the run";
        for (then, cause) in [
            (
                ReadError::MalformedResponse(saved.to_owned()),
                "returned an unexpected response",
            ),
            (
                ReadError::MalformedEntry(saved.to_owned()),
                "does not match the audit format",
            ),
            (
                ReadError::Rejected {
                    status: 502,
                    answer: saved.to_owned(),
                },
                "answered with HTTP status 502",
            ),
        ] {
            for (pages, output, format) in [
                (1, false, "json"),
                (1, false, "csv"),
                (1, false, "text"),
                (1, true, "json"),
                (0, false, "json"),
            ] {
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair(
                        "investigation",
                        "/dashboard/activity?source=history&session=0123456789abcdef0123456789abcdef",
                    )
                    .append_pair("scope", "range")
                    .append_pair("format", format)
                    .append_pair("output", if output { "true" } else { "false" })
                    .finish();
                let reader = FailsAfterOnePage {
                    pages: std::sync::atomic::AtomicUsize::new(pages),
                    then: then.clone(),
                    damaged: false,
                };
                let response = routes_with_audit(operations_bastion(), Arc::new(reader))
                    .layer(axum::Extension(Operator("chris".into())))
                    .oneshot(
                        HttpRequest::builder()
                            .uri(format!("/activity/export?{query}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let file = pages == 1;
                assert_eq!(
                    response.status(),
                    if file {
                        StatusCode::OK
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                );
                let body = axum::body::to_bytes(response.into_body(), 3 << 20)
                    .await
                    .unwrap();
                let body = String::from_utf8(body.to_vec()).unwrap();
                assert!(body.contains(cause), "{format}: {body}");
                // Only the file follows the operator's choice. A refused
                // export is a message on the page and keeps the whole text.
                assert_eq!(body.contains(saved), output || !file, "{format}: {body}");
                assert_eq!(
                    body.contains("in the service log"),
                    file && !output,
                    "{format}: {body}"
                );
            }
        }
    }

    #[tokio::test]
    async fn evidence_exports_freeze_identities_and_make_output_an_explicit_choice() {
        let app = routes_with_audit(operations_bastion(), Arc::new(SessionJourneyPage))
            .layer(axum::Extension(Operator("chris".into())));
        let investigation = "/dashboard/activity?source=history&session=0123456789abcdef0123456789abcdef&view=attention";
        for (output, ids) in [
            (false, "d".repeat(64)),
            (true, "d".repeat(64)),
            (false, format!("{},{}", "d".repeat(64), "f".repeat(64))),
        ] {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("investigation", investigation)
                .append_pair("page_ids", &ids)
                .append_pair("scope", "page")
                .append_pair("format", "json")
                .append_pair("output", if output { "true" } else { "false" })
                .finish();
            let response = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(format!("/activity/export?{query}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                "private, no-store"
            );
            assert!(
                response.headers()[header::CONTENT_DISPOSITION]
                    .to_str()
                    .unwrap()
                    .starts_with("attachment; filename=")
            );
            assert!(response.headers().contains_key("content-digest"));
            let value: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 3 << 20)
                    .await
                    .unwrap(),
            )
            .unwrap();
            let rows = value.get("operations").unwrap().as_array().unwrap();
            assert_eq!(
                rows.len(),
                1,
                "a later state filter must not change page membership"
            );
            assert_eq!(*rows.first().unwrap().get("id").unwrap(), "d".repeat(64));
            assert_eq!(
                *value.pointer("/manifest/definition/filters/view").unwrap(),
                "attention"
            );
            assert_eq!(
                rows.first()
                    .unwrap()
                    .get("evidence_records")
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .len(),
                5
            );
            assert_eq!(
                rows.first()
                    .unwrap()
                    .pointer("/outputs/0/preview")
                    .unwrap()
                    .as_str()
                    .unwrap(),
                if output { "active" } else { "" }
            );
            assert_eq!(
                *value.pointer("/manifest/status").unwrap(),
                if ids.contains(',') {
                    "incomplete"
                } else {
                    "ready"
                }
            );
        }
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("investigation", "https://elsewhere.test/dashboard/activity")
            .finish();
        let response = app
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/activity/export?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn retained_output_expands_every_kept_byte_for_a_policy_permitted_command() {
        let session = "0123456789abcdef0123456789abcdef";
        let run = "0123456789abcdef-0123456789abcdef0123456789abcdef";
        let response = routes_with_audit(operations_bastion(), Arc::new(SessionJourneyPage))
            .layer(axum::Extension(Operator("chris".to_owned())))
            .oneshot(
                HttpRequest::builder()
                    .uri(format!(
                        "/sessions/{session}/runs/{run}/stdout?before=1800000000000000000&start=1600000000000000000&end=1800000000000000000"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("Command output"));
        assert!(
            body.contains("TAIL"),
            "the retained tail was omitted: {body}"
        );
        assert!(body.contains("target produced 9000 bytes"));
        assert!(body.contains("recorded output truncated"));
        assert!(body.contains("Saved history"));
    }

    #[test]
    fn completed_output_previews_are_bounded_explicit_and_safe_to_read() {
        let text = format!("{}éTAIL", "x".repeat(OPERATIONS_OUTPUT_PREVIEW_BYTES - 1));
        let shown = wire_output(
            "stdout",
            &serde_json::json!({
                "kind": "kept",
                "text": text,
                "truncated": true,
                "bytes": 9_000
            }),
        )
        .unwrap();
        assert_eq!(shown.label, "stdout");
        assert_eq!(shown.preview.len(), OPERATIONS_OUTPUT_PREVIEW_BYTES - 1);
        assert!(shown.preview.chars().all(|ch| ch == 'x'));
        assert!(shown.note.contains("dashboard preview truncated"));
        assert!(shown.note.contains("recorded output truncated"));
        assert!(shown.note.contains("target produced 9000 bytes"));

        let controls = wire_output(
            "stderr",
            &serde_json::json!({
                "kind": "kept",
                "text": "line one\n\u{202e}line two",
                "truncated": false,
                "bytes": 20
            }),
        )
        .unwrap();
        assert!(controls.preview.contains("line one\n"));
        assert!(controls.preview.contains("\\u{202e}"));

        let withheld = wire_output(
            "stdout",
            &serde_json::json!({
                "kind": "withheld",
                "bytes": 42,
                "matched": "private key"
            }),
        )
        .unwrap();
        assert_eq!(withheld.preview, "[withheld]");
        assert!(withheld.note.contains("42 bytes produced"));
        assert!(withheld.note.contains("content not retained"));
    }

    #[tokio::test]
    async fn a_refusal_from_the_log_service_is_shown_with_its_hidden_characters() {
        let app = Router::new().route(
            "/loki/api/v1/query_range",
            get(|| async { (StatusCode::BAD_GATEWAY, "up\u{202e}stream") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let reader: Arc<dyn ReadsAudit> = Arc::new(
            audit_history::Loki::new(
                url::Url::parse(&base).unwrap(),
                audit_history::Labels::parse(r#"{"service":"ssh"}"#).unwrap(),
            )
            .unwrap(),
        );
        for path in ["/audit", "/evaluations", "/activity?source=history"] {
            let response = routes_with_audit(operations_bastion(), Arc::clone(&reader))
                .layer(axum::Extension(Operator("chris".to_owned())))
                .oneshot(
                    HttpRequest::builder()
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(body.contains("502: up\\u{202e}stream"), "{path}: {body}");
            assert!(!body.contains('\u{202e}'), "{path}");
        }
    }

    #[tokio::test]
    async fn an_unreadable_record_is_marked_in_place_beside_readable_ones() {
        let decided = |sequence: u64, program: &str, digest: &str| {
            serde_json::json!({
                "sequence": sequence, "at": 10,
                "session": "0123456789abcdef0123456789abcdef",
                "principal": "alice", "host": "dns1", "role": "ops",
                "event": {
                    "event": "decided", "operation": "execute", "agent_intent": "inspect",
                    "argv": [program], "program": program, "access_class": "read_only",
                    "purpose": "inspect", "verdict": "permit", "policies": []
                },
                "previous": "f".repeat(64), "digest": digest.repeat(64)
            })
        };
        let mut changed = decided(3, "changed", "c");
        changed
            .pointer_mut("/event")
            .and_then(serde_json::Value::as_object_mut)
            .unwrap()
            .insert(
                "surprise".to_owned(),
                format!("{}record-end", "x".repeat(4096)).into(),
            );
        let mut assessment = decided(5, "", "e");
        *assessment.pointer_mut("/event").unwrap() = serde_json::json!({
            "event": "evaluated",
            "artifact": {
                "evaluation_id": "eval-1", "decision_digest": "b".repeat(64),
                "evaluator": "reviewer", "model": "model", "prompt_version": "v1",
                "verdict": "supports_intent", "confidence": 91,
                "rationale": "readable assessment", "side_effects": []
            }
        });
        let values = [
            (40, decided(4, "newest", "d").to_string()),
            (30, changed.to_string()),
            (20, r#"{"event":{"broken <b>"#.to_owned()),
            (10, decided(1, "oldest", "a").to_string()),
            (5, assessment.to_string()),
        ]
        .map(|(offset, line)| ((1_800_000_000_000_000_000_u64 + offset).to_string(), line));
        let app = Router::new().route(
            "/loki/api/v1/query_range",
            get(move || {
                let body = axum::Json(serde_json::json!({
                    "status": "success",
                    "data": {"resultType": "streams", "result": [{"values": values}]}
                }));
                async move { body }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let reader: Arc<dyn ReadsAudit> = Arc::new(
            audit_history::Loki::new(
                url::Url::parse(&base).unwrap(),
                audit_history::Labels::parse(r#"{"service":"ssh"}"#).unwrap(),
            )
            .unwrap(),
        );

        for path in [
            "/audit",
            "/evaluations",
            "/activity?source=history&start=1799999999000000000&end=1800000001000000000",
        ] {
            let response = routes_with_audit(operations_bastion(), Arc::clone(&reader))
                .layer(axum::Extension(Operator("chris".to_owned())))
                .oneshot(
                    HttpRequest::builder()
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            let at = |text: &str| {
                body.find(text)
                    .unwrap_or_else(|| panic!("{path} omitted {text}: {body}"))
            };
            assert!(at("record-end") < at("broken &#60;b&#62;"), "{path}");
            at("Unreadable record");
            at("Identity could not be confirmed");
            // HTML drops one line break after the tag, so the page supplies it.
            at("<pre class=\"output\">\n{");
            if path == "/evaluations" {
                assert!(at("broken &#60;b&#62;") < at("readable assessment"));
            } else {
                assert!(at("newest") < at("surprise"), "{path}");
                assert!(at("broken &#60;b&#62;") < at("oldest"), "{path}");
            }
        }
    }

    #[tokio::test]
    async fn operations_views_state_live_and_durable_source_boundaries_honestly() {
        let bastion = operations_bastion();
        for (path, expected) in [
            ("/sessions", "No sessions match."),
            (
                "/sessions/0123456789abcdef0123456789abcdef",
                "Saved history could not be read: no log service is configured.",
            ),
            ("/audit", "Historical audit data is currently unavailable."),
            (
                "/evaluations",
                "Historical evaluation data is currently unavailable.",
            ),
        ] {
            let response = routes(Arc::clone(&bastion))
                .layer(axum::Extension(Operator("chris".to_owned())))
                .oneshot(
                    HttpRequest::builder()
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(body.contains(expected), "{path} omitted {expected}: {body}");
            if path == "/sessions" {
                assert!(body.contains("Sessions held by this service"));
                assert!(body.contains("100"), "sessions omitted its result bound");
            } else if path.starts_with("/sessions/") {
                assert!(body.contains("data-source=\"history\""));
                assert!(body.contains("session controls remain available"));
            } else {
                assert!(body.contains("could not be read: no log service is configured."));
                assert!(body.contains("20"), "{path} omitted its durable page bound");
            }
            if path == "/evaluations" {
                assert!(body.contains("Advisory · cannot authorize"));
            }
        }
    }

    #[tokio::test]
    async fn audit_search_inputs_are_bounded() {
        assert!(query_value(Some("p".repeat(256)), 256).is_ok());
        assert!(query_value(Some("h".repeat(253)), 253).is_ok());
        assert_eq!(
            window_value(Some("7d".to_owned())),
            Ok(("7d".to_owned(), audit_history::Window::Week))
        );
        let too_long = "x".repeat(129);
        for path in [
            format!("/audit?q={too_long}"),
            "/audit?window=90d".to_owned(),
            "/audit?access_class=unknown".to_owned(),
            "/audit?verdict=allow".to_owned(),
            "/evaluations?verdict=permit".to_owned(),
            "/evaluations?access_class=unknown".to_owned(),
            "/audit?before=20".to_owned(),
            "/audit?start=10".to_owned(),
            "/audit?before=20&start=21".to_owned(),
        ] {
            let response = routes(operations_bastion())
                .layer(axum::Extension(Operator("chris".to_owned())))
                .oneshot(
                    HttpRequest::builder()
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(body.contains("The filters or time range are invalid."));
            assert!(body.contains("href=\"/dashboard/audit\""));
        }
    }

    /// Stands in for the secret store; nothing here reaches a target.
    struct NoCredentials;

    impl CredentialSource for NoCredentials {
        async fn fetch(
            &self,
            _reference: &ssh_core::registry::CredentialRef,
        ) -> Result<ssh_core::secret::Secret<String>, ssh_core::connect::CredentialError> {
            Err(ssh_core::connect::CredentialError::NotFound)
        }
    }

    /// The operator's name is what gets recorded against an approval, so a
    /// request that does not carry one cannot be allowed to answer anything.
    #[tokio::test]
    async fn only_a_named_operator_arriving_through_the_proxy_is_admitted() {
        let good = admit(vec![
            ("authorization", "Bearer 89abcdef0123456789abcdef01234567"),
            (OPERATOR_HEADER, "chris"),
        ])
        .await;
        assert_eq!(good.0, StatusCode::OK);
        assert_eq!(good.1, "chris");

        for (what, headers) in [
            ("nothing", vec![]),
            (
                "an operator but no proxy credential",
                vec![(OPERATOR_HEADER, "chris")],
            ),
            (
                "the wrong proxy credential",
                vec![
                    ("authorization", "Bearer ffffffffffffffffffffffffffffffff"),
                    (OPERATOR_HEADER, "chris"),
                ],
            ),
            (
                "the proxy credential but no operator",
                vec![("authorization", "Bearer 89abcdef0123456789abcdef01234567")],
            ),
            (
                "an operator whose name is blank",
                vec![
                    ("authorization", "Bearer 89abcdef0123456789abcdef01234567"),
                    (OPERATOR_HEADER, "   "),
                ],
            ),
        ] {
            let (status, _) = admit(headers).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "admitted {what}");
        }
    }
}
