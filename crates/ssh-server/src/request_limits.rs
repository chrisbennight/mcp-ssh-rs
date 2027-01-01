//! Admission and byte limits for authenticated MCP control requests.

use std::{sync::Arc, time::Duration};

use axum::{
    body::Body,
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse as _, Response},
};
use futures_util::StreamExt as _;
use tokio::sync::Semaphore;

// Everything in a request except the command it carries.
const BODY_BYTES: usize = 256 * 1024;
// JSON's longest escape writes one byte as six, as in \u0001.
const JSON_ESCAPE: usize = 6;
const READ_WITHIN: Duration = Duration::from_secs(10);
const IN_FLIGHT: usize = 64;
const POLLS_IN_FLIGHT: usize = 32;

#[derive(Clone)]
pub(crate) struct Limits {
    capacity: Arc<Semaphore>,
    polls: Arc<Semaphore>,
    body_bytes: usize,
    read_within: Duration,
    metrics: Option<Arc<ssh_core::metrics::Metrics>>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            capacity: Arc::new(Semaphore::new(IN_FLIGHT)),
            polls: Arc::new(Semaphore::new(POLLS_IN_FLIGHT)),
            body_bytes: BODY_BYTES,
            read_within: READ_WITHIN,
            metrics: None,
        }
    }
}

impl Limits {
    /// Makes room for any command within the configured command size.
    pub(crate) fn for_commands(mut self, command_bytes: usize) -> Self {
        self.body_bytes = command_bytes
            .saturating_mul(JSON_ESCAPE)
            .saturating_add(BODY_BYTES);
        self
    }
    pub(crate) fn with_metrics(mut self, metrics: Arc<ssh_core::metrics::Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }
    fn refused(&self) {
        if let Some(metrics) = &self.metrics {
            metrics.admission_refused();
        }
    }
}

/// Mounted inside authentication and only on the MCP control route.
pub(crate) async fn admit(State(limits): State<Limits>, request: Request, next: Next) -> Response {
    let Ok(permit) = Arc::clone(&limits.capacity).try_acquire_owned() else {
        limits.refused();
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "MCP request capacity reached",
        );
    };
    let (parts, body) = request.into_parts();
    let body = match tokio::time::timeout(limits.read_within, collect(body, limits.body_bytes))
        .await
    {
        Ok(Ok(body)) => body,
        Ok(Err((StatusCode::PAYLOAD_TOO_LARGE, _))) => {
            return refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "MCP request body exceeds its limit of {} bytes, which fits any command within the command size limit",
                    limits.body_bytes
                ),
            );
        }
        Ok(Err((status, why))) => {
            return refuse(status, format!("MCP request body could not be read: {why}"));
        }
        Err(_) => {
            return refuse(
                StatusCode::REQUEST_TIMEOUT,
                format!(
                    "MCP request body did not arrive within {} seconds",
                    limits.read_within.as_secs_f64()
                ),
            );
        }
    };
    let poll_permit = if is_poll(&body) {
        match Arc::clone(&limits.polls).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                limits.refused();
                return refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "MCP polling capacity reached",
                );
            }
        }
    } else {
        None
    };
    let response = next.run(Request::from_parts(parts, Body::from(body))).await;
    let (parts, body) = response.into_parts();
    // MCP can return a streaming response before its handler has completed.
    // Keep admission until that response completes or the caller drops it.
    let held = futures_util::stream::unfold(
        (body.into_data_stream(), permit, poll_permit),
        |(mut body, permit, poll_permit)| async move {
            body.next()
                .await
                .map(|chunk| (chunk, (body, permit, poll_permit)))
        },
    );
    Response::from_parts(parts, Body::from_stream(held))
}

// Classification selects a resource budget; the MCP dispatcher still validates
// and authorizes the request. Owned strings handle JSON escape spellings too.
fn is_poll(bytes: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Call {
        method: String,
        params: Option<Parameters>,
    }
    #[derive(serde::Deserialize)]
    struct Parameters {
        name: String,
    }
    serde_json::from_slice::<Call>(bytes).is_ok_and(|call| {
        call.method == "tools/call"
            && call
                .params
                .is_some_and(|params| params.name == crate::tools::POLL)
    })
}

async fn collect(body: Body, limit: usize) -> Result<Vec<u8>, (StatusCode, String)> {
    let mut stream = body.into_data_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| (StatusCode::BAD_REQUEST, format!("{error:?}")))?;
        if bytes
            .len()
            .checked_add(chunk.len())
            .is_none_or(|size| size > limit)
        {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, String::new()));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn refuse(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        axum::Json(serde_json::json!({"error": message.into()})),
    )
        .into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use axum::{Router, body::Bytes, middleware, routing::post};
    use std::convert::Infallible;
    use tower::ServiceExt as _;

    fn app(limits: Limits) -> Router {
        Router::new()
            .route("/", post(|body: Bytes| async move { body }))
            .layer(middleware::from_fn_with_state(limits, admit))
    }

    fn request(body: Body) -> Request {
        Request::builder()
            .method("POST")
            .uri("/")
            .body(body)
            .unwrap()
    }

    #[tokio::test]
    async fn polling_leaves_capacity_for_short_control_calls() {
        for body in [
            r#"{"method":"tools/call","params":{"name":"ssh_poll"}}"#,
            r#"{"method":"tools/\u0063all","params":{"name":"\u0073sh_poll"}}"#,
        ] {
            let limits = Limits {
                capacity: Arc::new(Semaphore::new(2)),
                polls: Arc::new(Semaphore::new(1)),
                ..Limits::default()
            };
            let app = app(limits.clone());
            let held = app
                .clone()
                .oneshot(request(Body::from(body)))
                .await
                .unwrap();
            assert_eq!(held.status(), StatusCode::OK);
            assert_eq!(limits.polls.available_permits(), 0);
            assert_eq!(
                app.clone()
                    .oneshot(request(Body::from(body)))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            let control = app
                .clone()
                .oneshot(request(Body::from(
                    r#"{"method":"tools/call","params":{"name":"ssh_close_session"}}"#,
                )))
                .await
                .unwrap();
            assert_eq!(control.status(), StatusCode::OK);
            drop(control);
            drop(held);
            assert_eq!(limits.capacity.available_permits(), 2);
            assert_eq!(limits.polls.available_permits(), 1);
            let response = app.oneshot(request(Body::from(body))).await.unwrap();
            axum::body::to_bytes(response.into_body(), BODY_BYTES)
                .await
                .unwrap();
            assert_eq!(limits.capacity.available_permits(), 2);
            assert_eq!(limits.polls.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn cancelling_a_poll_releases_both_admission_budgets() {
        let limits = Limits {
            capacity: Arc::new(Semaphore::new(2)),
            polls: Arc::new(Semaphore::new(1)),
            ..Limits::default()
        };
        let entered = Arc::new(tokio::sync::Notify::new());
        let app = Router::new()
            .route(
                "/",
                post({
                    let entered = Arc::clone(&entered);
                    move || {
                        let entered = Arc::clone(&entered);
                        async move {
                            entered.notify_one();
                            std::future::pending::<StatusCode>().await
                        }
                    }
                }),
            )
            .layer(middleware::from_fn_with_state(limits.clone(), admit));
        let task = tokio::spawn(app.oneshot(request(Body::from(
            r#"{"method":"tools/call","params":{"name":"ssh_poll"}}"#,
        ))));
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        assert_eq!(limits.polls.available_permits(), 0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(limits.capacity.available_permits(), 2);
        assert_eq!(limits.polls.available_permits(), 1);
    }

    #[tokio::test]
    async fn known_length_and_chunked_bodies_obey_the_same_bound() {
        for chunked in [false, true] {
            for (size, status) in [(8, StatusCode::OK), (9, StatusCode::PAYLOAD_TOO_LARGE)] {
                let body = if chunked {
                    Body::from_stream(futures_util::stream::iter(
                        (0..size).map(|_| Ok::<_, Infallible>(Bytes::from_static(b"x"))),
                    ))
                } else {
                    Body::from(vec![b'x'; size])
                };
                let mut request = request(body);
                if !chunked {
                    request.headers_mut().insert("content-length", size.into());
                }
                let response = app(Limits {
                    body_bytes: 8,
                    ..Limits::default()
                })
                .oneshot(request)
                .await
                .unwrap();
                assert_eq!(response.status(), status);
                if status == StatusCode::OK {
                    assert_eq!(
                        axum::body::to_bytes(response.into_body(), 8).await.unwrap(),
                        vec![b'x'; size]
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn timed_out_and_cancelled_bodies_release_admission() {
        let limits = Limits {
            capacity: Arc::new(Semaphore::new(1)),
            read_within: Duration::from_millis(20),
            ..Limits::default()
        };
        let app = app(limits.clone());
        let pending =
            || Body::from_stream(futures_util::stream::pending::<Result<Bytes, Infallible>>());
        let response = app.clone().oneshot(request(pending())).await.unwrap();
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(limits.capacity.available_permits(), 1);
        let app = self::app(Limits {
            read_within: Duration::from_secs(60),
            ..limits.clone()
        });
        let task = tokio::spawn(app.clone().oneshot(request(pending())));
        tokio::time::timeout(Duration::from_secs(5), async {
            while limits.capacity.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let response = app.clone().oneshot(request(Body::empty())).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        task.abort();
        let _ = task.await;
        assert_eq!(limits.capacity.available_permits(), 1);
        assert_eq!(
            app.oneshot(request(Body::empty())).await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn response_streams_keep_admission_until_consumed_or_dropped() {
        let limits = Limits {
            capacity: Arc::new(Semaphore::new(1)),
            ..Limits::default()
        };
        let app = app(limits.clone());
        let response = app
            .clone()
            .oneshot(request(Body::from("reply")))
            .await
            .unwrap();
        assert_eq!(limits.capacity.available_permits(), 0);
        assert_eq!(
            app.clone()
                .oneshot(request(Body::empty()))
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        drop(response);
        assert_eq!(limits.capacity.available_permits(), 1);
        let response = app.oneshot(request(Body::from("reply"))).await.unwrap();
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 8).await.unwrap(),
            "reply"
        );
        assert_eq!(limits.capacity.available_permits(), 1);
    }

    #[tokio::test]
    async fn a_body_error_is_not_reported_as_a_size_violation() {
        let body = Body::from_stream(futures_util::stream::once(async {
            Err::<Bytes, _>(std::io::Error::other("synthetic read failure"))
        }));
        assert_eq!(
            app(Limits::default())
                .oneshot(request(body))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn maximum_escaped_command_and_intent_fit_the_control_envelope() {
        // This reaches the command byte bound with JSON's longest byte escape.
        let largest = ssh_core::command::LINUX_COMMAND_BYTES;
        let args = vec!["\u{1}".repeat(largest - 2)];
        ssh_core::command::Command::new(args.clone())
            .unwrap()
            .fitting(largest)
            .unwrap();
        let json = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "ssh_exec", "_meta": {"progressToken": "p".repeat(16 * 1024)}, "arguments": {
                "host": "h".repeat(128), "role": "r".repeat(128),
                "access_class": "privileged", "session": "s".repeat(256),
                "intent": "\u{1}".repeat(8192), "command": args,
            }},
        });
        let body = Body::from(serde_json::to_vec(&json).unwrap());
        let limits = Limits::default().for_commands(largest);
        let response = app(limits.clone()).oneshot(request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let oversized = Body::from(vec![b' '; limits.body_bytes + 1]);
        let response = app(limits).oneshot(request(oversized)).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let told = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&told).contains("1048570 bytes"));
    }
}
