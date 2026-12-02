use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use axum::{
    extract::{Path, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use tokio::sync::{broadcast, RwLock};
use uuid::Uuid;

use crate::types::{
    CreateJobRequest, ErrorResponse, Finding, Job, JobProgress, JobStatus, LiveEvent,
    ProgressUpdate,
};
use crate::{fuzzer::payloads, types::PayloadCategory};

const DEFAULT_CONCURRENCY: u16 = 5;
const MAX_CONCURRENCY: u16 = 50;
const MAX_PARAMETERS: usize = 100;
const MAX_TOTAL_REQUESTS: usize = 500;
const MAX_REQUEST_HEADERS: usize = 32;
const MAX_REQUEST_HEADER_VALUE_BYTES: usize = 8 * 1024;
const MAX_REQUEST_HEADERS_BYTES: usize = 16 * 1024;
const RESTRICTED_REQUEST_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "expect",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Clone, Default)]
pub struct AppState {
    jobs: Arc<RwLock<HashMap<Uuid, JobRecord>>>,
}

impl AppState {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn get_job_snapshot(&self, id: Uuid) -> Option<Job> {
        self.jobs
            .read()
            .await
            .get(&id)
            .map(|record| record.job.clone())
    }

    pub async fn get_job_execution_snapshot(&self, id: Uuid) -> Option<(Job, HeaderMap)> {
        self.jobs
            .read()
            .await
            .get(&id)
            .map(|record| (record.job.clone(), record.request_headers.clone()))
    }

    pub async fn mark_running(&self, id: Uuid) -> bool {
        let mut jobs = self.jobs.write().await;
        let Some(record) = jobs.get_mut(&id) else {
            return false;
        };
        record.job.status = JobStatus::Running;
        true
    }
}

struct JobRecord {
    job: Job,
    findings: Vec<Finding>,
    events: broadcast::Sender<LiveEvent>,
    request_headers: HeaderMap,
}

impl AppState {
    pub async fn subscribe(&self, id: Uuid) -> Option<(broadcast::Receiver<LiveEvent>, bool)> {
        let jobs = self.jobs.read().await;
        jobs.get(&id).map(|record| {
            // Subscribe and inspect terminal state under the same lock so a
            // completion cannot fall between these operations.
            let finished = matches!(record.job.status, JobStatus::Completed | JobStatus::Failed);
            (record.events.subscribe(), finished)
        })
    }

    #[allow(dead_code)]
    pub async fn publish_progress(&self, id: Uuid, update: ProgressUpdate) -> bool {
        let sender = {
            let mut jobs = self.jobs.write().await;
            let Some(record) = jobs.get_mut(&id) else {
                return false;
            };
            record.job.progress.sent = update.sent;
            record.job.progress.total_payloads = update.total;
            record.events.clone()
        };
        sender.send(LiveEvent::ProgressUpdate(update)).is_ok()
    }

    #[allow(dead_code)]
    pub async fn publish_finding(&self, id: Uuid, finding: Finding) -> bool {
        let sender = {
            let mut jobs = self.jobs.write().await;
            let Some(record) = jobs.get_mut(&id) else {
                return false;
            };
            record.findings.push(finding.clone());
            record.job.progress.findings_count = record.findings.len() as u64;
            record.events.clone()
        };
        sender.send(LiveEvent::FindingDetected(finding)).is_ok()
    }

    #[allow(dead_code)]
    pub async fn publish_completed(&self, id: Uuid) -> bool {
        let sender = {
            let mut jobs = self.jobs.write().await;
            let Some(record) = jobs.get_mut(&id) else {
                return false;
            };
            record.job.status = JobStatus::Completed;
            record.request_headers.clear();
            record.events.clone()
        };
        sender.send(LiveEvent::JobCompleted).is_ok()
    }

    pub async fn publish_failed(&self, id: Uuid) -> bool {
        let sender = {
            let mut jobs = self.jobs.write().await;
            let Some(record) = jobs.get_mut(&id) else {
                return false;
            };
            record.job.status = JobStatus::Failed;
            record.request_headers.clear();
            record.events.clone()
        };
        sender.send(LiveEvent::JobCompleted).is_ok()
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/jobs", post(create_job))
        .route("/jobs/{id}", get(get_job))
        .route("/jobs/{id}/findings", get(get_findings))
        .route("/jobs/{id}/live", get(crate::api::ws::live))
        .with_state(state)
}

async fn health() -> &'static str {
    "ok"
}

async fn create_job(
    State(state): State<AppState>,
    Json(request): Json<CreateJobRequest>,
) -> impl IntoResponse {
    if !request.authorization_confirmed {
        return error_response(
            StatusCode::FORBIDDEN,
            "authorization_confirmed harus bernilai true sebelum job dapat dibuat",
        );
    }

    let request_headers = match parse_request_headers(&request.headers) {
        Ok(headers) => headers,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };

    if let Err(message) = validate_create_job_request(&request) {
        return error_response(StatusCode::BAD_REQUEST, message);
    }

    let id = Uuid::new_v4();
    let (events, _) = broadcast::channel(128);
    let job = Job {
        id,
        target_url: request.target_url,
        parameters: request.parameters,
        payload_categories: request.payload_categories,
        concurrency: normalized_concurrency(request.concurrency),
        status: JobStatus::Pending,
        progress: JobProgress {
            total_payloads: 0,
            sent: 0,
            findings_count: 0,
        },
        created_at: Utc::now().to_rfc3339(),
    };

    let response_job = job.clone();
    state.jobs.write().await.insert(
        id,
        JobRecord {
            job,
            findings: Vec::new(),
            events,
            request_headers,
        },
    );

    let runner_state = state.clone();
    tokio::spawn(async move {
        crate::fuzzer::worker::run_job(runner_state, id).await;
    });

    (StatusCode::CREATED, Json(response_job)).into_response()
}

async fn get_job(State(state): State<AppState>, Path(id): Path<Uuid>) -> impl IntoResponse {
    match state.get_job_snapshot(id).await {
        Some(job) => (StatusCode::OK, Json(job)).into_response(),
        None => error_response(StatusCode::NOT_FOUND, "job tidak ditemukan"),
    }
}

async fn get_findings(State(state): State<AppState>, Path(id): Path<Uuid>) -> impl IntoResponse {
    let jobs = state.jobs.read().await;
    match jobs.get(&id) {
        Some(record) => (StatusCode::OK, Json(record.findings.clone())).into_response(),
        None => error_response(StatusCode::NOT_FOUND, "job tidak ditemukan"),
    }
}

fn validate_create_job_request(request: &CreateJobRequest) -> Result<(), &'static str> {
    let target_url = reqwest::Url::parse(&request.target_url)
        .map_err(|_| "target_url harus berupa URL yang valid")?;
    if !matches!(target_url.scheme(), "http" | "https") {
        return Err("target_url hanya boleh menggunakan skema http atau https");
    }
    if target_url.host_str().is_none() {
        return Err("target_url harus memiliki host");
    }
    if request.parameters.is_empty() {
        return Err("parameters tidak boleh kosong");
    }
    if request.parameters.len() > MAX_PARAMETERS {
        return Err("jumlah parameters melewati batas maksimum");
    }
    if request
        .parameters
        .iter()
        .any(|parameter| parameter.trim().is_empty())
    {
        return Err("nama parameter tidak boleh kosong");
    }
    if request.payload_categories.is_empty() {
        return Err("payload_categories tidak boleh kosong");
    }
    let unique_categories: HashSet<PayloadCategory> =
        request.payload_categories.iter().copied().collect();
    if unique_categories.len() != request.payload_categories.len() {
        return Err("payload_categories tidak boleh duplikat");
    }
    if request.concurrency > MAX_CONCURRENCY {
        return Err("concurrency melewati batas maksimum 50");
    }
    let total_requests = request
        .parameters
        .len()
        .saturating_mul(payloads::count_for(&request.payload_categories));
    if total_requests > MAX_TOTAL_REQUESTS {
        return Err("total request job melewati batas maksimum 500");
    }
    Ok(())
}

fn parse_request_headers(
    headers: &std::collections::BTreeMap<String, String>,
) -> Result<HeaderMap, &'static str> {
    if headers.len() > MAX_REQUEST_HEADERS {
        return Err("jumlah header autentikasi melewati batas maksimum");
    }

    let mut parsed = HeaderMap::with_capacity(headers.len());
    let mut normalized_names = HashSet::new();
    let mut total_bytes = 0_usize;

    for (name, value) in headers {
        let normalized_name = name.to_ascii_lowercase();
        if !normalized_names.insert(normalized_name.clone()) {
            return Err("nama header autentikasi tidak boleh duplikat");
        }

        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| "nama header autentikasi tidak valid")?;
        if RESTRICTED_REQUEST_HEADERS.contains(&normalized_name.as_str()) {
            return Err("header autentikasi tidak boleh mengatur header koneksi atau host");
        }
        if value.len() > MAX_REQUEST_HEADER_VALUE_BYTES {
            return Err("nilai header autentikasi melewati batas maksimum");
        }
        let value = HeaderValue::from_bytes(value.as_bytes())
            .map_err(|_| "nilai header autentikasi tidak valid")?;
        total_bytes = total_bytes
            .saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len());
        if total_bytes > MAX_REQUEST_HEADERS_BYTES {
            return Err("ukuran total header autentikasi melewati batas maksimum");
        }
        parsed.insert(name, value);
    }

    Ok(parsed)
}

fn normalized_concurrency(concurrency: u16) -> u16 {
    if concurrency == 0 {
        DEFAULT_CONCURRENCY
    } else {
        concurrency
    }
}

fn error_response(status: StatusCode, message: &'static str) -> axum::response::Response {
    (
        status,
        Json(ErrorResponse {
            error: message.to_owned(),
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::{body::to_bytes, body::Body, http::Request};
    use chrono::Utc;
    use futures_util::StreamExt;
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{net::TcpListener, sync::broadcast, time::Duration};
    use tokio_tungstenite::tungstenite::Message;
    use tower::ServiceExt;

    use super::*;
    use crate::types::{Finding, PayloadCategory, ProgressUpdate, Severity};

    fn valid_request(authorization_confirmed: bool) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/jobs")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "target_url": "http://127.0.0.1:3000/echo",
                    "parameters": ["q"],
                    "payload_categories": ["xss"],
                    "concurrency": 0,
                    "authorization_confirmed": authorization_confirmed
                })
                .to_string(),
            ))
            .unwrap()
    }

    async fn response_json(response: axum::response::Response) -> Value {
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn seed_job(state: &AppState) -> Uuid {
        let id = Uuid::new_v4();
        let (events, _) = broadcast::channel(128);
        state.jobs.write().await.insert(
            id,
            JobRecord {
                job: Job {
                    id,
                    target_url: "http://127.0.0.1:3000/echo".to_owned(),
                    parameters: vec!["q".to_owned()],
                    payload_categories: vec![PayloadCategory::Xss],
                    concurrency: DEFAULT_CONCURRENCY,
                    status: JobStatus::Pending,
                    progress: JobProgress {
                        total_payloads: 0,
                        sent: 0,
                        findings_count: 0,
                    },
                    created_at: Utc::now().to_rfc3339(),
                },
                findings: Vec::new(),
                events,
                request_headers: HeaderMap::new(),
            },
        );
        id
    }

    #[tokio::test]
    async fn rejects_job_without_authorization_confirmation() {
        let app = router(AppState::new());

        let response = app.oneshot(valid_request(false)).await.unwrap();
        let status = response.status();
        let body = response_json(response).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("authorization_confirmed"));
    }

    #[tokio::test]
    async fn creates_job_and_reads_job_and_findings() {
        let app = router(AppState::new());

        let response = app.clone().oneshot(valid_request(true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let job: Job = serde_json::from_value(response_json(response).await).unwrap();
        assert_eq!(job.status, JobStatus::Pending);
        assert_eq!(job.concurrency, DEFAULT_CONCURRENCY);
        assert_eq!(job.payload_categories, vec![PayloadCategory::Xss]);

        let job_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/jobs/{}", job.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(job_response.status(), StatusCode::OK);

        let findings_response = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/jobs/{}/findings", job.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(findings_response.status(), StatusCode::OK);
        assert_eq!(response_json(findings_response).await, json!([]));
    }

    #[tokio::test]
    async fn rejects_invalid_target_url() {
        let app = router(AppState::new());
        let request = Request::builder()
            .method("POST")
            .uri("/jobs")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "target_url": "file:///etc/passwd",
                    "parameters": ["q"],
                    "payload_categories": ["path_traversal"],
                    "concurrency": 5,
                    "authorization_confirmed": true
                })
                .to_string(),
            ))
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn validates_duplicate_categories_and_request_budget() {
        let mut request = CreateJobRequest {
            target_url: "http://127.0.0.1/echo".to_owned(),
            parameters: vec!["q".to_owned(); 100],
            payload_categories: vec![PayloadCategory::Xss, PayloadCategory::Xss],
            headers: Default::default(),
            concurrency: 5,
            authorization_confirmed: true,
        };
        assert_eq!(
            validate_create_job_request(&request),
            Err("payload_categories tidak boleh duplikat")
        );
        request.payload_categories = vec![
            PayloadCategory::Xss,
            PayloadCategory::Sqli,
            PayloadCategory::Ssti,
        ];
        assert_eq!(
            validate_create_job_request(&request),
            Err("total request job melewati batas maksimum 500")
        );
        request.parameters.truncate(83);
        assert!(validate_create_job_request(&request).is_ok());
    }

    #[test]
    fn rejects_invalid_restricted_duplicate_and_oversized_headers() {
        let mut headers = std::collections::BTreeMap::new();
        headers.insert("Host".to_owned(), "example.test".to_owned());
        assert!(parse_request_headers(&headers).is_err());

        headers.clear();
        headers.insert(
            "Authorization".to_owned(),
            "Bearer secret\r\nX-Injected: yes".to_owned(),
        );
        assert!(parse_request_headers(&headers).is_err());

        headers.clear();
        headers.insert("Authorization".to_owned(), "Bearer one".to_owned());
        headers.insert("authorization".to_owned(), "Bearer two".to_owned());
        assert!(parse_request_headers(&headers).is_err());

        headers.clear();
        headers.insert(
            "X-Large".to_owned(),
            "x".repeat(MAX_REQUEST_HEADER_VALUE_BYTES + 1),
        );
        assert!(parse_request_headers(&headers).is_err());
    }

    #[tokio::test]
    async fn sends_auth_headers_to_target_without_exposing_them_in_job_api() {
        let authorized_calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = authorized_calls.clone();
        let target = Router::new().route(
            "/echo",
            get(move |headers: HeaderMap| {
                let handler_calls = handler_calls.clone();
                async move {
                    let authorized = headers
                        .get("authorization")
                        .is_some_and(|value| value == "Bearer test-secret")
                        && headers
                            .get("cookie")
                            .is_some_and(|value| value == "session=private")
                        && headers
                            .get("x-lab-token")
                            .is_some_and(|value| value == "lab-key");
                    if authorized {
                        handler_calls.fetch_add(1, Ordering::SeqCst);
                    }
                    "target response"
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let target_server =
            tokio::spawn(async move { axum::serve(listener, target).await.unwrap() });

        let state = AppState::new();
        let app = router(state.clone());
        let request = Request::builder()
            .method("POST")
            .uri("/jobs")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "target_url": format!("http://{address}/echo"),
                    "parameters": ["q"],
                    "payload_categories": ["xss"],
                    "headers": {
                        "authorization": "Bearer test-secret",
                        "cookie": "session=private",
                        "x-lab-token": "lab-key"
                    },
                    "concurrency": 1,
                    "authorization_confirmed": true
                })
                .to_string(),
            ))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = response_json(response).await;
        assert!(!created.to_string().contains("test-secret"));
        let job_id: Uuid = serde_json::from_value(created["id"].clone()).unwrap();

        let snapshot_response = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/jobs/{job_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let snapshot = response_json(snapshot_response).await;
        assert!(!snapshot.to_string().contains("test-secret"));
        assert!(snapshot.get("headers").is_none());

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if state.get_job_snapshot(job_id).await.is_some_and(|job| {
                    matches!(job.status, JobStatus::Completed | JobStatus::Failed)
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        assert_eq!(authorized_calls.load(Ordering::SeqCst), 2);
        let (_, remaining_headers) = state.get_job_execution_snapshot(job_id).await.unwrap();
        assert!(remaining_headers.is_empty());
        target_server.abort();
    }

    #[tokio::test]
    async fn worker_publishes_results_before_last_request_starts() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = calls.clone();
        let target = Router::new().route(
            "/echo",
            get(
                move |axum::extract::Query(query): axum::extract::Query<
                    HashMap<String, String>,
                >| {
                    let calls = handler_calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        query.get("q").cloned().unwrap_or_default()
                    }
                },
            ),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, target).await.unwrap() });
        let state = AppState::new();
        let id = seed_job(&state).await;
        {
            let mut jobs = state.jobs.write().await;
            let record = jobs.get_mut(&id).unwrap();
            record.job.target_url = format!("http://{address}/echo");
            record.job.concurrency = 1;
            record.job.parameters = vec!["q".to_owned(); 3];
        }
        let (mut events, _) = state.subscribe(id).await.unwrap();
        let runner_state = state.clone();
        let runner =
            tokio::spawn(async move { crate::fuzzer::worker::run_job(runner_state, id).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let LiveEvent::ProgressUpdate(update) = events.recv().await.unwrap() {
                    if update.sent == 1 {
                        assert!(calls.load(Ordering::SeqCst) < 6, "progress must be live");
                        break;
                    }
                }
            }
            runner.await.unwrap();
        })
        .await
        .unwrap();
        let snapshot = state.get_job_snapshot(id).await.unwrap();
        assert_eq!(snapshot.status, JobStatus::Completed);
        assert_eq!(snapshot.progress.sent, 6);
        assert_eq!(snapshot.progress.total_payloads, 6);
        assert_eq!(snapshot.progress.findings_count, 6);
        assert_eq!(calls.load(Ordering::SeqCst), 6);
        server.abort();
    }

    #[tokio::test]
    async fn post_starts_worker_and_records_request_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // Keep the port reserved while closing every accepted connection.
        let server = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                drop(socket);
            }
        });
        let state = AppState::new();
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "target_url": format!("http://{address}/echo"),
                            "parameters": ["q"], "payload_categories": ["xss"],
                            "concurrency": 1, "authorization_confirmed": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let job: Job = serde_json::from_value(response_json(response).await).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let snapshot = state.get_job_snapshot(job.id).await.unwrap();
                if snapshot.status == JobStatus::Failed {
                    assert_eq!(snapshot.progress.sent, 2);
                    assert_eq!(snapshot.progress.findings_count, 0);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn late_clients_receive_completion_for_completed_and_failed_jobs() {
        for failed in [false, true] {
            let state = AppState::new();
            let job_id = seed_job(&state).await;
            if failed {
                state.publish_failed(job_id).await;
            } else {
                state.publish_completed(job_id).await;
            }
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server_state = state.clone();
            let server = tokio::spawn(async move {
                axum::serve(listener, router(server_state)).await.unwrap();
            });
            let (mut socket, _) =
                tokio_tungstenite::connect_async(format!("ws://{address}/jobs/{job_id}/live"))
                    .await
                    .unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                let Message::Text(payload) = socket.next().await.unwrap().unwrap() else {
                    panic!("expected terminal event");
                };
                let event: Value = serde_json::from_str(&payload).unwrap();
                assert_eq!(event["event"], "job_completed");
                assert!(matches!(
                    socket.next().await.unwrap().unwrap(),
                    Message::Close(_)
                ));
            })
            .await
            .unwrap();
            assert_eq!(
                state.get_job_snapshot(job_id).await.unwrap().status,
                if failed {
                    JobStatus::Failed
                } else {
                    JobStatus::Completed
                }
            );
            server.abort();
        }
    }

    #[tokio::test]
    async fn streams_progress_finding_and_completion_events_over_websocket() {
        let state = AppState::new();
        let job_id = seed_job(&state).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_state = state.clone();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(server_state)).await.unwrap();
        });

        let (mut socket, response) =
            tokio_tungstenite::connect_async(format!("ws://{address}/jobs/{job_id}/live"))
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);

        let finding = Finding {
            id: Uuid::new_v4(),
            category: PayloadCategory::Xss,
            parameter: "q".to_owned(),
            payload_used: "marker".to_owned(),
            evidence: "marker reflected".to_owned(),
            severity: Severity::Medium,
            timestamp: Utc::now().to_rfc3339(),
        };
        assert!(
            state
                .publish_progress(job_id, ProgressUpdate { sent: 1, total: 3 },)
                .await
        );
        assert!(state.publish_finding(job_id, finding).await);
        assert!(state.publish_completed(job_id).await);

        let mut event_names = Vec::new();
        for _ in 0..3 {
            let message = socket.next().await.unwrap().unwrap();
            let Message::Text(payload) = message else {
                panic!("expected a text WebSocket event");
            };
            let event: Value = serde_json::from_str(&payload).unwrap();
            event_names.push(event["event"].as_str().unwrap().to_owned());
        }

        assert_eq!(
            event_names,
            vec![
                "progress_update".to_owned(),
                "finding_detected".to_owned(),
                "job_completed".to_owned()
            ]
        );
        server.abort();
    }
}
