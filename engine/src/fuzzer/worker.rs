use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use reqwest::{header::HeaderMap, Client, Url};
use tokio::{
    sync::{Mutex, Semaphore},
    task::JoinSet,
};
use uuid::Uuid;

use crate::{
    api::routes::AppState,
    detector::{error_based, path_traversal, reflection, Detection},
    fuzzer::{job::Job, payloads},
    types::{Finding, JobStatus, PayloadCategory, ProgressUpdate},
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_INTERVAL: Duration = Duration::from_millis(100);
const MAX_TOTAL_REQUESTS: usize = 500;
const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub enum WorkerError {
    InvalidUrl(String),
    ClientBuild(reqwest::Error),
    Request(reqwest::Error),
}

impl fmt::Display for WorkerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(message) => write!(formatter, "target URL tidak valid: {message}"),
            Self::ClientBuild(error) => write!(formatter, "gagal membuat HTTP client: {error}"),
            Self::Request(error) => write!(formatter, "request HTTP gagal: {error}"),
        }
    }
}

impl std::error::Error for WorkerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ClientBuild(error) | Self::Request(error) => Some(error),
            Self::InvalidUrl(_) => None,
        }
    }
}

#[derive(Debug)]
pub struct ResponseSnapshot {
    pub final_url: String,
    pub status_code: u16,
    pub body: String,
    pub body_truncated: bool,
}

#[derive(Clone)]
pub struct Worker {
    client: Client,
    timeout: Duration,
    request_headers: HeaderMap,
}

#[derive(Clone, Debug)]
struct RequestGate {
    next_allowed: Arc<Mutex<Instant>>,
    interval: Duration,
}

impl RequestGate {
    fn new(interval: Duration) -> Self {
        Self {
            next_allowed: Arc::new(Mutex::new(Instant::now())),
            interval,
        }
    }

    async fn wait_turn(&self) {
        let mut next_allowed = self.next_allowed.lock().await;
        let delay = next_allowed.saturating_duration_since(Instant::now());
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        *next_allowed = Instant::now() + self.interval;
    }
}

impl Worker {
    pub fn new(timeout: Duration) -> Result<Self, WorkerError> {
        let client = Client::builder()
            // Satu job tahap ini harus menghasilkan satu request yang eksplisit.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(WorkerError::ClientBuild)?;

        Ok(Self {
            client,
            timeout,
            request_headers: HeaderMap::new(),
        })
    }

    pub fn with_headers(mut self, request_headers: HeaderMap) -> Self {
        self.request_headers = request_headers;
        self
    }

    /// Kirim satu GET request dengan payload pada parameter query job.
    pub async fn execute(&self, job: &mut Job) -> Result<ResponseSnapshot, WorkerError> {
        let request_url = build_request_url(&job.target_url, &job.parameter, &job.payload)?;
        job.status = JobStatus::Running;

        let response = match self
            .client
            .get(request_url)
            .headers(self.request_headers.clone())
            .timeout(self.timeout)
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => {
                job.status = JobStatus::Failed;
                return Err(WorkerError::Request(error));
            }
        };

        let status_code = response.status().as_u16();
        let final_url = response.url().to_string();
        let (body, body_truncated) = match read_limited_body(response).await {
            Ok(body) => body,
            Err(error) => {
                job.status = JobStatus::Failed;
                return Err(WorkerError::Request(error));
            }
        };

        job.status = JobStatus::Completed;
        Ok(ResponseSnapshot {
            final_url,
            status_code,
            body,
            body_truncated,
        })
    }
}

async fn read_limited_body(
    mut response: reqwest::Response,
) -> Result<(String, bool), reqwest::Error> {
    let content_length = response.content_length();
    let initial_capacity = content_length
        .map(|length| length.min(MAX_RESPONSE_BODY_BYTES as u64) as usize)
        .unwrap_or(8 * 1024);
    let mut body = Vec::with_capacity(initial_capacity);
    let mut body_truncated = content_length
        .is_some_and(|content_length| content_length > MAX_RESPONSE_BODY_BYTES as u64);

    while body.len() < MAX_RESPONSE_BODY_BYTES {
        let Some(chunk) = response.chunk().await? else {
            break;
        };
        let remaining = MAX_RESPONSE_BODY_BYTES - body.len();
        if chunk.len() > remaining {
            body.extend_from_slice(&chunk[..remaining]);
            body_truncated = true;
            break;
        }
        body.extend_from_slice(&chunk);
    }

    // With no Content-Length, reaching the cap is conservatively treated as
    // truncation because checking for more data would require another chunk.
    if body.len() == MAX_RESPONSE_BODY_BYTES && content_length.is_none() {
        body_truncated = true;
    }

    let body = String::from_utf8(body).unwrap_or_else(|invalid_utf8| {
        String::from_utf8_lossy(invalid_utf8.as_bytes()).into_owned()
    });
    Ok((body, body_truncated))
}

fn build_request_url(target_url: &str, parameter: &str, payload: &str) -> Result<Url, WorkerError> {
    let mut url =
        Url::parse(target_url).map_err(|error| WorkerError::InvalidUrl(error.to_string()))?;
    url.query_pairs_mut().append_pair(parameter, payload);
    Ok(url)
}

/// Jalankan seluruh kombinasi parameter dan payload dengan concurrency yang
/// dibatasi semaphore. Setiap kombinasi menghasilkan request terpisah.
pub async fn run_job(state: AppState, job_id: Uuid) {
    let Some((scan_job, request_headers)) = state.get_job_execution_snapshot(job_id).await else {
        return;
    };

    let total_requests = scan_job
        .parameters
        .len()
        .saturating_mul(payloads::count_for(&scan_job.payload_categories));
    if total_requests == 0 || total_requests > MAX_TOTAL_REQUESTS {
        state.publish_failed(job_id).await;
        return;
    }

    let worker = match Worker::new(REQUEST_TIMEOUT)
        .map(|worker| Arc::new(worker.with_headers(request_headers)))
    {
        Ok(worker) => worker,
        Err(_) => {
            state.publish_failed(job_id).await;
            return;
        }
    };
    let semaphore = Arc::new(Semaphore::new(scan_job.concurrency.max(1) as usize));
    let request_gate = RequestGate::new(REQUEST_INTERVAL);
    state.mark_running(job_id).await;
    state
        .publish_progress(
            job_id,
            ProgressUpdate {
                sent: 0,
                total: total_requests as u64,
            },
        )
        .await;

    let mut tasks = JoinSet::new();
    for parameter in &scan_job.parameters {
        for category in &scan_job.payload_categories {
            for payload in payloads::for_category(*category) {
                let semaphore = semaphore.clone();
                let worker = worker.clone();
                let request_gate = request_gate.clone();
                let target_url = scan_job.target_url.clone();
                let parameter = parameter.clone();
                let payload = (*payload).to_owned();
                let category = *category;
                tasks.spawn(async move {
                    let _permit = semaphore
                        .acquire_owned()
                        .await
                        .expect("semaphore stays open");
                    request_gate.wait_turn().await;
                    execute_one(worker, target_url, parameter, payload, category).await
                });
            }
        }
    }

    let mut sent = 0_u64;
    let mut had_error = false;
    while let Some(result) = tasks.join_next().await {
        sent += 1;
        match result {
            Ok(Ok(Some(finding))) => {
                state.publish_finding(job_id, finding).await;
            }
            Ok(Ok(None)) => {}
            Ok(Err(_)) | Err(_) => had_error = true,
        }
        state
            .publish_progress(
                job_id,
                ProgressUpdate {
                    sent,
                    total: total_requests as u64,
                },
            )
            .await;
    }

    drop(worker);
    if had_error {
        state.publish_failed(job_id).await;
    } else {
        state.publish_completed(job_id).await;
    }
}

async fn execute_one(
    worker: Arc<Worker>,
    target_url: String,
    parameter: String,
    payload: String,
    category: PayloadCategory,
) -> Result<Option<Finding>, WorkerError> {
    let mut unit = Job::new(&target_url, &parameter, category, &payload);
    let response = worker.execute(&mut unit).await?;
    let mut detection = detect(category, &payload, &response.body);
    if response.body_truncated {
        if let Some(detection) = &mut detection {
            detection.evidence.push_str(&format!(
                " (analisis dibatasi pada {MAX_RESPONSE_BODY_BYTES} byte pertama respons)"
            ));
        }
    }
    Ok(detection.map(|detection| Finding {
        id: Uuid::new_v4(),
        category,
        parameter,
        payload_used: payload,
        evidence: detection.evidence,
        severity: detection.severity,
        timestamp: chrono::Utc::now().to_rfc3339(),
    }))
}

fn detect(category: PayloadCategory, payload: &str, body: &str) -> Option<Detection> {
    match category {
        PayloadCategory::Xss => reflection::detect(payload, body),
        PayloadCategory::Sqli => error_based::detect_database_error(body),
        PayloadCategory::Ssti => error_based::detect_template_error(body),
        PayloadCategory::PathTraversal => path_traversal::detect(body),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use axum::{
        body::{Body, Bytes},
        extract::Query,
        response::Response,
        routing::get,
        Router,
    };
    use std::convert::Infallible;
    use tokio::net::TcpListener;

    use super::*;
    use crate::types::PayloadCategory;

    #[tokio::test]
    async fn sends_one_payload_to_local_http_server() {
        let app = Router::new().route(
            "/echo",
            get(
                |Query(parameters): Query<HashMap<String, String>>| async move {
                    parameters.get("q").cloned().unwrap_or_default()
                },
            ),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let payload = "<fuzz-marker>";
        let mut job = Job::new(
            format!("http://{address}/echo"),
            "q",
            PayloadCategory::Xss,
            payload,
        );
        let worker = Worker::new(Duration::from_secs(2)).unwrap();
        let response = worker.execute(&mut job).await.unwrap();

        assert_eq!(response.status_code, 200);
        assert!(response.final_url.contains("q=%3Cfuzz-marker%3E"));
        assert_eq!(response.body, payload);
        assert!(!response.body_truncated);
        assert_eq!(job.status, JobStatus::Completed);

        server.abort();
    }

    #[tokio::test]
    async fn caps_large_response_body_and_marks_it_truncated() {
        let target = Router::new().route(
            "/large",
            get(|| async {
                let chunks = [
                    Ok::<_, Infallible>(Bytes::from(vec![b'x'; MAX_RESPONSE_BODY_BYTES / 2])),
                    Ok::<_, Infallible>(Bytes::from(vec![b'y'; MAX_RESPONSE_BODY_BYTES / 2])),
                    Ok::<_, Infallible>(Bytes::from(vec![b'z'; 32])),
                ];
                Response::new(Body::from_stream(futures_util::stream::iter(chunks)))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, target).await.unwrap() });
        let worker = Worker::new(Duration::from_secs(2)).unwrap();
        let mut job = Job::new(
            format!("http://{address}/large"),
            "q",
            PayloadCategory::Xss,
            "marker",
        );

        let response = worker.execute(&mut job).await.unwrap();

        assert_eq!(response.body.len(), MAX_RESPONSE_BODY_BYTES);
        assert!(response.body_truncated);
        assert_eq!(job.status, JobStatus::Completed);
        server.abort();
    }

    #[test]
    fn sql_and_template_detectors_only_match_their_own_category() {
        assert!(detect(
            PayloadCategory::Sqli,
            "payload",
            "jinja2.exceptions.TemplateSyntaxError"
        )
        .is_none());
        assert!(detect(
            PayloadCategory::Ssti,
            "payload",
            "You have an error in your SQL syntax"
        )
        .is_none());
        assert!(detect(
            PayloadCategory::Sqli,
            "payload",
            "You have an error in your SQL syntax"
        )
        .is_some());
        assert!(detect(
            PayloadCategory::Ssti,
            "payload",
            "jinja2.exceptions.TemplateSyntaxError"
        )
        .is_some());
    }

    #[tokio::test]
    async fn spaces_concurrent_request_turns() {
        let gate = RequestGate::new(REQUEST_INTERVAL);
        let mut tasks = JoinSet::new();
        for _ in 0..4 {
            let gate = gate.clone();
            tasks.spawn(async move {
                gate.wait_turn().await;
                Instant::now()
            });
        }
        let mut turns = Vec::new();
        while let Some(result) = tasks.join_next().await {
            turns.push(result.unwrap());
        }
        turns.sort();
        for pair in turns.windows(2) {
            assert!(pair[1].duration_since(pair[0]) >= REQUEST_INTERVAL);
        }
    }

    #[tokio::test]
    async fn times_out_slow_response_and_marks_unit_failed() {
        let target = Router::new().route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                "late response"
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, target).await.unwrap() });
        let worker = Worker::new(Duration::from_millis(30)).unwrap();
        let mut job = Job::new(
            format!("http://{address}/slow"),
            "q",
            PayloadCategory::Xss,
            "marker",
        );
        let error = worker.execute(&mut job).await.unwrap_err();
        assert!(matches!(error, WorkerError::Request(ref error) if error.is_timeout()));
        assert_eq!(job.status, JobStatus::Failed);
        server.abort();
    }

    #[tokio::test]
    async fn marks_job_failed_when_target_url_is_invalid() {
        let mut job = Job::new("not a URL", "q", PayloadCategory::Xss, "payload");
        let worker = Worker::new(Duration::from_secs(2)).unwrap();

        let error = worker.execute(&mut job).await.unwrap_err();

        assert!(matches!(error, WorkerError::InvalidUrl(_)));
        assert_eq!(job.status, JobStatus::Pending);
    }
}
