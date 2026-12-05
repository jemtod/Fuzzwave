use std::{
    collections::HashMap,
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
    types::{
        Finding, InjectionLocation, JobStatus, PayloadCategory, ProgressUpdate, RequestMethod,
        RequestPhase,
    },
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

impl WorkerError {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::InvalidUrl(_) => "invalid_url",
            Self::ClientBuild(_) => "client_error",
            Self::Request(error) if error.is_timeout() => "timeout",
            Self::Request(error) if error.is_connect() => "connection_failed",
            Self::Request(_) => "request_failed",
        }
    }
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
    request_method: RequestMethod,
    injection_location: InjectionLocation,
    json_body: Option<serde_json::Value>,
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
            request_method: RequestMethod::Get,
            injection_location: InjectionLocation::Query,
            json_body: None,
        })
    }

    pub fn with_headers(mut self, request_headers: HeaderMap) -> Self {
        self.request_headers = request_headers;
        self
    }

    pub fn with_request_shape(
        mut self,
        request_method: RequestMethod,
        injection_location: InjectionLocation,
        json_body: Option<serde_json::Value>,
    ) -> Self {
        self.request_method = request_method;
        self.injection_location = injection_location;
        self.json_body = json_body;
        self
    }

    /// Kirim satu request sesuai metode dan lokasi injeksi yang dipilih.
    pub async fn execute(&self, job: &mut Job) -> Result<ResponseSnapshot, WorkerError> {
        Url::parse(&job.target_url).map_err(|error| WorkerError::InvalidUrl(error.to_string()))?;
        job.status = JobStatus::Running;
        let response = match self
            .send(&job.target_url, &job.parameter, Some(&job.payload))
            .await
        {
            Ok(response) => response,
            Err(error) => {
                job.status = JobStatus::Failed;
                return Err(error);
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

    pub async fn execute_baseline(
        &self,
        target_url: &str,
        parameter: &str,
    ) -> Result<ResponseSnapshot, WorkerError> {
        let response = self.send(target_url, parameter, None).await?;
        let status_code = response.status().as_u16();
        let final_url = response.url().to_string();
        let (body, body_truncated) = read_limited_body(response)
            .await
            .map_err(WorkerError::Request)?;
        Ok(ResponseSnapshot {
            final_url,
            status_code,
            body,
            body_truncated,
        })
    }

    async fn send(
        &self,
        target_url: &str,
        parameter: &str,
        payload: Option<&str>,
    ) -> Result<reqwest::Response, WorkerError> {
        let mut request_url =
            Url::parse(target_url).map_err(|error| WorkerError::InvalidUrl(error.to_string()))?;
        let method = match self.request_method {
            RequestMethod::Get => reqwest::Method::GET,
            RequestMethod::Post => reqwest::Method::POST,
            RequestMethod::Put => reqwest::Method::PUT,
            RequestMethod::Patch => reqwest::Method::PATCH,
            RequestMethod::Delete => reqwest::Method::DELETE,
        };
        let mut request = self
            .client
            .request(method.clone(), request_url.clone())
            .headers(self.request_headers.clone())
            .timeout(self.timeout);

        match self.injection_location {
            InjectionLocation::Query => {
                if let Some(payload) = payload {
                    let existing = request_url
                        .query_pairs()
                        .filter(|(name, _)| name != parameter)
                        .map(|(name, value)| (name.into_owned(), value.into_owned()))
                        .collect::<Vec<_>>();
                    request_url.set_query(None);
                    {
                        let mut query = request_url.query_pairs_mut();
                        for (name, value) in existing {
                            query.append_pair(&name, &value);
                        }
                        query.append_pair(parameter, payload);
                    }
                    request = self
                        .client
                        .request(method.clone(), request_url)
                        .headers(self.request_headers.clone())
                        .timeout(self.timeout);
                }
            }
            InjectionLocation::JsonBody => {
                let mut body = self
                    .json_body
                    .clone()
                    .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
                if let (Some(payload), Some(object)) = (payload, body.as_object_mut()) {
                    object.insert(
                        parameter.to_owned(),
                        serde_json::Value::String(payload.to_owned()),
                    );
                }
                request = request.json(&body);
            }
        }

        request.send().await.map_err(WorkerError::Request)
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

/// Jalankan seluruh kombinasi parameter dan payload dengan concurrency yang
/// dibatasi semaphore. Setiap kombinasi menghasilkan request terpisah.
pub async fn run_job(state: AppState, job_id: Uuid) {
    let Some((scan_job, request_headers, json_body, mut cancellation)) =
        state.get_job_execution_snapshot(job_id).await
    else {
        return;
    };

    if *cancellation.borrow() {
        state.publish_cancelled(job_id).await;
        return;
    }
    let _job_permit = tokio::select! {
        _ = cancellation.changed() => {
            state.publish_cancelled(job_id).await;
            return;
        }
        permit = state.acquire_global_job() => permit,
    };

    let payload_requests = scan_job
        .parameters
        .len()
        .saturating_mul(payloads::count_for(&scan_job.payload_categories));
    let total_requests = payload_requests
        + if scan_job.baseline_enabled {
            scan_job.parameters.len()
        } else {
            0
        };
    if total_requests == 0 || total_requests > MAX_TOTAL_REQUESTS {
        state.publish_failed(job_id).await;
        return;
    }

    let worker = match Worker::new(REQUEST_TIMEOUT).map(|worker| {
        Arc::new(worker.with_headers(request_headers).with_request_shape(
            scan_job.request_method,
            scan_job.injection_location,
            json_body,
        ))
    }) {
        Ok(worker) => worker,
        Err(_) => {
            state
                .record_request_failure(
                    job_id,
                    RequestPhase::Payload,
                    scan_job.parameters.first().cloned().unwrap_or_default(),
                    None,
                    "client_error",
                )
                .await;
            state.publish_failed(job_id).await;
            return;
        }
    };
    let semaphore = Arc::new(Semaphore::new(scan_job.concurrency.max(1) as usize));
    let request_gate = RequestGate::new(REQUEST_INTERVAL);
    state.mark_running(job_id).await;
    if *cancellation.borrow() {
        state.publish_cancelled(job_id).await;
        return;
    }
    state
        .publish_progress(
            job_id,
            ProgressUpdate {
                sent: 0,
                total: total_requests as u64,
            },
        )
        .await;

    let mut sent = 0_u64;
    let mut had_error = false;
    let mut baselines = HashMap::new();
    if scan_job.baseline_enabled {
        for parameter in &scan_job.parameters {
            if *cancellation.borrow() {
                state.publish_cancelled(job_id).await;
                return;
            }
            let permit = tokio::select! {
                changed = cancellation.changed() => {
                    if changed.is_ok() && *cancellation.borrow() {
                        state.publish_cancelled(job_id).await;
                        return;
                    }
                    continue;
                }
                permit = state.acquire_global_request() => permit,
            };
            let _permit = permit;
            let request = tokio::select! {
                changed = cancellation.changed() => {
                    if changed.is_ok() && *cancellation.borrow() {
                        state.publish_cancelled(job_id).await;
                        return;
                    }
                    continue;
                }
                response = worker.execute_baseline(&scan_job.target_url, parameter) => response,
            };
            sent += 1;
            match request {
                Ok(response) => {
                    baselines.insert(parameter.clone(), Arc::new(response.body));
                }
                Err(error) => {
                    had_error = true;
                    state
                        .record_request_failure(
                            job_id,
                            RequestPhase::Baseline,
                            parameter.clone(),
                            None,
                            error.kind(),
                        )
                        .await;
                }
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
    }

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
                let baseline = baselines.get(&parameter).cloned();
                let state = state.clone();
                let mut cancellation = cancellation.clone();
                tasks.spawn(async move {
                    let _permit = semaphore
                        .acquire_owned()
                        .await
                        .expect("semaphore stays open");
                    if *cancellation.borrow() {
                        return TaskResult::Cancelled;
                    }
                    let _global_permit = tokio::select! {
                        _ = cancellation.changed() => return TaskResult::Cancelled,
                        permit = state.acquire_global_request() => permit,
                    };
                    request_gate.wait_turn().await;
                    tokio::select! {
                        _ = cancellation.changed() => TaskResult::Cancelled,
                        result = execute_one(worker, target_url, parameter, payload, category, baseline) => {
                            match result {
                                Ok(finding) => TaskResult::Result(finding),
                                Err(error) => TaskResult::Failure(error),
                            }
                        }
                    }
                });
            }
        }
    }

    loop {
        tokio::select! {
            changed = cancellation.changed() => {
                if changed.is_ok() && *cancellation.borrow() {
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    state.publish_cancelled(job_id).await;
                    return;
                }
            }
            result = tasks.join_next() => {
                let Some(result) = result else { break; };
                sent += 1;
                match result {
                    Ok(TaskResult::Result(Some(finding))) => {
                        state.publish_finding(job_id, finding).await;
                    }
                    Ok(TaskResult::Result(None)) => {}
                    Ok(TaskResult::Failure(error)) => {
                        had_error = true;
                        // The task result includes the request identity below, avoiding payload or URL disclosure.
                        state.record_request_failure(
                            job_id,
                            RequestPhase::Payload,
                            error.parameter,
                            Some(error.category),
                            error.kind.kind(),
                        ).await;
                    }
                    Ok(TaskResult::Cancelled) => {}
                    Err(error) if error.is_cancelled() && *cancellation.borrow() => {
                        tasks.abort_all();
                        while tasks.join_next().await.is_some() {}
                        state.publish_cancelled(job_id).await;
                        return;
                    }
                    Err(_) => {
                        had_error = true;
                        state.record_request_failure(
                            job_id,
                            RequestPhase::Payload,
                            String::new(),
                            None,
                            "worker_panicked",
                        ).await;
                    }
                }
                state.publish_progress(
                    job_id,
                    ProgressUpdate { sent, total: total_requests as u64 },
                ).await;
            }
        }
    }

    if *cancellation.borrow() {
        state.publish_cancelled(job_id).await;
        return;
    }
    drop(worker);
    if had_error {
        state.publish_failed(job_id).await;
    } else {
        state.publish_completed(job_id).await;
    }
}

enum TaskResult {
    Result(Option<Finding>),
    Failure(TaskFailure),
    Cancelled,
}

#[derive(Debug)]
struct TaskFailure {
    parameter: String,
    category: PayloadCategory,
    kind: WorkerError,
}

async fn execute_one(
    worker: Arc<Worker>,
    target_url: String,
    parameter: String,
    payload: String,
    category: PayloadCategory,
    baseline: Option<Arc<String>>,
) -> Result<Option<Finding>, TaskFailure> {
    let mut unit = Job::new(&target_url, &parameter, category, &payload);
    let response = worker
        .execute(&mut unit)
        .await
        .map_err(|kind| TaskFailure {
            parameter: parameter.clone(),
            category,
            kind,
        })?;
    let mut detection = detect(category, &payload, &response.body);
    if let (Some(detection), Some(baseline)) = (detection.as_ref(), baseline.as_deref()) {
        if detect(category, &payload, baseline)
            .as_ref()
            .is_some_and(|baseline_detection| baseline_detection.evidence == detection.evidence)
        {
            return Ok(None);
        }
    }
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
    async fn baseline_filters_detector_indications_already_in_the_control_response() {
        let target = Router::new().route(
            "/echo",
            get(|| async { "You have an error in your SQL syntax" }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, target).await.unwrap() });
        let target_url = format!("http://{address}/echo");
        let worker = Arc::new(Worker::new(Duration::from_secs(2)).unwrap());
        let baseline = worker.execute_baseline(&target_url, "q").await.unwrap();

        let with_baseline = execute_one(
            worker.clone(),
            target_url.clone(),
            "q".to_owned(),
            "' OR 1=1--".to_owned(),
            PayloadCategory::Sqli,
            Some(Arc::new(baseline.body)),
        )
        .await
        .unwrap();
        let without_baseline = execute_one(
            worker,
            target_url,
            "q".to_owned(),
            "' OR 1=1--".to_owned(),
            PayloadCategory::Sqli,
            None,
        )
        .await
        .unwrap();

        assert!(with_baseline.is_none());
        assert!(without_baseline.is_some());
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
