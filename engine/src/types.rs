//! Kontrak data yang dipakai bersama oleh REST API dan WebSocket.
//!
//! Field dan nama enum di sini sengaja memakai `snake_case` agar payload JSON
//! Rust dapat dicerminkan persis oleh `dashboard/src/types/schema.ts`.

// Kontrak ini disiapkan sebelum route memakai seluruh tipe pada tahap pertama.
#![allow(dead_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestMethod {
    #[default]
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectionLocation {
    #[default]
    Query,
    JsonBody,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadCategory {
    Xss,
    Sqli,
    Ssti,
    PathTraversal,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct JobProgress {
    pub total_payloads: u64,
    pub sent: u64,
    pub findings_count: u64,
    #[serde(default)]
    pub failed_count: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RequestFailure {
    pub phase: RequestPhase,
    pub parameter: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<PayloadCategory>,
    pub kind: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestPhase {
    Baseline,
    Payload,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Job {
    pub id: Uuid,
    pub target_url: String,
    pub parameters: Vec<String>,
    pub payload_categories: Vec<PayloadCategory>,
    pub concurrency: u16,
    #[serde(default)]
    pub request_method: RequestMethod,
    #[serde(default)]
    pub injection_location: InjectionLocation,
    #[serde(default)]
    pub baseline_enabled: bool,
    pub status: JobStatus,
    pub progress: JobProgress,
    pub created_at: String,
    #[serde(default)]
    pub failures: Vec<RequestFailure>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Finding {
    pub id: Uuid,
    pub category: PayloadCategory,
    pub parameter: String,
    pub payload_used: String,
    pub evidence: String,
    pub severity: Severity,
    pub timestamp: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProgressUpdate {
    pub sent: u64,
    pub total: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum LiveEvent {
    ProgressUpdate(ProgressUpdate),
    FindingDetected(Finding),
    JobCompleted,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateJobRequest {
    pub target_url: String,
    pub parameters: Vec<String>,
    pub payload_categories: Vec<PayloadCategory>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub concurrency: u16,
    #[serde(default)]
    pub request_method: RequestMethod,
    #[serde(default)]
    pub injection_location: InjectionLocation,
    #[serde(default)]
    pub baseline_enabled: bool,
    #[serde(default)]
    pub json_body: Option<serde_json::Value>,
    #[serde(default)]
    pub authorization_confirmed: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ErrorResponse {
    pub error: String,
}
