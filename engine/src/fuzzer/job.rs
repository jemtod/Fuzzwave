use uuid::Uuid;

use crate::types::{JobStatus, PayloadCategory};

/// Satu unit kerja pada tahap dasar: satu parameter, satu payload, satu URL.
#[derive(Clone, Debug)]
pub struct Job {
    pub id: Uuid,
    pub target_url: String,
    pub parameter: String,
    pub payload_category: PayloadCategory,
    pub payload: String,
    pub status: JobStatus,
}

impl Job {
    pub fn new(
        target_url: impl Into<String>,
        parameter: impl Into<String>,
        payload_category: PayloadCategory,
        payload: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            target_url: target_url.into(),
            parameter: parameter.into(),
            payload_category,
            payload: payload.into(),
            status: JobStatus::Pending,
        }
    }
}
