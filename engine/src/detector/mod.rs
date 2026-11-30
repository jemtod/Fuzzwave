//! Detector murni: hanya menerima response yang sudah tersedia dan tidak
//! melakukan request jaringan.

#![allow(dead_code)]

use crate::types::Severity;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Detection {
    pub evidence: String,
    pub severity: Severity,
}

impl Detection {
    pub(crate) fn new(evidence: impl Into<String>, severity: Severity) -> Self {
        Self {
            evidence: evidence.into(),
            severity,
        }
    }
}

pub mod error_based;
pub mod path_traversal;
pub mod reflection;
