// Mirrors engine/src/types.rs. Keep snake_case identical to the wire contract.
export type JobStatus = 'pending' | 'running' | 'completed' | 'failed' | 'cancelled';
export type PayloadCategory = 'xss' | 'sqli' | 'ssti' | 'path_traversal';
export type Severity = 'info' | 'low' | 'medium' | 'high';
export type RequestMethod = 'get' | 'post' | 'put' | 'patch' | 'delete';
export type InjectionLocation = 'query' | 'json_body';
export interface RequestFailure {
  phase: 'baseline' | 'payload'; parameter: string; category?: PayloadCategory; kind: string;
}
export interface JobProgress {
  total_payloads: number; sent: number; findings_count: number; failed_count: number;
}
export interface Job {
  id: string; target_url: string; parameters: string[];
  payload_categories: PayloadCategory[]; concurrency: number;
  request_method: RequestMethod; injection_location: InjectionLocation; baseline_enabled: boolean;
  status: JobStatus; progress: JobProgress; failures: RequestFailure[]; created_at: string;
}
export interface Finding {
  id: string; category: PayloadCategory; parameter: string; payload_used: string;
  evidence: string; severity: Severity; timestamp: string;
}
export interface CreateJobRequest {
  target_url: string; parameters: string[]; payload_categories: PayloadCategory[];
  headers: Record<string, string>;
  concurrency: number; authorization_confirmed: boolean;
  request_method: RequestMethod; injection_location: InjectionLocation;
  baseline_enabled: boolean; json_body?: Record<string, unknown>;
}
export interface EngineCapabilities {
  payload_categories: Array<{ category: PayloadCategory; payload_count: number }>;
  limits: {
    max_parameters: number; max_total_requests: number; max_concurrency: number;
    timeout_seconds: number; response_body_bytes: number; per_job_interval_ms: number;
    global_concurrency: number; global_job_concurrency: number;
    global_interval_ms: number; max_jobs: number;
    max_json_body_bytes: number;
  };
}
export interface JobExport { job: Job; findings: Finding[] }
export type LiveEvent =
  | { event: 'progress_update'; data: { sent: number; total: number } }
  | { event: 'finding_detected'; data: Finding }
  | { event: 'job_completed' };
