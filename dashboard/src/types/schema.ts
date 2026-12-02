// Mirrors engine/src/types.rs. Keep snake_case identical to the wire contract.
export type JobStatus = 'pending' | 'running' | 'completed' | 'failed';
export type PayloadCategory = 'xss' | 'sqli' | 'ssti' | 'path_traversal';
export type Severity = 'info' | 'low' | 'medium' | 'high';
export interface JobProgress { total_payloads: number; sent: number; findings_count: number }
export interface Job {
  id: string; target_url: string; parameters: string[];
  payload_categories: PayloadCategory[]; concurrency: number;
  status: JobStatus; progress: JobProgress; created_at: string;
}
export interface Finding {
  id: string; category: PayloadCategory; parameter: string; payload_used: string;
  evidence: string; severity: Severity; timestamp: string;
}
export interface CreateJobRequest {
  target_url: string; parameters: string[]; payload_categories: PayloadCategory[];
  headers: Record<string, string>;
  concurrency: number; authorization_confirmed: boolean;
}
export type LiveEvent =
  | { event: 'progress_update'; data: { sent: number; total: number } }
  | { event: 'finding_detected'; data: Finding }
  | { event: 'job_completed' };
