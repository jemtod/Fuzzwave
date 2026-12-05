import type { CreateJobRequest, EngineCapabilities, Finding, Job, JobExport } from './types/schema';

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(`/api${path}`, { ...options, signal: AbortSignal.timeout(8000) });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(body?.error ?? `Engine merespons HTTP ${response.status}. Coba lagi.`);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export const createJob = (job: CreateJobRequest) => request<Job>('/jobs', {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(job),
});
export const getJob = (id: string) => request<Job>(`/jobs/${encodeURIComponent(id)}`);
export const getFindings = (id: string) => request<Finding[]>(`/jobs/${encodeURIComponent(id)}/findings`);
export const getJobs = () => request<Job[]>('/jobs');
export const getCapabilities = () => request<EngineCapabilities>('/capabilities');
export const cancelJob = (id: string) => request<void>(`/jobs/${encodeURIComponent(id)}`, { method: 'DELETE' });
export const exportJob = (id: string) => request<JobExport>(`/jobs/${encodeURIComponent(id)}/export`);
export function liveUrl(id: string): string {
  const url = new URL(`/api/jobs/${encodeURIComponent(id)}/live`, location.href);
  url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return url.href;
}
