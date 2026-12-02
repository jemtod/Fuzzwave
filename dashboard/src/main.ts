import './style.css';
import { createJob, getFindings, getJob, liveUrl } from './api';
import { buildOperationTarget, parseOpenApiJson, type ImportedOperation } from './openapi';
import type { Finding, Job, JobStatus, LiveEvent, PayloadCategory } from './types/schema';

function element<T extends HTMLElement = HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing element: ${id}`);
  return node as T;
}
const form = element<HTMLFormElement>('job-form');
const fields = element<HTMLFieldSetElement>('job-fields');
const start = element<HTMLButtonElement>('start-job');
const target = element<HTMLInputElement>('target');
const parameters = element<HTMLTextAreaElement>('parameters');
const requestHeaders = element<HTMLTextAreaElement>('request-headers');
const openApiFile = element<HTMLInputElement>('openapi-file');
const openApiOperation = element<HTMLSelectElement>('openapi-operation');
const openApiStatus = element<HTMLParagraphElement>('openapi-status');
const concurrency = element<HTMLInputElement>('concurrency');
const authorization = element<HTMLInputElement>('authorization');
const filter = element<HTMLSelectElement>('severity');
const statusText: Record<JobStatus, string> = {
  pending: 'Menunggu', running: 'Berjalan', completed: 'Selesai', failed: 'Gagal',
};
const categoryText: Record<PayloadCategory, string> = {
  xss: 'XSS', sqli: 'SQL injection', ssti: 'SSTI', path_traversal: 'Path traversal',
};
let currentJob: Job | null = null;
let findings: Finding[] = [];
let generation = 0;
let socket: WebSocket | null = null;
let polling: ReturnType<typeof setInterval> | undefined;
let reconnect: ReturnType<typeof setTimeout> | undefined;
let eventRefresh: ReturnType<typeof setTimeout> | undefined;
let retryDelay = 1000;
let busy = false;
let importedOperations: ImportedOperation[] = [];
let waitingForOpenApiBase = false;

function message(id: string, text = '') {
  element(id).textContent = text;
  element(id).hidden = !text;
}
function errorText(error: unknown) {
  return error instanceof Error ? error.message : 'Koneksi gagal. Pastikan engine berjalan lalu coba lagi.';
}
function parameterList() { return parameters.value.split(/[,\n]/).map(p => p.trim()).filter(Boolean); }
function categories() {
  return Array.from(form.querySelectorAll<HTMLInputElement>('input[name="category"]:checked')).map(node => node.value as PayloadCategory);
}
function updateBudget() {
  const total = parameterList().length * categories().length * 2;
  element('budget').textContent = `${total} / 500 request`;
  element('budget').classList.toggle('over-budget', total > 500);
}
function parseRequestHeaders(): Record<string, string> {
  const headers: Record<string, string> = Object.create(null) as Record<string, string>;
  const seen = new Set<string>();
  const restricted = new Set([
    'connection', 'content-length', 'expect', 'host', 'keep-alive',
    'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade',
  ]);
  let totalBytes = 0;
  const encoder = new TextEncoder();

  for (const [index, rawLine] of requestHeaders.value.split(/\r?\n/).entries()) {
    const line = rawLine.trim();
    if (!line) continue;
    const separator = line.indexOf(':');
    if (separator <= 0) throw new Error(`Header baris ${index + 1} harus berformat Nama: nilai.`);
    const name = line.slice(0, separator).trim();
    const value = line.slice(separator + 1).trim();
    const normalizedName = name.toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) {
      throw new Error(`Nama header pada baris ${index + 1} tidak valid.`);
    }
    if (restricted.has(normalizedName)) throw new Error(`Header ${name} tidak boleh diatur di sini.`);
    if (seen.has(normalizedName)) throw new Error(`Header ${name} ditulis lebih dari sekali.`);
    if (encoder.encode(value).length > 8 * 1024) throw new Error(`Nilai header pada baris ${index + 1} terlalu panjang.`);
    seen.add(normalizedName);
    headers[name] = value;
    totalBytes += encoder.encode(name).length + encoder.encode(value).length;
    if (totalBytes > 16 * 1024) throw new Error('Ukuran total header melebihi batas 16 KiB.');
  }
  if (seen.size > 32) throw new Error('Maksimum 32 header per job.');
  return headers;
}

function applyImportedOperation() {
  const operation = importedOperations.find(item => item.id === openApiOperation.value);
  if (!operation) return;
  try {
    target.value = buildOperationTarget(operation, target.value);
    parameters.value = operation.parameters.join(', ');
    updateBudget();
    waitingForOpenApiBase = false;
    openApiStatus.textContent = operation.hasPathParameters
      ? `URL dan ${operation.parameters.length} parameter query diisi. Ganti nilai path seperti {id} sebelum menjalankan job.`
      : `URL dan ${operation.parameters.length} parameter query diisi dari file. Periksa scope target sebelum menjalankan job.`;
  } catch (error) {
    openApiStatus.textContent = error instanceof Error ? error.message : 'Operasi tidak dapat diterapkan.';
    waitingForOpenApiBase = /URL base/i.test(openApiStatus.textContent);
  }
}

openApiFile.addEventListener('change', async () => {
  importedOperations = [];
  waitingForOpenApiBase = false;
  openApiOperation.replaceChildren(new Option('Memuat operasi…', ''));
  openApiOperation.disabled = true;
  openApiStatus.textContent = '';
  const file = openApiFile.files?.[0];
  if (!file) return;
  if (file.size > 2 * 1024 * 1024) {
    openApiStatus.textContent = 'Ukuran file melebihi batas 2 MiB.';
    openApiOperation.replaceChildren(new Option('File terlalu besar', ''));
    return;
  }
  try {
    importedOperations = parseOpenApiJson(await file.text());
    openApiOperation.replaceChildren(new Option('Pilih operasi GET', ''));
    for (const operation of importedOperations) {
      const suffix = operation.summary ? ` — ${operation.summary}` : '';
      const pathHint = operation.hasPathParameters ? ' (isi path param manual)' : '';
      openApiOperation.add(new Option(`GET ${operation.path}${suffix}${pathHint}`, operation.id));
    }
    openApiOperation.disabled = false;
    openApiOperation.value = importedOperations[0].id;
    applyImportedOperation();
  } catch (error) {
    openApiOperation.replaceChildren(new Option('Tidak ada operasi yang dapat dipilih', ''));
    openApiStatus.textContent = error instanceof Error ? error.message : 'File OpenAPI tidak dapat dibaca.';
  }
});
openApiOperation.addEventListener('change', applyImportedOperation);
target.addEventListener('change', () => {
  if (waitingForOpenApiBase) applyImportedOperation();
});
form.addEventListener('input', updateBudget);
form.addEventListener('submit', async event => {
  event.preventDefault();
  message('form-error');
  let url: URL;
  try { url = new URL(target.value); } catch { message('form-error', 'Masukkan URL target yang valid.'); return; }
  const params = parameterList();
  const selected = categories();
  if (!['http:', 'https:'].includes(url.protocol)) { message('form-error', 'URL target harus memakai HTTP atau HTTPS.'); return; }
  if (!params.length || params.length > 100) { message('form-error', 'Masukkan 1 sampai 100 parameter.'); return; }
  if (new Set(params).size !== params.length) { message('form-error', 'Nama parameter tidak boleh duplikat.'); return; }
  if (!selected.length) { message('form-error', 'Pilih setidaknya satu kategori payload.'); return; }
  if (params.length * selected.length * 2 > 500) { message('form-error', 'Total request melebihi 500. Kurangi parameter atau kategori.'); return; }
  if (!authorization.checked) return;
  let headers: Record<string, string>;
  try { headers = parseRequestHeaders(); }
  catch (error) { message('form-error', error instanceof Error ? error.message : 'Header request tidak valid.'); return; }
  fields.disabled = true;
  start.textContent = 'Membuat job…';
  try {
    const job = await createJob({ target_url: url.href, parameters: params, payload_categories: selected,
      headers, concurrency: Number(concurrency.value), authorization_confirmed: true });
    authorization.checked = false;
    requestHeaders.value = '';
    openJob(job);
  } catch (error) { message('form-error', `${errorText(error)} Periksa engine sebelum mencoba ulang pembuatan job.`); }
  finally { fields.disabled = false; start.textContent = 'Jalankan job'; }
});

function stopMonitoring() {
  generation++;
  clearInterval(polling);
  clearTimeout(reconnect);
  clearTimeout(eventRefresh);
  const old = socket;
  socket = null;
  old?.close();
  busy = false;
}
function terminal(job: Job) { return job.status === 'completed' || job.status === 'failed'; }
function openJob(job: Job) {
  stopMonitoring();
  currentJob = job;
  findings = [];
  retryDelay = 1000;
  filter.value = 'all';
  element<HTMLInputElement>('job-id').value = job.id;
  history.replaceState(null, '', `#job=${encodeURIComponent(job.id)}`);
  message('monitor-error');
  message('resume-error');
  renderJob();
  renderFindings();
  const version = generation;
  polling = setInterval(() => void sync(version), 2000);
  connect(version);
  void sync(version);
}
async function sync(version: number) {
  if (version !== generation || busy || !currentJob) return;
  busy = true;
  const id = currentJob.id;
  try {
    // Once status is terminal, its final findings must be fetched afterwards.
    const job = await getJob(id);
    const rows = await getFindings(id);
    if (version !== generation) return;
    currentJob = job;
    findings = rows;
    message('monitor-error');
    renderJob();
    renderFindings();
    if (terminal(job)) {
      clearInterval(polling);
      clearTimeout(reconnect);
      clearTimeout(eventRefresh);
      socket?.close();
      element('live-status').textContent = 'Sinkronisasi selesai';
    }
  } catch (error) {
    if (version === generation) message('monitor-error', `${errorText(error)} Snapshot terakhir tetap ditampilkan; mencoba ulang setiap 2 detik.`);
  } finally { if (version === generation) busy = false; }
}
function connect(version: number) {
  if (version !== generation || !currentJob || terminal(currentJob)) return;
  element('live-status').textContent = 'Menghubungkan live…';
  const connection = new WebSocket(liveUrl(currentJob.id));
  socket = connection;
  connection.onopen = () => {
    if (version !== generation) return;
    retryDelay = 1000;
    element('live-status').textContent = 'WebSocket terhubung';
    void sync(version);
  };
  connection.onmessage = event => {
    if (version !== generation || !currentJob || terminal(currentJob)) return;
    try {
      const update = JSON.parse(event.data) as LiveEvent;
      if (['progress_update', 'finding_detected', 'job_completed'].includes(update.event)) {
        clearTimeout(eventRefresh);
        eventRefresh = setTimeout(() => void sync(version), 50);
      }
    } catch { void sync(version); }
  };
  connection.onclose = () => {
    if (version !== generation || !currentJob || terminal(currentJob)) return;
    element('live-status').textContent = 'Live terputus; memakai REST';
    reconnect = setTimeout(() => connect(version), retryDelay);
    retryDelay = Math.min(retryDelay * 2, 15000);
  };
  connection.onerror = () => connection.close();
}
function renderJob() {
  if (!currentJob) return;
  const job = currentJob;
  element('empty-job').hidden = true;
  element('active-job').hidden = false;
  element('job-target').textContent = job.target_url;
  element('active-id').textContent = job.id;
  element('job-status').textContent = statusText[job.status];
  element('job-status').dataset.status = job.status;
  const progress = element<HTMLProgressElement>('job-progress');
  progress.max = Math.max(job.progress.total_payloads, 1);
  progress.value = job.progress.sent;
  progress.textContent = `${Math.round(100 * progress.value / progress.max)}%`;
  element('progress-text').textContent = `${job.progress.sent} / ${job.progress.total_payloads}`;
  element('job-summary').textContent = job.status === 'failed'
    ? 'Job berakhir dengan kegagalan request. Finding yang terkumpul tetap tersedia.'
    : job.status === 'completed' ? 'Semua request selesai diproses.'
    : `${job.concurrency} worker maksimum. Request gagal juga dihitung setelah selesai diproses.`;
  if (terminal(job)) element('live-status').textContent = 'Sinkronisasi selesai';
}
function renderFindings() {
  const container = element('findings');
  const visible = findings.filter(finding => filter.value === 'all' || finding.severity === filter.value);
  element('finding-count').textContent = `${findings.length}`;
  element('empty-findings').hidden = visible.length > 0;
  element('empty-findings').textContent = findings.length > 0
    ? 'Tidak ada temuan dengan severity yang dipilih.'
    : currentJob && terminal(currentJob) ? 'Tidak ada indikasi yang terdeteksi. Hasil ini tidak membuktikan target bebas kerentanan.'
    : 'Belum ada indikasi temuan. Menunggu respons worker.';
  // Preserve open details and keyboard focus across polling updates.
  const existing = new Map(Array.from(container.querySelectorAll<HTMLDetailsElement>('details')).map(node => [node.dataset.id, node]));
  const keep = new Set(visible.map(finding => finding.id));
  for (const node of existing.values()) if (!keep.has(node.dataset.id!)) node.remove();
  for (const finding of visible) {
    if (existing.has(finding.id)) continue;
    const details = document.createElement('details');
    details.dataset.id = finding.id;
    const summary = document.createElement('summary');
    const severity = document.createElement('span');
    severity.className = 'severity';
    severity.textContent = finding.severity;
    const title = document.createElement('strong');
    title.textContent = categoryText[finding.category] ?? finding.category;
    const param = document.createElement('code');
    param.textContent = finding.parameter;
    summary.append(severity, title, param);
    details.append(summary);
    const body = document.createElement('div');
    body.className = 'finding-body';
    for (const [label, text] of [['Payload', finding.payload_used], ['Evidence', finding.evidence]]) {
      const heading = document.createElement('h4');
      heading.textContent = label;
      const code = document.createElement('pre');
      // Response evidence and payloads must never be interpreted as HTML.
      code.textContent = text;
      body.append(heading, code);
    }
    const time = document.createElement('p');
    time.className = 'help';
    time.textContent = new Date(finding.timestamp).toLocaleString('id-ID');
    body.append(time);
    details.append(body);
    container.append(details);
  }
}
filter.addEventListener('change', renderFindings);
const resume = element<HTMLFormElement>('resume-form');
resume.addEventListener('submit', async event => {
  event.preventDefault();
  message('resume-error');
  const id = element<HTMLInputElement>('job-id').value.trim();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    message('resume-error', 'Masukkan ID job dalam format UUID.'); return;
  }
  const button = resume.querySelector('button')!;
  button.disabled = true;
  button.textContent = 'Membuka…';
  try { openJob(await getJob(id)); }
  catch (error) { message('resume-error', `${errorText(error)} Pastikan ID benar dan engine belum dimulai ulang.`); }
  finally { button.disabled = false; button.textContent = 'Buka job'; }
});
async function checkHealth() {
  try {
    const response = await fetch('/api/health', { signal: AbortSignal.timeout(3000) });
    if (!response.ok || (await response.text()).trim() !== 'ok') throw new Error();
    element('engine-status').textContent = 'Engine terhubung';
  } catch { element('engine-status').textContent = 'Engine tidak terjangkau. Jalankan cargo run.'; }
}
void checkHealth();
setInterval(() => void checkHealth(), 10000);
const saved = new URLSearchParams(location.hash.slice(1)).get('job');
if (saved) {
  element<HTMLInputElement>('job-id').value = saved;
  resume.requestSubmit();
}
window.addEventListener('pagehide', stopMonitoring);
