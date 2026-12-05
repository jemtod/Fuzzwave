import { expect, test, type Page } from '@playwright/test';

async function prepare(page: Page, path = '/echo') {
  await page.goto('/');
  await expect(page.getByText('Engine terhubung', { exact: true })).toBeVisible();
  await page.getByLabel('URL target', { exact: true }).fill(`http://127.0.0.1:18081${path}`);
  await page.getByLabel('Parameter query', { exact: true }).fill('q, search');
  await page.getByLabel('Saya memiliki izin').check();
}

test('creates a real job, streams events, filters findings and restores after reload', async ({ page }, info) => {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await prepare(page);
  await expect(page.locator('#budget')).toHaveText('6 / 500 request');
  let frames = 0;
  page.on('websocket', ws => {
    if (ws.url().includes('/live')) ws.on('framereceived', () => frames++);
  });
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#job-status')).toHaveText('Selesai');
  await expect(page.locator('#progress-text')).toHaveText('6 / 6');
  await expect(page.locator('#finding-count')).toHaveText('4');
  expect(frames).toBeGreaterThan(0);
  await expect(page.getByLabel('Saya memiliki izin')).not.toBeChecked();
  await page.locator('#findings details summary').first().click();
  await expect(page.locator('#findings details').first().locator('pre').first()).toContainText('fuzzwave-xss-marker');
  expect(await page.locator('pre').allTextContents()).toContain('<fuzzwave-xss-marker>');
  expect(await page.locator('fuzzwave-xss-marker').count()).toBe(0);
  await page.waitForTimeout(2200);
  await expect(page.locator('#findings details').first()).toHaveAttribute('open', '');
  await page.getByLabel('Severity', { exact: true }).selectOption('high');
  await expect(page.locator('#empty-findings')).toHaveText('Tidak ada temuan dengan severity yang dipilih.');
  await page.getByLabel('Severity', { exact: true }).selectOption('medium');
  await expect(page.locator('#findings details')).toHaveCount(4);
  await page.getByLabel('Severity', { exact: true }).selectOption('low');
  await expect(page.locator('#findings details')).toHaveCount(0);
  await page.getByLabel('Severity', { exact: true }).selectOption('info');
  await expect(page.locator('#findings details')).toHaveCount(0);
  await page.getByLabel('Severity', { exact: true }).selectOption('all');
  const id = await page.locator('#active-id').textContent();
  await page.reload();
  await expect(page.locator('#finding-count')).toHaveText('4');
  await expect(page.locator('#active-id')).toHaveText(id!);
  await expect(page.locator('#job-history')).toContainText('Selesai');
  await page.getByRole('button', { name: /Buka job .*status Selesai/ }).first().click();
  await expect(page.locator('#active-id')).toHaveText(id!);
  await page.getByRole('button', { name: 'Buka job', exact: true }).click();
  await expect(page.locator('#job-status')).toHaveText('Selesai');
  for (const width of [320, 640, 850, 1280]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  }
  await page.setViewportSize({ width: info.project.name === 'mobile' ? 390 : 1440, height: 1000 });
  await page.screenshot({ path: test.info().outputPath('completed.png'), fullPage: true });
  expect(errors).toEqual([]);
});

test('imports OpenAPI GET query parameters and fills the selected target', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByText('Engine terhubung', { exact: true })).toBeVisible();
  await page.getByText('Isi dari OpenAPI JSON').click();
  const specification = {
    openapi: '3.1.0',
    servers: [{ url: 'http://127.0.0.1:18081' }],
    paths: {
      '/echo': {
        parameters: [{ name: 'q', in: 'query' }],
        get: { summary: 'Echo query', parameters: [{ $ref: '#/components/parameters/Search' }] },
        post: { parameters: [{ name: 'ignored', in: 'query' }] },
      },
      '/quiet': { get: { parameters: [{ name: 'filter', in: 'query' }] } },
    },
    components: { parameters: { Search: { name: 'search', in: 'query' } } },
  };
  await page.locator('#openapi-file').setInputFiles({
    name: 'api.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(specification)),
  });

  const operation = page.getByLabel('Operasi GET dengan parameter query');
  await expect(operation).toBeEnabled();
  await expect(operation.locator('option')).toHaveCount(3);
  await expect(operation.locator('option').nth(1)).toContainText('GET /echo · Echo query');
  await expect(operation.locator('option').nth(2)).toContainText('GET /quiet');
  await expect(page.getByLabel('URL target', { exact: true })).toHaveValue('http://127.0.0.1:18081/echo');
  await expect(page.getByLabel('Parameter query', { exact: true })).toHaveValue('q, search');
  await expect(page.locator('#budget')).toHaveText('6 / 500 request');

  await page.getByLabel('Saya memiliki izin').check();
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#job-status')).toHaveText('Selesai');
  await expect(page.locator('#finding-count')).toHaveText('4');
});

test('sends auth headers to the target and clears them from the dashboard after creation', async ({ page }) => {
  await prepare(page, '/auth-echo');
  await page.getByLabel('Header request (opsional)').fill('Authorization: Bearer e2e-token\nX-Lab-Token: test');
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#job-status')).toHaveText('Selesai');
  await expect(page.locator('#finding-count')).toHaveText('4');
  await expect(page.getByLabel('Header request (opsional)')).toHaveValue('');

  const id = await page.locator('#active-id').textContent();
  const snapshot = await page.evaluate(async jobId => {
    const response = await fetch(`/api/jobs/${jobId}`);
    return response.text();
  }, id!);
  expect(snapshot).not.toContain('e2e-token');
  expect(snapshot).not.toContain('X-Lab-Token');
});

test('uses a non-GET method with JSON body injection and exports results', async ({ page }) => {
  await prepare(page, '/echo-json');
  await page.getByLabel('Metode HTTP').selectOption('post');
  await page.getByLabel('Lokasi payload').selectOption('json_body');
  await expect(page.locator('#json-body-field')).toBeVisible();
  await page.getByLabel('Body JSON awal (opsional)').fill('{"q":"original","keep":true}');
  await page.locator('#parameters').fill('q');
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#job-status')).toHaveText('Selesai');
  await expect(page.locator('#progress-text')).toHaveText('3 / 3');
  await expect(page.locator('#finding-count')).toHaveText('2');
  await expect(page.locator('#job-method')).toContainText('POST · JSON body');

  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Ekspor JSON' }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/^fuzzwave-[0-9a-f-]+\.json$/);
  const id = await page.locator('#active-id').textContent();
  const exported = await page.evaluate(async jobId => {
    const response = await fetch(`/api/jobs/${jobId}/export`);
    return response.json();
  }, id!);
  expect(exported.job.request_method).toBe('post');
  expect(exported.job.injection_location).toBe('json_body');
  expect(exported.findings).toHaveLength(2);
});

test('replaces an existing query parameter and can disable the baseline request', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByText('Engine terhubung', { exact: true })).toBeVisible();
  await page.request.get('http://127.0.0.1:18081/clear-observed');
  await page.getByLabel('URL target', { exact: true }).fill('http://127.0.0.1:18081/replace-test?q=original');
  await page.getByLabel('Parameter query', { exact: true }).fill('q');
  await page.getByLabel('Kirim request baseline tanpa payload untuk membandingkan respons.').uncheck();
  await expect(page.locator('#budget')).toHaveText('2 / 500 request');
  await page.getByLabel('Saya memiliki izin').check();
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#job-status')).toHaveText('Selesai');
  await expect(page.locator('#progress-text')).toHaveText('2 / 2');
  const observedResponse = await page.request.get('http://127.0.0.1:18081/observed');
  const requests = await observedResponse.json();
  expect(requests).toHaveLength(2);
  for (const request of requests) {
    const url = new URL(request.url, 'http://127.0.0.1:18081');
    expect(url.searchParams.getAll('q')).toHaveLength(1);
    expect(url.searchParams.get('q')).not.toBe('original');
  }
});

test('cancels a running job and stores its terminal state in history', async ({ page }) => {
  await prepare(page, '/slow');
  await page.locator('#parameters').fill(Array.from({ length: 20 }, (_, index) => `q${index}`).join(','));
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.getByRole('button', { name: 'Batalkan job' })).toBeEnabled();
  await page.getByRole('button', { name: 'Batalkan job' }).click();
  await expect(page.locator('#job-status')).toHaveText('Dibatalkan', { timeout: 10000 });
  await expect(page.locator('#cancel-job')).toBeDisabled();
  await expect(page.locator('#job-summary')).toContainText('Job dibatalkan');
  await expect(page.locator('#job-history')).toContainText('Dibatalkan');
});

test('reports invalid OpenAPI files and malformed request headers accessibly', async ({ page }) => {
  await prepare(page);
  await page.getByText('Isi dari OpenAPI JSON').click();
  await page.locator('#openapi-file').setInputFiles({
    name: 'broken.json', mimeType: 'application/json', buffer: Buffer.from('{invalid'),
  });
  await expect(page.locator('#openapi-status')).toHaveText('File bukan JSON yang valid.');

  await page.getByLabel('Header request (opsional)').fill('Authorization Bearer missing-colon');
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#form-error')).toContainText('harus berformat Nama: nilai');
  await expect(page.locator('#active-job')).toBeHidden();
});

test('validates categories, duplicate parameters, request limit and explicit authorization', async ({ page }) => {
  await prepare(page);
  await page.getByLabel('XSS', { exact: false }).uncheck();
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#form-error')).toContainText('Pilih setidaknya');
  for (const name of ['XSS', 'SQL injection', 'SSTI', 'Path traversal']) await page.getByLabel(name, { exact: false }).check();
  await page.locator('#parameters').fill(Array.from({ length: 56 }, (_, i) => `q${i}`).join(','));
  await expect(page.locator('#budget')).toHaveText('504 / 500 request');
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#form-error')).toContainText('melebihi batas 500');
  await page.locator('#parameters').fill('q,q');
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#form-error')).toContainText('duplikat');
  await page.locator('#parameters').fill('q');
  await page.locator('#concurrency').fill('51');
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  expect(await page.locator('#concurrency').evaluate((node: HTMLInputElement) => node.validity.rangeOverflow)).toBe(true);
  await page.locator('#concurrency').fill('2');
  await page.getByLabel('Saya memiliki izin').uncheck();
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#active-job')).toBeHidden();
});

test('REST fallback completes a real job when WebSocket is unavailable', async ({ page }) => {
  await page.routeWebSocket('**/api/jobs/*/live', ws => ws.close());
  await prepare(page);
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#job-status')).toHaveText('Selesai', { timeout: 10000 });
  await expect(page.locator('#finding-count')).toHaveText('4');
});

test('shows empty results, failed jobs, invalid and missing job IDs', async ({ page }) => {
  await prepare(page, '/quiet');
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#job-status')).toHaveText('Selesai');
  await expect(page.locator('#empty-findings')).toContainText('Tidak ada indikasi yang terdeteksi');
  await page.locator('#target').fill('http://127.0.0.1:18081/disconnect');
  await page.getByLabel('Saya memiliki izin').check();
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#job-status')).toHaveText('Gagal');
  await expect(page.locator('#job-summary')).toContainText('request gagal');
  await page.locator('#job-id').fill('invalid');
  await page.getByRole('button', { name: 'Buka job', exact: true }).click();
  await expect(page.locator('#resume-error')).toContainText('format UUID');
  await page.locator('#job-id').fill('00000000-0000-0000-0000-000000000000');
  await page.getByRole('button', { name: 'Buka job', exact: true }).click();
  await expect(page.locator('#resume-error')).toContainText('job tidak ditemukan');
});

test('keeps keyboard focus visible and reflows at 200 percent text size', async ({ page }) => {
  await page.goto('/');
  await page.keyboard.press('Tab');
  await expect(page.locator('.skip-link')).toBeFocused();
  await page.keyboard.press('Enter');
  await page.locator('#target').focus();
  expect(await page.locator('#target').evaluate(node => getComputedStyle(node).outlineStyle)).not.toBe('none');
  await page.keyboard.press('Tab');
  await expect(page.getByText('Isi dari OpenAPI JSON')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.locator('#parameters')).toBeFocused();
  await page.locator('html').evaluate(node => node.style.fontSize = '200%');
  await page.setViewportSize({ width: 640, height: 900 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('explains engine outage and failed creation without clearing input', async ({ page }) => {
  await page.route('**/api/**', route => route.abort());
  await page.goto('/');
  await expect(page.locator('#engine-status')).toContainText('Engine tidak terjangkau');
  await page.locator('#target').fill('http://127.0.0.1:18081/echo');
  await page.locator('#parameters').fill('q');
  await page.getByLabel('Saya memiliki izin').check();
  await page.getByRole('button', { name: 'Jalankan job' }).click();
  await expect(page.locator('#form-error')).toBeVisible();
  await expect(page.locator('#target')).toHaveValue('http://127.0.0.1:18081/echo');
  await expect(page.getByRole('button', { name: 'Jalankan job' })).toBeEnabled();
});
