import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  timeout: 30000,
  use: { baseURL: 'http://127.0.0.1:5174', trace: 'retain-on-failure' },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 1000 } } },
    { name: 'mobile', use: { ...devices['iPhone 13'], defaultBrowserType: 'chromium' } },
  ],
  webServer: [
    { command: 'CARGO_HOME=/tmp/fuzzwave-cargo cargo run -- --bind 127.0.0.1:28080', cwd: '../engine', url: 'http://127.0.0.1:28080/health', timeout: 120000 },
    { command: 'node tests/target.mjs', url: 'http://127.0.0.1:18081/health' },
    { command: 'npm run dev -- --port 5174', env: { FUZZWAVE_ENGINE_URL: 'http://127.0.0.1:28080' }, url: 'http://127.0.0.1:5174', timeout: 30000 },
  ],
});
