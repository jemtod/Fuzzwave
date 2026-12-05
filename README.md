# Fuzzwave

Fuzzwave is a local HTTP parameter testing tool. Its Rust engine sends payloads
through query parameters or JSON bodies, inspects responses, and records
potential findings.
The dashboard displays progress and evidence through REST API snapshots and
WebSocket events.

Use it for initial checks of reflected input, database or template error
messages, and system file content markers. Detector results are **indications**,
not confirmed vulnerabilities. Verify each finding manually.

> Test only systems you own or have explicit permission to assess.
> Creating a job requires `authorization_confirmed: true`.

## Features

- Worker pool with configurable concurrency.
- Import GET endpoints and query parameter names from OpenAPI 3.x JSON.
- GET, POST, PUT, PATCH, and DELETE requests with query or JSON body injection.
- Optional baseline requests to filter indications already present in normal responses.
- Optional per-job request headers for authenticated targets.
- Payload catalogs for `xss`, `sqli`, `ssti`, and `path_traversal`.
- Response checks for reflected payloads, error messages, and file content markers.
- Dashboard for creating jobs, tracking progress, filtering severity, and inspecting evidence.
- Live WebSocket updates with REST snapshot fallback.
- Persistent job history, job cancellation, and JSON result exports.
- Automated tests using local HTTP test servers.

### Detection categories

| Category | What it checks | Interpretation limits |
| --- | --- | --- |
| `xss` | Payload reflection in the response body | Reflected input does not prove JavaScript execution. |
| `sqli` | Database error message patterns | Error messages do not prove exploitable SQL injection. |
| `ssti` | Template error message patterns | The detector does not confirm template expression evaluation. |
| `path_traversal` | Unix or Windows file content markers | Compare findings with the target's normal behavior. |

## Requirements

- A Rust toolchain with `cargo`.
- Node.js 22.12+ or 24+ and npm for the dashboard.
- Python 3 only for the optional local lab example below.
- Playwright Chromium only for browser tests.

## Installation and startup

Clone the project:

```bash
git clone https://github.com/jemtod/Fuzzwave.git
cd Fuzzwave
```

Start the engine in the first terminal:

```bash
cd engine
cargo run --release
```

The engine listens at `http://127.0.0.1:8080`. Check it from another terminal:

```bash
curl http://127.0.0.1:8080/health
# ok
```

Start the dashboard in a second terminal, from the project root:

```bash
cd dashboard
npm ci
npm run dev
```

Open **http://127.0.0.1:5173** in your browser. By default, both the dashboard
and the engine bind to loopback only.

## Using the dashboard

The dashboard currently uses Indonesian labels. The instructions below include
those labels so you can identify the controls.

1. Enter an authorized HTTP or HTTPS endpoint in **URL target** (target URL),
   or open **Isi dari OpenAPI JSON** to load an operation.
2. For OpenAPI import, select a JSON OpenAPI 3.x file and a GET operation. The
   file is parsed in the browser; only inline/local query parameter definitions
   are imported. Replace any `{path_parameter}` value manually and check the
   resulting target URL before starting the job.
3. Enter query parameter names in **Parameter query**, separated by commas or
   newlines, such as `q, search`.
4. Select the HTTP method and whether the payload goes into the query or a JSON
   body. JSON body injection replaces a top-level field matching the parameter
   name. Query injection replaces a same-named value and preserves other keys.
5. Keep baseline comparison enabled to send one control request per parameter.
   It suppresses a finding when the same detector indication also appears in
   that parameter's baseline response.
6. Optionally add request headers one per line, such as `Authorization: Bearer …`
   or `Cookie: session=…`. They are sent to the selected target for this job.
7. Select payload categories and concurrency.
8. Check the estimated request count and select the authorization checkbox.
9. Select **Jalankan job** (run job).
10. Watch the job status and progress in the results panel. Filter by severity
   and expand a finding to inspect its payload and evidence.

The authorization checkbox resets after a job is successfully created.
Request headers are cleared from the dashboard after job creation and from the
engine after the job reaches a terminal state. They are not included in job
snapshots. Payloads and evidence appear as text rather than rendered HTML.

The dashboard stores the job ID in the URL fragment. Reloading the page reopens
that job. Use the job history to reopen stored jobs, **Batalkan job** to stop a
running job, and **Ekspor JSON** to download its snapshot and findings. You can
also enter a UUID in **Buka job dengan ID** (open job by ID).

WebSocket events trigger snapshot updates. The dashboard also fetches REST
snapshots every 2 seconds while a job is running. If the live connection drops,
it continues using REST and retries the WebSocket connection with a backoff
of up to 15 seconds.

### Try a local lab target

This example runs an endpoint that deliberately reflects query parameters as
plain text. Start it in a separate terminal to try the `xss` category without
sending requests to an external service:

```bash
python3 - <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        query = parse_qs(urlparse(self.path).query)
        body = "\n".join(value for values in query.values() for value in values)
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

HTTPServer(("127.0.0.1", 3000), Echo).serve_forever()
PY
```

Use `http://127.0.0.1:3000/echo` as the target, `q` as the parameter, and `xss`
as the category. The current catalog has two payloads per category, so this
configuration produces two requests. Reflection detected in this lab does not
mean JavaScript has executed.

## Using the REST API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Check the engine; returns the text `ok`. |
| `GET` | `/capabilities` | Read payload counts and engine limits. |
| `GET` | `/jobs` | List stored jobs, newest first. |
| `POST` | `/jobs` | Create and automatically start a job. |
| `GET` | `/jobs/{id}` | Read job configuration, status, progress, and failure summaries. |
| `DELETE` | `/jobs/{id}` | Request cancellation of a running job. |
| `GET` | `/jobs/{id}/findings` | Read the array of stored findings. |
| `GET` | `/jobs/{id}/export` | Export a job and its findings as JSON. |
| WebSocket | `/jobs/{id}/live` | Subscribe to events for a running job. |

Create a job for the local lab above:

```bash
curl -X POST http://127.0.0.1:8080/jobs \
  -H 'Content-Type: application/json' \
  -d '{
    "target_url": "http://127.0.0.1:3000/echo",
    "parameters": ["q"],
    "payload_categories": ["xss"],
    "headers": {
      "Authorization": "Bearer replace-with-your-token"
    },
    "concurrency": 2,
    "request_method": "get",
    "injection_location": "query",
    "baseline_enabled": true,
    "authorization_confirmed": true
  }'
```

A successful response uses HTTP `201` and contains a job object with a UUID
`id` and an initial status of `pending`. The worker runs the job in the
background. Use the returned UUID to read the results:

```bash
JOB_ID='replace-with-the-uuid-from-the-response'
curl "http://127.0.0.1:8080/jobs/$JOB_ID"
curl "http://127.0.0.1:8080/jobs/$JOB_ID/findings"
```

Job status is `pending`, `running`, `completed`, `failed`, or `cancelled`.
`progress.total_payloads` counts baseline and payload requests.
`progress.sent` counts request units that have finished processing, including
failed requests. `progress.findings_count` counts stored findings, and
`progress.failed_count` counts failed requests.

If one or more requests fail, the final job status becomes `failed`. Other
requests continue processing, and collected findings remain available. An HTTP
error status returned by the target is not automatically a transport failure;
the detector still inspects the response body.

Set `injection_location` to `json_body` and provide an optional `json_body`
object to inject into a JSON request. The tested parameter replaces a matching
top-level field. JSON bodies are limited to 16 KiB. Query injection replaces
existing values for the tested key. `baseline_enabled` adds one request per
parameter and defaults to `false` for API clients that omit it.

The engine persists jobs and findings to `data/jobs.json` by default. Set
`FUZZWAVE_DATA_PATH` to choose another file. Request headers and JSON bodies are
not stored. Up to 1000 jobs are retained; when the limit is reached, the oldest
terminal jobs are removed to make room. An interrupted job is marked failed
with an `engine_restarted` failure record when the engine starts again.

The `/capabilities` response reports category payload counts and limits. A
single global scheduler runs at most 4 jobs and permits at most 10 active
requests, dispatching requests at least 100 ms apart across all jobs. Per-job
concurrency and pacing still apply.

### WebSocket events

Connect a WebSocket client to `ws://127.0.0.1:8080/jobs/{id}/live`.
Events use this format:

```json
{"event":"progress_update","data":{"sent":1,"total":2}}
```

The `finding_detected` event carries a finding object in its `data` field:
`id`, `category`, `parameter`, `payload_used`, `evidence`, `severity`, and
`timestamp`. Severity values are `info`, `low`, `medium`, and `high`.

```json
{"event":"job_completed"}
```

`job_completed` signals that processing has ended, including when the job has
failed. Read the final status through REST. Events go only to connected
subscribers and are not replayed. Use REST to recover any missed snapshot data.
The server closes the connection after `job_completed`. A client connecting to
an already completed or failed job receives that terminal event immediately,
then the connection closes. Disconnected clients release their subscriptions;
outbound WebSocket writes have a 5-second timeout.

## Configuration and limits

| Setting | Current value |
| --- | --- |
| Target request method | `GET`, `POST`, `PUT`, `PATCH`, or `DELETE` |
| Injection location | Query parameter or top-level field in a JSON object |
| Maximum JSON body | 16 KiB |
| Default concurrency | 5; an API value of `0` also selects the default |
| Maximum concurrency | 50 per job |
| Timeout | 5 seconds per request |
| Response body inspected | First 1 MiB per request |
| Dispatch interval | At least 100 ms between request turns within a job |
| Maximum parameters | 100 per job |
| Maximum requests | 500 per job, including baseline requests |
| Payload catalog | Counts reported by `/capabilities` |
| Target redirects | Not followed |
| Global request scheduling | At most 4 active jobs and 10 active requests; one dispatch every 100 ms |
| Stored job history | Up to 1000 jobs |

The API rejects duplicate categories, empty parameter names, non-HTTP(S) URLs,
invalid or restricted request headers, and requests that exceed the limits.
Request headers are optional, limited to 32 entries and 16 KiB total, kept out
of job snapshots, and cleared when the job finishes. The dashboard also rejects
duplicate parameter names. Query injection replaces existing values for the
tested key. JSON injection requires an object and changes only a top-level key.
Global and per-job concurrency and pacing limits apply together. Jobs beyond
the four active slots remain pending and can still be cancelled.
When a response is truncated at the inspection limit, matching findings note
that only the response prefix was inspected; patterns beyond the limit are not checked.

To restrict jobs to approved hostnames, set `FUZZWAVE_ALLOWED_HOSTS` to a
comma-separated list such as `lab.example,api.lab.example`. Target hostnames
outside the exact list are rejected. Binding to a non-loopback address also
requires this setting. It checks hostnames, not resolved IP ranges. The API has
no user authentication, so do not expose the engine or dashboard directly to
the public network.

To change the engine address:

```bash
cd engine
cargo run --release -- --bind 127.0.0.1:9090
# Alternative: FUZZWAVE_BIND=127.0.0.1:9090 cargo run --release
```

Set the dashboard proxy target in the dashboard terminal:

```bash
FUZZWAVE_ENGINE_URL=http://127.0.0.1:9090 npm run dev
```

The `/api` proxy forwards REST requests and WebSocket upgrades to the engine.
Running the local dashboard does not require permissive CORS on the engine.

## Build and tests

Engine checks:

```bash
cd engine
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
```

Build the dashboard:

```bash
cd dashboard
npm ci
npm run build
npm run preview
```

The local preview runs at `http://127.0.0.1:4173` and uses the same engine proxy.
For other hosting setups, configure the hosting server to forward `/api` and
WebSocket upgrades to the engine. The `dist` folder alone does not provide a
proxy.

Run desktop and mobile browser tests:

```bash
cd dashboard
npx playwright install chromium
npm test
```

The browser suite starts the engine on port 28080, a test target on 18081,
and the dashboard on 5174. Make sure all three ports are available. All test
requests use loopback. Coverage includes job creation, WebSocket events, REST
fallback, reload, severity filters, validation, connection failures, keyboard
navigation, and layouts at several viewport widths.

## Project structure

```text
engine/
  src/api/          REST API, job state, and WebSocket publishing
  src/fuzzer/       Payload catalog, HTTP worker, and worker pool
  src/detector/     Response body detectors
  src/types.rs      API data contracts
  src/main.rs       Engine configuration and startup
dashboard/
  src/types/        TypeScript contracts matching the engine types
  src/api.ts        REST client and WebSocket URL
  src/main.ts       Job form and result monitoring
  src/style.css     Dashboard layout
  tests/            Browser tests and local HTTP test target
```

## Current limitations

- Login sessions and non-JSON request bodies are not supported.
- JSON injection addresses only top-level fields.
- Baseline comparison filters matching detector indications; it does not
  perform a complete response diff or eliminate all false positives.
- Job history is stored in a local JSON file without encryption or multi-user
  access controls.
- The API does not have user authentication. Keep the loopback bind address;
  do not expose the engine or dashboard directly to the public network.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| Engine is unreachable | Start the engine and check `/health`; update `FUZZWAVE_ENGINE_URL` if you changed the port. |
| Job ends with `failed` | Make sure the target is reachable from the engine's machine and responds before the timeout. |
| Job ID is not found | Check the UUID and make sure the engine has not restarted. |
| Live connection drops | The dashboard falls back to REST; check WebSocket upgrade support in your proxy. |
| Port is already in use | Stop your process using that port or configure a different port. |
| npm cannot write to its cache | Use a writable directory, such as `npm ci --cache /tmp/fuzzwave-npm`. |
| Cargo cannot write to its cache | Use `CARGO_HOME=/tmp/fuzzwave-cargo cargo test` if the default cache is not writable. |
