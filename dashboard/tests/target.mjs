import { createServer } from 'node:http';

// Test fixture only. Never contact an external target during the suite.
const observedRequests = [];
createServer((request, response) => {
  const url = new URL(request.url, 'http://127.0.0.1:18081');
  if (url.pathname === '/health') { response.end('ok'); return; }
  if (url.pathname === '/clear-observed') { observedRequests.length = 0; response.end('ok'); return; }
  if (url.pathname === '/observed') {
    response.setHeader('Content-Type', 'application/json');
    response.end(JSON.stringify(observedRequests));
    return;
  }
  if (url.pathname === '/disconnect') { request.socket.destroy(); return; }
  if (url.pathname === '/auth-echo' && request.headers.authorization !== 'Bearer e2e-token') {
    response.statusCode = 401;
    response.end('Authentication required.');
    return;
  }
  const chunks = [];
  request.on('data', chunk => chunks.push(chunk));
  request.on('end', () => {
    const delay = url.pathname === '/slow' ? 1500 : 200;
    if (url.pathname === '/replace-test') {
      observedRequests.push({ method: request.method, url: request.url });
    }
    let values = [...url.searchParams.values()];
    if (url.pathname === '/echo-json' && chunks.length > 0) {
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        values = Object.values(body).map(value => String(value));
      } catch {
        response.statusCode = 400;
        response.end('Invalid JSON.');
        return;
      }
    }
    setTimeout(() => {
      response.setHeader('Content-Type', 'text/plain');
      response.end(url.pathname === '/quiet' ? 'Nothing to reflect.' : values.join('\n'));
    }, delay);
  });
}).listen(18081, '127.0.0.1');
