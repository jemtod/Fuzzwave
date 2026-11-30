import { createServer } from 'node:http';

// Test fixture only. Never contact an external target during the suite.
createServer((request, response) => {
  const url = new URL(request.url, 'http://127.0.0.1:18081');
  if (url.pathname === '/health') { response.end('ok'); return; }
  if (url.pathname === '/disconnect') { request.socket.destroy(); return; }
  setTimeout(() => {
    response.setHeader('Content-Type', 'text/plain');
    response.end(url.pathname === '/quiet' ? 'Nothing to reflect.' : [...url.searchParams.values()].join('\n'));
  }, 200);
}).listen(18081, '127.0.0.1');
