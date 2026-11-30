import { defineConfig } from 'vite';

// Keep REST and WebSocket on the dashboard origin; no permissive engine CORS.
const proxy = {
  '/api': {
    target: process.env.FUZZWAVE_ENGINE_URL ?? 'http://127.0.0.1:8080',
    ws: true,
    rewrite: (path: string) => path.replace(/^\/api/, ''),
  },
};

export default defineConfig({
  server: { port: 5173, strictPort: true, proxy },
  preview: { port: 4173, strictPort: true, proxy },
});
