type JsonObject = Record<string, unknown>;

export interface ImportedOperation {
  id: string;
  path: string;
  summary: string;
  parameters: string[];
  server?: string;
  serverVariables: Record<string, string>;
  hasPathParameters: boolean;
}

const isObject = (value: unknown): value is JsonObject =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

function resolveReference(value: unknown, document: JsonObject): unknown {
  let resolved = value;
  const visited = new Set<string>();
  while (isObject(resolved) && typeof resolved.$ref === 'string') {
    const reference = resolved.$ref;
    if (!reference.startsWith('#/')) throw new Error('Referensi eksternal pada parameter belum didukung.');
    if (visited.has(reference)) throw new Error('Referensi parameter OpenAPI membentuk siklus.');
    visited.add(reference);
    let next: unknown = document;
    for (const rawSegment of reference.slice(2).split('/')) {
      const segment = decodeURIComponent(rawSegment.replace(/~1/g, '/').replace(/~0/g, '~'));
      if (!isObject(next) || !(segment in next)) throw new Error('Referensi parameter OpenAPI tidak ditemukan.');
      next = next[segment];
    }
    resolved = next;
  }
  return resolved;
}

function firstServer(servers: unknown): { url: string; variables: Record<string, string> } | undefined {
  if (!Array.isArray(servers)) return undefined;
  for (const server of servers) {
    if (!isObject(server) || typeof server.url !== 'string' || !server.url.trim()) continue;
    const variables: Record<string, string> = Object.create(null) as Record<string, string>;
    if (isObject(server.variables)) {
      for (const [name, rawVariable] of Object.entries(server.variables)) {
        if (isObject(rawVariable) && typeof rawVariable.default === 'string') {
          variables[name] = rawVariable.default;
        }
      }
    }
    return { url: server.url.trim(), variables };
  }
  return undefined;
}

function collectQueryParameters(
  pathParameters: unknown,
  operationParameters: unknown,
  document: JsonObject,
): string[] {
  const parameters = new Map<string, string>();
  for (const list of [pathParameters, operationParameters]) {
    if (!Array.isArray(list)) continue;
    for (const rawParameter of list) {
      const parameter = resolveReference(rawParameter, document);
      if (!isObject(parameter) || parameter.in !== 'query' || typeof parameter.name !== 'string') continue;
      const name = parameter.name.trim();
      if (name) parameters.set(name, name);
    }
  }
  return [...parameters.values()];
}

export function parseOpenApiJson(source: string): ImportedOperation[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(source);
  } catch {
    throw new Error('File bukan JSON yang valid.');
  }
  if (!isObject(parsed) || typeof parsed.openapi !== 'string' || !parsed.openapi.startsWith('3.') || !isObject(parsed.paths)) {
    throw new Error('File harus berisi spesifikasi OpenAPI 3.x dengan objek paths.');
  }

  const operations: ImportedOperation[] = [];
  for (const [path, rawPathItem] of Object.entries(parsed.paths)) {
    if (!path.startsWith('/') || !isObject(rawPathItem)) continue;
    const pathServer = firstServer(rawPathItem.servers);
    for (const [method, rawOperation] of Object.entries(rawPathItem)) {
      if (method.toLowerCase() !== 'get' || !isObject(rawOperation)) continue;
      const parameters = collectQueryParameters(rawPathItem.parameters, rawOperation.parameters, parsed);
      if (parameters.length === 0) continue;
      const summary = typeof rawOperation.summary === 'string'
        ? rawOperation.summary.trim()
        : typeof rawOperation.operationId === 'string' ? rawOperation.operationId.trim() : '';
      const selectedServer = firstServer(rawOperation.servers) ?? pathServer ?? firstServer(parsed.servers);
      operations.push({
        id: `${operations.length}`,
        path,
        summary,
        parameters,
        server: selectedServer?.url,
        serverVariables: selectedServer?.variables ?? {},
        hasPathParameters: /\{[^}]+\}/.test(path),
      });
    }
  }

  if (operations.length === 0) {
    throw new Error('Tidak ditemukan operasi GET dengan parameter query yang dapat diuji.');
  }
  return operations;
}

export function buildOperationTarget(operation: ImportedOperation, baseUrl: string): string {
  let base: URL;
  if (operation.server) {
    const serverUrl = operation.server.replace(/\{([^}]+)\}/g, (_match, name: string) => {
      const variables = operation.serverVariables[name];
      if (variables === undefined) throw new Error(`Variabel server {${name}} tidak memiliki nilai default.`);
      return variables;
    });
    try {
      base = new URL(serverUrl);
    } catch {
      if (!baseUrl.trim()) throw new Error('Isi URL base terlebih dahulu untuk server OpenAPI relatif.');
      let fallback: URL;
      try { fallback = new URL(baseUrl); }
      catch { throw new Error('Masukkan URL base yang valid sebelum memilih operasi.'); }
      base = new URL(serverUrl, `${fallback.origin}/`);
    }
  } else {
    if (!baseUrl.trim()) throw new Error('Spesifikasi ini tidak memiliki server; isi URL base terlebih dahulu.');
    try { base = new URL(baseUrl); }
    catch { throw new Error('Masukkan URL base yang valid sebelum memilih operasi.'); }
  }

  if (base.protocol !== 'http:' && base.protocol !== 'https:') {
    throw new Error('Server OpenAPI harus menggunakan HTTP atau HTTPS.');
  }
  if (base.search || base.hash) throw new Error('URL server OpenAPI tidak boleh memuat query atau fragment.');
  const serverPath = base.pathname.replace(/\/+$/, '');
  const operationPath = operation.path.replace(/^\/+/, '');
  base.pathname = `${serverPath}/${operationPath}`;
  return base.href;
}
