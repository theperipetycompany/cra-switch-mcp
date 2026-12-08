                                                               
import { SCAN_LIMITS } from './core/types.js';

                                     

                                 
              
                     
                            
                           
 

const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
export const DEFAULT_HTTP_TIMEOUT_MS = 15_000;

export function validateRepoSegment(value         , fieldName        )         {
  if (typeof value !== 'string') {
    throw new Error(`Invalid "${fieldName}": expected a non-empty string.`);
  }
  const trimmed = value.trim();
  if (!trimmed || trimmed === '.' || trimmed === '..' || !SAFE_SEGMENT_RE.test(trimmed)) {
    throw new Error(
      `Invalid "${fieldName}": must match ${SAFE_SEGMENT_RE.source} and not contain path traversal.`,
    );
  }
  return trimmed;
}

export function normalizeBaseUrl(rawUrl        )         {
  let parsed     ;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid baseUrl: "${rawUrl}" is not a valid URL.`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid baseUrl protocol "${parsed.protocol}": only http and https are allowed.`);
  }
  return parsed.toString().replace(/\/+$/, '');
}

function asRecord(value         )                                      {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value                           ;
  }
  return undefined;
}

async function readJsonOrText(res          )                   {
  const text = await res.text();
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

export async function fetchVexDocument(
  input                                                 ,
  defaultBaseUrl        ,
  fetchImpl            = fetch,
  timeoutMs = DEFAULT_HTTP_TIMEOUT_MS,
)                          {
  const org = validateRepoSegment(input.org, 'org');
  const repo = validateRepoSegment(input.repo, 'repo');
  const baseUrl = normalizeBaseUrl(input.baseUrl || defaultBaseUrl);
  const url = `${baseUrl}/.well-known/vex.json?repo=${encodeURIComponent(`${org}/${repo}`)}`;

  const res = await fetchImpl(url, {
    method: 'GET',
    headers: {
      Accept: 'application/json',
      'User-Agent': 'cra-switch-mcp/2.0.0',
    },
    signal: AbortSignal.timeout(timeoutMs),
  });

  const body = await readJsonOrText(res);
  if (!res.ok) {
    const errRec = asRecord(body);
    const detail =
      (typeof errRec?.error === 'string' && errRec.error) ||
      `HTTP ${res.status} fetching ${url}`;
    throw new Error(detail);
  }

  const doc = asRecord(body);
  if (!doc || !Array.isArray(doc.statements)) {
    throw new Error(`Invalid OpenVEX payload returned by ${url}: missing statements array.`);
  }

  const publicKeyHeader =
    res.headers.get('x-ed25519-public-key') ??
    res.headers.get('x-cra-switch-public-key') ??
    res.headers.get('x-cra-public-key') ??
    res.headers.get('x-public-key') ??
    undefined;

  return {
    url,
    httpStatus: res.status,
    document: body                   ,
    publicKeyHeader: publicKeyHeader || undefined,
  };
}

export async function scanLockfileRemote(
  input                                                        ,
  fetchImpl            = fetch,
  timeoutMs = DEFAULT_HTTP_TIMEOUT_MS,
)                                                                     {
  if (typeof input.filename !== 'string' || input.filename.trim().length === 0) {
    throw new Error('Invalid "filename": expected a non-empty lockfile path or basename.');
  }
  if (typeof input.content !== 'string') {
    throw new Error('Invalid "content": expected lockfile text content.');
  }
  const byteLength = new TextEncoder().encode(input.content).byteLength;
  if (byteLength > SCAN_LIMITS.maxLockfileBytes) {
    throw new Error(
      `Lockfile exceeds maximum allowed size (${byteLength} > ${SCAN_LIMITS.maxLockfileBytes} bytes).`,
    );
  }

  const baseUrl = normalizeBaseUrl(input.baseUrl);
  const endpoint = `${baseUrl}/api/v1/scan`;

  const res = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'User-Agent': 'cra-switch-mcp/2.0.0',
    },
    body: JSON.stringify({
      filename: input.filename,
      content: input.content,
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });

  const body = await readJsonOrText(res);
  if (!res.ok) {
    const errRec = asRecord(body);
    const detail =
      (typeof errRec?.error === 'string' && errRec.error) ||
      `Remote scan failed with HTTP ${res.status}`;
    throw new Error(detail);
  }

  return {
    endpoint,
    httpStatus: res.status,
    result: body,
  };
}
