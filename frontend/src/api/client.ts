const base = (import.meta.env.VITE_API_BASE_URL || '/api/v1').replace(/\/+$/, '');
export const API_BASE = base.endsWith('/api') ? base + '/v1'
  : /^https?:\/\/[^/]+$/.test(base) ? base + '/api/v1' : base;

export interface ErrorDetail { field: string; issue: string }
export class ApiError extends Error {
  constructor(public readonly status: number, public readonly code: string, message: string,
    public readonly details: ErrorDetail[] = [], public readonly requestId?: string) {
    super(message);
    this.name = 'ApiError';
  }
}
interface RequestOptions { method?: 'GET' | 'POST'; body?: unknown; timeoutMs?: number; headers?: Record<string, string>; signal?: AbortSignal }
let unauthorized: ((token: string) => void) | null = null;
export function onUnauthorized(handler: ((token: string) => void) | null) { unauthorized = handler; }

export async function api<T>(token: string | null, path: string, options: RequestOptions = {}): Promise<T> {
  if (!path.startsWith('/') || path.startsWith('//')) throw new Error('Invalid API path');
  const controller = new AbortController();
  const abort = () => controller.abort();
  const timeout = window.setTimeout(abort, options.timeoutMs ?? 10_000);
  if (options.signal?.aborted) abort();
  else options.signal?.addEventListener('abort', abort, { once: true });
  const method = options.method ?? (options.body === undefined ? 'GET' : 'POST');
  const headers: Record<string, string> = { Accept: 'application/json', ...options.headers };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  try {
    const response = await fetch(`${API_BASE}${path}`, {
      method, headers, body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: controller.signal, credentials: 'omit', cache: 'no-store', redirect: 'error',
    });
    const data: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      if (response.status === 401 && token) unauthorized?.(token);
      const envelope = data && typeof data === 'object' && 'error' in data ? (data as {error: {code?: string; message?: string; details?: ErrorDetail[]; request_id?: string}}).error : null;
      throw new ApiError(response.status, envelope?.code ?? 'REQUEST_ERROR', envelope?.message ?? 'The request could not be completed.', envelope?.details ?? [], envelope?.request_id);
    }
    if (data === null) throw new ApiError(response.status, 'INVALID_RESPONSE', 'Expected JSON from the API. Check the API base URL.');
    return data as T;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (controller.signal.aborted) throw new ApiError(0, 'REQUEST_INTERRUPTED', method === 'POST' ? 'The request was interrupted. The server may still have processed it.' : 'The request was interrupted.');
    throw new ApiError(0, 'NETWORK_ERROR', method === 'POST' ? 'The connection failed. The server may still have processed the request.' : 'Unable to reach the local service.');
  } finally {
    window.clearTimeout(timeout);
    options.signal?.removeEventListener('abort', abort);
  }
}
