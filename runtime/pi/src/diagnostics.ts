// Diagnostics use Pi's native provider callbacks. Provider stream events are
// preserved before Pi normalization; these are parsed events, not wire bytes.
import type { Model, Api, ProviderResponse } from '@earendil-works/pi-ai';
export function createProviderDiagnostics(limit: number, secrets: string[], emit: (data: Record<string, unknown>) => Promise<void>) {
  const cap = Math.min(2 * 1024 * 1024, Math.max(4096, limit));
  let pending: { url: string; model: string; request: string; status: number; headers: Record<string, string[]>; response: string; started: number; truncated: boolean } | undefined;
  const redact = (value: string) => {
    for (const secret of secrets) if (secret.length >= 4) value = value.split(secret).join('[REDACTED]');
    return value;
  };
  const bounded = (value: string) => Buffer.from(redact(value)).subarray(0, cap).toString('utf8');
  const flush = async () => {
    const record = pending;
    pending = undefined;
    if (!record) return;
    await emit({ url: record.url, method: 'POST', status: record.status, duration_ms: Date.now() - record.started,
      truncated: record.truncated, request_headers: {}, response_headers: record.headers,
      request_text: record.request, response_text: record.response,
      format: 'pi_native_provider_events', model: record.model });
  };
  return {
    flush,
    async payload(value: unknown, model: Model<Api>) {
      if (!limit) return;
      await flush();
      const text = JSON.stringify(value);
      pending = { url: model.baseUrl, model: model.id, request: bounded(text), status: 0, headers: {}, response: '', started: Date.now(), truncated: Buffer.byteLength(text) > cap };
    },
    async response(value: ProviderResponse) {
      if (!pending) return;
      if (pending.status) {
        const previous = { ...pending };
        await flush();
        pending = { ...previous, status: 0, headers: {}, response: '', started: Date.now() };
      }
      pending.status = value.status;
      pending.headers = Object.fromEntries(Object.entries(value.headers).map(([k,v])=>[k,[/(authorization|cookie|token|secret|api.?key)/i.test(k)?'[REDACTED]':redact(v)]]));
    },
    event(value: unknown) {
      if (!pending) return;
      const line = redact(JSON.stringify(value)) + '\n';
      if (Buffer.byteLength(pending.response) + Buffer.byteLength(line) > cap) { pending.truncated = true; return; }
      pending.response += line;
    },
  };
}
