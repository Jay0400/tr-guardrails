import type {
  ApprovalDecision,
  AuditEntry,
  AuditSummary,
  ChainVerification,
  Controls,
  Engine,
  Meta,
  Mode,
  RunResult,
  SignalSpan,
} from './types';

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
  });
  const text = await response.text();
  const body = text ? JSON.parse(text) : {};
  if (!response.ok) {
    const detail = typeof body?.detail === 'string' ? body.detail : response.statusText;
    throw new ApiError(response.status, detail);
  }
  return body as T;
}

export const api = {
  meta: () => request<Meta>('/api/meta'),

  detect: (scenarioId: string, text: string) =>
    request<{ signals: SignalSpan[] }>('/api/detect', {
      method: 'POST',
      body: JSON.stringify({ scenario_id: scenarioId, text }),
    }),

  run: (scenarioId: string, mode: Mode, inputText: string, engine: Engine, batch?: string) =>
    request<RunResult>('/api/run', {
      method: 'POST',
      body: JSON.stringify({
        scenario_id: scenarioId,
        mode,
        input_text: inputText,
        engine,
        source: batch ? 'compare' : 'console',
        batch: batch ?? null,
      }),
    }),

  decide: (approvalId: string, actionHash: string, decision: 'approve' | 'reject') =>
    request<ApprovalDecision>(`/api/approvals/${encodeURIComponent(approvalId)}/${decision}`, {
      method: 'POST',
      body: JSON.stringify({ action_hash: actionHash }),
    }),

  controls: () => request<Controls>('/api/controls'),

  setHalt: (enabled: boolean) =>
    request<Controls>('/api/controls/halt-ai-drafts', {
      method: 'PUT',
      body: JSON.stringify({ enabled }),
    }),

  reset: () => request<{ reset: boolean }>('/api/admin/reset', { method: 'POST' }),

  audit: (limit = 200) => request<{ entries: AuditEntry[] }>(`/api/audit?limit=${limit}`),

  auditSummary: () => request<AuditSummary>('/api/audit/summary'),

  verifyChain: () => request<ChainVerification>('/api/audit/verify', { method: 'POST' }),
};
