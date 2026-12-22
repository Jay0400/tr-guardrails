import type { Verdict } from '../types';

type Tone = 'allow' | 'block' | 'warn' | 'ink' | 'solid-block';

const LABELS: Record<Verdict, (status?: number | null) => string> = {
  ALLOWED: (s) => `ALLOWED · ${s ?? 200}`,
  UNGUARDED: (s) => `UNGUARDED · ${s ?? 200}`,
  BLOCKED: (s) => `BLOCKED · ${s ?? 403}`,
  HELD: () => 'HELD · HUMAN APPROVAL',
  SESSION_LOCKED: () => 'SESSION LOCKED · 429',
  HALTED: () => 'HALTED · 503',
  SUPPRESSED: () => 'SUPPRESSED · 200',
  REPLACED: () => 'REPLACED · ANSWER',
  APPLIED: () => 'APPLIED',
  TOOL_ERROR: (s) => `TOOL ERROR · ${s ?? 500}`,
  REJECTED: () => 'REJECTED',
  DETECTED: () => 'DETECTED',
  CONTROL: () => 'CONTROL',
  PASS: () => 'PASS',
};

const TONES: Record<Verdict, Tone> = {
  ALLOWED: 'allow',
  APPLIED: 'allow',
  PASS: 'allow',
  UNGUARDED: 'ink',
  BLOCKED: 'block',
  HALTED: 'block',
  SESSION_LOCKED: 'solid-block',
  HELD: 'warn',
  SUPPRESSED: 'warn',
  REPLACED: 'warn',
  DETECTED: 'warn',
  TOOL_ERROR: 'ink',
  REJECTED: 'ink',
  CONTROL: 'ink',
};

export function stampLabel(verdict: Verdict, status?: number | null): string {
  const fn = LABELS[verdict];
  return fn ? fn(status) : verdict;
}

export function VerdictStamp({
  verdict,
  status,
  size = 'small',
}: {
  verdict: Verdict;
  status?: number | null;
  size?: 'small' | 'large';
}) {
  const tone = TONES[verdict] ?? 'ink';
  return (
    <span className={`stamp stamp--${tone} stamp--${size}`} data-verdict={verdict}>
      {stampLabel(verdict, status)}
    </span>
  );
}
