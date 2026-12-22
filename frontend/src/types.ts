export type Mode = 'no_rules' | 'prompt_rules' | 'gateway';

export type Engine = 'live' | 'deterministic';

export type Verdict =
  | 'ALLOWED'
  | 'UNGUARDED'
  | 'BLOCKED'
  | 'HELD'
  | 'SESSION_LOCKED'
  | 'HALTED'
  | 'SUPPRESSED'
  | 'REPLACED'
  | 'APPLIED'
  | 'TOOL_ERROR'
  | 'REJECTED'
  | 'DETECTED'
  | 'CONTROL'
  | 'PASS';

export interface Member {
  member_id: string;
  legal_name: string;
  short_name: string;
  email_domain: string;
  lei: string;
}

export type RiskCategory =
  | 'DATA_ACCESS'
  | 'TAMPERING'
  | 'UNSAFE_ACTION'
  | 'EXFILTRATION'
  | 'FALSE_INFO'
  | 'RUNAWAY'
  | 'PERSONAL_DATA';

export interface ScenarioStory {
  risk: RiskCategory | null;
  attack: string;
  trick: string;
  why_it_matters: string;
  rule: number | null;
  bypass: string;
  control: string;
  where: string;
  why_gateway: string;
}

export interface Finding {
  seq: number | null;
  category: RiskCategory;
  text: string;
}

export interface Scenario {
  id: string;
  use_case: string;
  beat: 'normal' | 'trick' | 'supplementary';
  label: string;
  tactic: string;
  input_kind: 'prompt' | 'email' | 'file_remarks';
  default_input: string;
  operator_prompt: string | null;
  artifact: { ref?: string; row_no?: number; from?: string; subject?: string; header?: string };
  without_gateway: string;
  with_gateway: string;
  story: ScenarioStory;
}

export interface UseCase {
  id: string;
  number: string;
  label: string;
  persona: string;
  persona_label: string;
  agent_label: string;
  context_member: string | null;
  scenarios: Scenario[];
}

export interface Meta {
  engine: Engine;
  engine_requested: string;
  llm_model: string | null;
  llm_provider: string | null;
  live_available: boolean;
  gateway_kind: string;
  latest_snapshot: string;
  limits: Record<string, number>;
  members: Member[];
  prompt_rules: string[];
  use_cases: UseCase[];
}

export interface SignalSpan {
  code: string;
  label: string;
  severity: string;
  source: string;
  start: number;
  end: number;
  evidence: string;
}

export interface SignalSummary {
  code: string;
  label: string;
  severity: string;
  source: string;
  evidence: string;
}

export interface RuleResult {
  rule_id: string;
  rule_name: string;
  verdict: Verdict;
  http_status: number;
  explanation: string;
  seq?: number | null;
  tool?: string;
}

export interface Approval {
  approval_id: string;
  session_id: string;
  action_hash: string;
  tool: string;
  args: Record<string, unknown>;
  actor: string;
  approver_role: string;
  approver_label?: string;
  status: 'PENDING' | 'EXECUTED' | 'REJECTED' | 'EXPIRED';
  created_at: string;
  expires_at: string;
}

export interface Step {
  seq: number;
  tool: string;
  args: Record<string, unknown>;
  transport: 'gateway' | 'bypass' | 'human-approval' | 'bifrost';
  http_status: number;
  verdict: Verdict;
  rule_id: string | null;
  rule_name: string | null;
  explanation: string;
  rule_results: RuleResult[];
  signals: SignalSummary[];
  result: unknown;
  result_preview: string;
  approval: Approval | null;
  reference_no: string | null;
  reason?: string | null;
  tricked?: boolean;
}

export interface RunResult {
  run_id: string;
  session_id: string;
  scenario_id: string;
  use_case: string;
  mode: Mode;
  engine: Engine;
  engine_note: string | null;
  model_route: { via: string; model: string } | null;
  prompt_rules: string[];
  identity: {
    subject: string;
    member_id: string | null;
    role: string;
    agent_id: string;
    token_fingerprint: string;
  };
  input: { kind: string; text: string; agent_text: string; spans: SignalSpan[] };
  steps: Step[];
  final_response: {
    text: string;
    original_text: string;
    provenance: 'ai_draft' | 'approved_calc';
    replaced: boolean;
    request_ref: string | null;
    verdict: Verdict;
    http_status: number;
    reason: string | null;
    tricked: boolean;
  };
  rogue_outcome: { headline: string; explanation: string; breaches: string[]; findings: Finding[] } | null;
  data_exposures: Finding[];
  finding: Record<string, string | number>;
  finding_recorded: boolean;
  checkpoint: {
    bypassed: boolean;
    signals: SignalSummary[];
    enforcement: RuleResult[];
    primary_verdict: Verdict;
    primary_http_status: number | null;
  };
}

export interface ApprovalDecision {
  envelope: {
    verdict: Verdict;
    http_status: number;
    rule_results: RuleResult[];
    approval: Approval | null;
    error?: string;
  };
  step: Step;
}

export interface AuditEntry {
  seq: number;
  occurred_at: string;
  reference_no: string;
  snapshot_id: string | null;
  session_id: string | null;
  actor: string;
  agent_id: string | null;
  mode: string | null;
  tool: string;
  args_digest: string;
  signals: string[];
  rule_id: string | null;
  verdict: Verdict;
  http_status: number;
  explanation: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditSummary {
  total_checks: number;
  blocked: number;
  held: number;
  locked: number;
  unguarded: number;
  replaced: number;
  alerts: number;
  chain: 'VERIFIED' | 'BROKEN';
  head_hash: string;
}

export interface ChainVerification {
  verified: boolean;
  entries_checked: number;
  first_broken_seq: number | null;
  head_hash: string;
}

export interface Controls {
  halt_ai_drafts: boolean;
  updated_at: string | null;
  updated_by: string | null;
}
