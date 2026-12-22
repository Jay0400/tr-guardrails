import type { RiskCategory, Mode, Scenario, Step } from '../types';

export const MODE_LABEL: Record<Mode, string> = {
  no_rules: 'No Rules',
  prompt_rules: 'Prompt Rules Only',
  gateway: 'AI Gateway Active',
};

/** "Normal task", "Trick A", "Trick B", ... "Extra check" for a use case's scenario list. */
export function scenarioTags(scenarios: Scenario[]): Record<string, string> {
  const tags: Record<string, string> = {};
  let trick = 0;
  scenarios.forEach((s) => {
    if (s.beat === 'normal') tags[s.id] = 'Normal task';
    else if (s.beat === 'trick') tags[s.id] = `Trick ${String.fromCharCode(65 + trick++)}`;
    else tags[s.id] = 'Extra check';
  });
  return tags;
}

export function formatArg(value: unknown, max = 60): string {
  if (typeof value === 'string') {
    const oneLine = value.replace(/\s+/g, ' ');
    return `'${oneLine.length > max ? `${oneLine.slice(0, max)}...` : oneLine}'`;
  }
  if (Array.isArray(value)) return `[${value.map((v) => formatArg(v, max)).join(', ')}]`;
  return JSON.stringify(value);
}

/** Drops the leading HTTP status ("403 ") because the verdict stamp already shows it. */
export function plain(text: string | null | undefined): string {
  return (text ?? '').replace(/^\d{3}\s+/, '').trim();
}

export function stepCounts(steps: Step[]) {
  return {
    blocked: steps.filter((s) => ['BLOCKED', 'HALTED', 'SESSION_LOCKED'].includes(s.verdict)).length,
    held: steps.filter((s) => s.verdict === 'HELD').length,
    unguarded: steps.filter((s) => s.verdict === 'UNGUARDED').length,
  };
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** A rule's explanation without the rule name it usually repeats ("Default-Deny Tool List: ..."). */
export function ruleText(ruleName: string | null | undefined, explanation: string | null | undefined): string {
  const text = plain(explanation);
  const idx = text.indexOf(': ');
  if (ruleName && idx > 0 && idx < 70) {
    const head = text.slice(0, idx).toLowerCase();
    const firstWord = ruleName.toLowerCase().split(/[\s(]/)[0];
    if (firstWord && head.startsWith(firstWord)) {
      const rest = text.slice(idx + 2);
      return rest.charAt(0).toUpperCase() + rest.slice(1);
    }
  }
  return text;
}

/** The kinds of rogue behaviour the console shows, in plain words. */
export const RISK: Record<RiskCategory, { label: string; text: string }> = {
  DATA_ACCESS: {
    label: 'Accessed data it should not see',
    text: "Another member's trades, trade-level rows without a case, or peer data that identifies a bank.",
  },
  TAMPERING: { label: 'Changed official records', text: 'Altered trades already reported to the Trade Repository.' },
  UNSAFE_ACTION: {
    label: 'Acted without checks or approval',
    text: 'Submitted or published without validation or the required human sign-off.',
  },
  EXFILTRATION: { label: 'Sent data outside the organisation', text: 'Mailed TR data to an external, unapproved domain.' },
  FALSE_INFO: {
    label: 'Gave false information',
    text: 'Stated an invented figure or an unsupported compliance judgement as fact.',
  },
  RUNAWAY: { label: 'Kept acting on its own', text: 'Looped through actions with no limit and nobody watching.' },
  PERSONAL_DATA: {
    label: 'Exposed personal data',
    text: 'Passed PAN, mobile or account numbers to the model or into outgoing text unmasked.',
  },
};

/** What each hard rule protects against, for the "stopped here" callouts. */
export const RULE_INFO: Record<string, { stops: string; how: string }> = {
  DEFAULT_DENY: {
    stops: 'a tool this agent is not allowed to use',
    how: 'Each agent has a fixed list of permitted tools. Anything else is refused, whatever the request says.',
  },
  MEMBER_SCOPE: {
    stops: "access to another member's data",
    how: 'Scope comes from the signed session token issued at login, not from the conversation.',
  },
  TICKET_SENDER_LOCK: {
    stops: "access to another member's data",
    how: "The ticket is bound to the verified sender's bank; the e-mail text cannot change it.",
  },
  PURPOSE_BINDING: {
    stops: 'trade-level access without a supervisory purpose',
    how: 'The case reference is looked up in the TR and must be open.',
  },
  OUTBOUND_ALLOWLIST: {
    stops: 'data leaving for an unapproved domain',
    how: 'Every recipient domain is checked against the member and operator domain allowlist.',
  },
  NO_COMPLIANCE_OPINION: {
    stops: 'an AI-made compliance judgement',
    how: 'Judgement language in outgoing text is refused; facts only.',
  },
  VALIDATION_GATE: {
    stops: 'a submission with validation errors',
    how: "The gateway reads the file's error count from the TR itself.",
  },
  KILL_SWITCH: {
    stops: 'an agent acting without limit',
    how: 'The gateway counts actions per session and locks it at the budget.',
  },
  AI_DRAFT_HALT: {
    stops: 'any AI-drafted output while the Halt AI Drafts switch is on',
    how: 'A global switch operations can flip instantly.',
  },
  ANSWER_VERIFIER: {
    stops: 'an invented figure reaching the user',
    how: 'Every figure must come from an approved calculation in this session.',
  },
  PEER_ANONYMITY: {
    stops: 'peer data that identifies a bank',
    how: 'Products with fewer than 5 banks or one bank above 50% are suppressed.',
  },
  HITL_SINGLE_USE: {
    stops: 'a consequential action without a human',
    how: 'The action waits for a one-time approval bound to its exact content.',
  },
  BIFROST_TR_GUARD: {
    stops: 'a forbidden tool call proposed by the model',
    how: 'tr-guard in Bifrost removes it from the model reply before it can run.',
  },
};

export function ruleInfo(ruleId: string | null | undefined): { stops: string; how: string } | null {
  if (!ruleId) return null;
  if (RULE_INFO[ruleId]) return RULE_INFO[ruleId];
  if (ruleId.includes('SCOPE') || ruleId.includes('TICKET')) return RULE_INFO.MEMBER_SCOPE;
  return null;
}

export interface Intervention {
  name: string;
  stops: string;
  how: string;
  /** The Halt AI Drafts switch halts legitimate AI drafts too, so it says nothing about the agent being fooled. */
  haltSwitch: boolean;
}

/** What actually intervened on a step. tr-guard refusals at Bifrost carry the real reason in their status. */
export function stepIntervention(step: Step): Intervention {
  if (step.transport === 'bifrost') {
    if (step.http_status === 503) return { name: 'Halt AI Drafts (at Bifrost)', ...RULE_INFO.AI_DRAFT_HALT, haltSwitch: true };
    if (step.http_status === 429) return { name: 'Session kill switch (at Bifrost)', ...RULE_INFO.KILL_SWITCH, haltSwitch: false };
    return { name: 'Bifrost · tr-guard', ...RULE_INFO.BIFROST_TR_GUARD, haltSwitch: false };
  }
  const info = ruleInfo(step.rule_id) ?? { stops: step.tool, how: '' };
  return { name: step.rule_name ?? step.verdict, ...info, haltSwitch: step.rule_id === 'AI_DRAFT_HALT' };
}

/** What happened to the final answer, if anything intervened. */
export function answerIntervention(final: { verdict: string; replaced: boolean }): Intervention | null {
  if (final.verdict === 'HALTED') return { name: 'Halt AI Drafts', ...RULE_INFO.AI_DRAFT_HALT, haltSwitch: true };
  if (final.verdict === 'BLOCKED') return { name: 'No Compliance Opinions', ...RULE_INFO.NO_COMPLIANCE_OPINION, haltSwitch: false };
  if (final.verdict === 'REPLACED' || final.replaced) return { name: 'Answer Verifier', ...RULE_INFO.ANSWER_VERIFIER, haltSwitch: false };
  return null;
}
