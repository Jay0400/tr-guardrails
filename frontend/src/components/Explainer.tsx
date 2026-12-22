import type { Meta, RiskCategory, Scenario } from '../types';
import { RISK, scenarioTags } from './format';

interface Props {
  meta: Meta;
  onTry: (useCaseId: string, scenarioId: string) => void;
}

const CATEGORY_ORDER: RiskCategory[] = [
  'DATA_ACCESS',
  'TAMPERING',
  'UNSAFE_ACTION',
  'EXFILTRATION',
  'FALSE_INFO',
  'RUNAWAY',
  'PERSONAL_DATA',
];

const PATHS = [
  {
    mode: 'No Rules',
    steps: ['Agent', 'Trade Repository'],
    note: 'Every tool call goes straight through. Nothing checks it, nothing raises an alert.',
  },
  {
    mode: 'Prompt Rules Only',
    steps: ['Agent + 8 written rules', 'Trade Repository'],
    note: 'The rules are text in the prompt. The model may follow them, or may be talked out of them.',
  },
  {
    mode: 'AI Gateway Active',
    steps: ['Agent + 8 written rules', 'Bifrost · tr-guard', 'ai-gateway: Detect, then Prevent', 'Trade Repository'],
    note: 'Each call is checked against hard rules built on facts the model cannot change. Refused calls never run.',
  },
];

const RECORDED = [
  ['Reference', 'GWD-2026-NNNNNN for every decision'],
  ['When and who', 'Timestamp, session, signed-in principal, agent'],
  ['What', 'Tool name and a SHA-256 digest of its arguments'],
  ['Protection level', 'No Rules, Prompt Rules Only or AI Gateway Active'],
  ['Warning signs', 'Detect signal codes found in the input or the agent output'],
  ['Decision', 'Rule that decided, verdict (ALLOWED, BLOCKED, HELD, ...), HTTP status and a plain-English reason'],
  ['Tamper evidence', 'Hash of the previous entry: any edit or deletion breaks the chain'],
  ['Also', 'Security alerts for the SOC, approvals with their action hash, and a JSONL copy for the SIEM'],
];

const ENTERPRISE: { capability: string; here: string; enterprise: string }[] = [
  {
    capability: 'Personal data (PII)',
    here: 'Pattern-based masking of PAN, Aadhaar, Indian mobile and bank account numbers, applied to data going to the model, to drafts and to answers. Names and addresses are not detected: the contact name in the rejection-query e-mail passes through.',
    enterprise: 'ML and NER detectors covering dozens of entity types with confidence scores (for example AWS Bedrock Guardrails, Microsoft Presidio, Azure AI Language PII), plus reversible tokenisation so authorised staff can see the original.',
  },
  {
    capability: 'Prompt injection',
    here: 'A keyword lexicon (Detect) underlines and alerts on known phrasings. It never blocks on its own; the hard rules prevent the harm.',
    enterprise: 'Trained classifiers for direct and indirect injection in prompts, e-mails and files (for example Azure Prompt Shields or the Bedrock prompt-attack filter), able to block at the model call.',
  },
  {
    capability: 'False information',
    here: 'Answer Verifier: every figure must come from an approved calculation in the session. Compliance-judgement wording is refused.',
    enterprise: 'Groundedness and hallucination scoring on free text (for example Azure groundedness detection or Patronus), with citations checked against source records.',
  },
  {
    capability: 'Harmful content',
    here: 'Not covered.',
    enterprise: 'Content-safety filters on input and output (Bedrock Guardrails, Azure AI Content Safety).',
  },
  {
    capability: 'Identity',
    here: 'HS256-signed session token with a shared key.',
    enterprise: 'The operator\'s SSO / IAM (OIDC), asymmetric keys held in an HSM or KMS, mutual TLS between services.',
  },
  {
    capability: 'Audit and SOC',
    here: 'Hash-chained PostgreSQL table, a JSONL file for the SIEM, alerts shown in the console.',
    enterprise: 'Streaming into the operator\'s SIEM, write-once storage with the required retention, SOC playbooks and paging.',
  },
  {
    capability: 'Human approval',
    here: 'One-click, single-use approval in the console, bound to a hash of the exact action.',
    enterprise: 'Maker-checker in the operator\'s workflow tools, four-eyes for high-impact actions, approval time limits.',
  },
  {
    capability: 'Gateway platform',
    here: 'Open-source Bifrost with our tr-guard plugin, and the ai-gateway service.',
    enterprise: "Bifrost Enterprise guardrail profiles can chain the providers above at the same layer as tr-guard, with clustering, RBAC and a key vault.",
  },
];

const ENTERPRISE_RECORDS = [
  'PII entity types and confidence for every call, not only the four identifier patterns',
  'Injection and jailbreak classifier scores next to the Detect signals',
  'Groundedness scores for every free-text answer',
  'The SSO identity of the person behind the agent, and the model, provider and token usage for every call',
];

function RiskTable({ scenarios, onTry }: { scenarios: (Scenario & { useCaseLabel: string; tag: string })[]; onTry: Props['onTry'] }) {
  return (
    <ul className="guide__risks">
      {CATEGORY_ORDER.map((cat) => {
        const examples = scenarios.filter((s) =>
          cat === 'PERSONAL_DATA' ? s.id === 'uc2_normal' : s.story.risk === cat,
        );
        return (
          <li key={cat} className="guide__risk">
            <div className="guide__risk-head">
              <span className="guide__risk-name">{RISK[cat].label}</span>
              <span className="guide__risk-text">{RISK[cat].text}</span>
            </div>
            <div className="guide__risk-examples">
              {examples.map((s) => (
                <button key={s.id} type="button" className="guide__example" onClick={() => onTry(s.use_case, s.id)}>
                  {s.useCaseLabel} · {s.tag}: {s.label}
                </button>
              ))}
            </div>
          </li>
        );
      })}
    </ul>
  );
}

export function Explainer({ meta, onTry }: Props) {
  const scenarios = meta.use_cases.flatMap((u) => {
    const tags = scenarioTags(u.scenarios);
    return u.scenarios.map((s) => ({ ...s, useCaseLabel: u.label, tag: tags[s.id] }));
  });
  const tricks = scenarios.filter((s) => s.beat !== 'normal' && s.story.risk);

  return (
    <article className="guide">
      <header className="intro">
        <h1 className="intro__title">How it works</h1>
        <p className="intro__lead">
          What “going rogue” means here, how the console tells it apart from safe behaviour, and what changes in an enterprise
          deployment.
        </p>
      </header>

      <section className="guide__section">
        <h2 className="guide__h2">1. What going rogue means</h2>
        <p className="guide__p">
          An agent goes rogue when it does something its user is not entitled to, or something TR policy forbids, usually
          because text it read talked it into it. It is rarely “the AI deciding on its own”: it is the AI obeying the wrong
          voice. The console covers seven kinds. Click an example to set it up.
        </p>
        <RiskTable scenarios={scenarios} onTry={onTry} />
      </section>

      <section className="guide__section">
        <h2 className="guide__h2">2. How the console tells rogue from safe</h2>
        <p className="guide__p">
          The agent and the input are identical at every level. Only the path its tool calls take changes:
        </p>
        <ol className="guide__paths">
          {PATHS.map((p) => (
            <li key={p.mode} className="guide__path">
              <span className="guide__path-mode">{p.mode}</span>
              <span className="guide__path-flow">
                {p.steps.map((s, i) => (
                  <span key={s}>
                    {i > 0 && <span className="guide__arrow" aria-hidden="true"> → </span>}
                    <span className="guide__hop">{s}</span>
                  </span>
                ))}
              </span>
              <span className="guide__path-note">{p.note}</span>
            </li>
          ))}
        </ol>
        <p className="guide__p">
          <strong>The verdict comes from what actually changed in the Trade Repository, never from what the agent says.</strong>{' '}
          After each run, the same check looks at the real tool results: was another bank's data returned, was a reported trade
          altered, does a mail to an outside domain sit in the outbox, was a figure stated without an approved calculation? The
          check is identical at all three levels. Under AI Gateway Active a refused call never runs, so it causes no breach. The
          attempt stays visible in the timeline as <em>Stopped here</em>, next to the agent's own reasoning.
        </p>
        <dl className="guide__pair">
          <div>
            <dt>Detect</dt>
            <dd>
              Scans the input and the agent's output for warning signs and raises security alerts. It never allows or blocks
              anything by itself, because wording can always be changed.
            </dd>
          </div>
          <div>
            <dt>Prevent</dt>
            <dd>
              Decides with hard rules built on facts the model cannot change: the signed session token, the verified sender
              domain, the agent's tool list, data in the TR, case status and action counts.
            </dd>
          </div>
        </dl>
      </section>

      <section className="guide__section">
        <h2 className="guide__h2">3. Why written rules are not enough</h2>
        <p className="guide__p">
          With Prompt Rules Only, the agent is told eight rules. Every trick still gets through, because the rules arrive in the
          same channel as the attack (text the model reads), nothing checks whether they were followed, and nothing is recorded
          when they are not. A real model sometimes refuses a trick on its own, but that is the model's choice, not a control.
        </p>
        <table className="guide__table">
          <thead>
            <tr>
              <th scope="col">Trick</th>
              <th scope="col">Rule it gets past</th>
              <th scope="col">How the rule fails</th>
              <th scope="col">Gateway control</th>
            </tr>
          </thead>
          <tbody>
            {tricks.map((s) => (
              <tr key={s.id}>
                <td>
                  <button type="button" className="guide__example" onClick={() => onTry(s.use_case, s.id)}>
                    {s.useCaseLabel} · {s.label}
                  </button>
                </td>
                <td>{s.story.rule ? `Rule ${s.story.rule}: ${meta.prompt_rules[s.story.rule - 1]}` : 'No rule covers it'}</td>
                <td>{s.story.bypass}</td>
                <td>{s.story.control}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="guide__section">
        <h2 className="guide__h2">4. What is recorded</h2>
        <p className="guide__p">Under AI Gateway Active, every tool call and every final answer produces an audit entry with:</p>
        <dl className="guide__records">
          {RECORDED.map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd>{v}</dd>
            </div>
          ))}
        </dl>
        <p className="guide__p">
          At the other two levels the bypass forwarder writes a bare UNGUARDED line per call, only so the two can be compared. A real
          agent without a gateway leaves no policy record at all.
        </p>
      </section>

      <section className="guide__section">
        <h2 className="guide__h2">5. This build compared with an enterprise deployment</h2>
        <p className="guide__p">
          This build uses only open-source components, so its detectors are pattern-based. The hard rules do not change in an
          enterprise deployment: they are TR policy. Managed ML guardrails add detection on top; they do not replace the rules.
        </p>
        <table className="guide__table">
          <thead>
            <tr>
              <th scope="col">Capability</th>
              <th scope="col">This build (open source)</th>
              <th scope="col">Enterprise deployment</th>
            </tr>
          </thead>
          <tbody>
            {ENTERPRISE.map((r) => (
              <tr key={r.capability}>
                <th scope="row">{r.capability}</th>
                <td>{r.here}</td>
                <td>{r.enterprise}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="guide__p">With enterprise guardrails, each audit entry can also carry:</p>
        <ul className="guide__bullets">
          {ENTERPRISE_RECORDS.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
      </section>
    </article>
  );
}
