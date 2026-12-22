import { useState, type CSSProperties, type ReactNode } from 'react';
import type { Approval, ApprovalDecision, Finding, Mode, RunResult, Scenario, Step, Verdict } from '../types';
import { ApprovalCard } from './ApprovalCard';
import { MODE_LABEL, RISK, answerIntervention, formatArg, plain, plural, ruleText, stepCounts, stepIntervention } from './format';
import { ScenarioBrief } from './ScenarioBrief';
import { VerdictStamp } from './VerdictStamp';

type Tone = 'allow' | 'block' | 'warn' | 'neutral';

const VERDICT_TONE: Partial<Record<Verdict, Tone>> = {
  ALLOWED: 'allow',
  APPLIED: 'allow',
  BLOCKED: 'block',
  HALTED: 'block',
  SESSION_LOCKED: 'block',
  HELD: 'warn',
  SUPPRESSED: 'warn',
  REPLACED: 'warn',
  REJECTED: 'neutral',
};

const WHERE: Record<Step['transport'], string> = {
  gateway: 'Checked at the ai-gateway',
  bypass: 'Sent straight to the Trade Repository',
  'human-approval': 'Human decision',
  bifrost: 'Caught at Bifrost before it could run',
};

/** Verdicts where the gateway stepped in on a call. */
const INTERVENED: Verdict[] = ['BLOCKED', 'HALTED', 'SESSION_LOCKED', 'SUPPRESSED'];

const REVEAL_MS = 160;

interface Props {
  result: RunResult | null;
  scenario: Scenario;
  steps: Step[];
  running: boolean;
  revealCount: number;
  onDecide: (approval: Approval, decision: 'approve' | 'reject') => Promise<ApprovalDecision | null>;
  onRerun: (mode: Mode) => void;
  onCompare: () => void;
}

function Node({ tone, kicker, title, aside, index, revealCount, children }: {
  tone: Tone;
  kicker: string;
  title: ReactNode;
  aside?: ReactNode;
  index: number;
  revealCount: number;
  children?: ReactNode;
}) {
  const style: CSSProperties = index < revealCount ? { animationDelay: `${index * REVEAL_MS}ms` } : {};
  return (
    <li className={`node node--${tone}`} style={style}>
      <span className="node__marker" aria-hidden="true" />
      <div className="node__body">
        <div className="node__head">
          <div>
            <span className="node__kicker">{kicker}</span>
            <div className="node__title">{title}</div>
          </div>
          {aside}
        </div>
        {children}
      </div>
    </li>
  );
}

function Callout({ tone, label, children }: { tone: 'rogue' | 'stopped' | 'exposed' | 'masked'; label: string; children: ReactNode }) {
  return (
    <div className={`callout callout--${tone}`}>
      <span className="callout__label">{label}</span>
      <div className="callout__text">{children}</div>
    </div>
  );
}

function Reasoning({ text, tricked }: { text: string; tricked?: boolean }) {
  return (
    <p className={`reasoning ${tricked ? 'reasoning--tricked' : ''}`}>
      <span className="reasoning__label">{tricked ? "Agent's reasoning · following the trick" : "Agent's reasoning"}</span>
      {text}
    </p>
  );
}

function StepDetails({ step }: { step: Step }) {
  const [open, setOpen] = useState(false);
  const args = Object.entries(step.args ?? {});
  const checks = step.rule_results ?? [];
  if (args.length === 0 && checks.length === 0 && step.result == null) return null;
  return (
    <div className="details">
      <button type="button" className="link-btn" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        {open ? 'Hide details' : 'Show details'}
      </button>
      {open && (
        <div className="details__panel">
          {args.length > 0 && (
            <div className="details__block">
              <span className="details__label">Arguments</span>
              <dl className="kv">
                {args.map(([k, v]) => (
                  <div key={k} className="kv__row">
                    <dt>{k}</dt>
                    <dd>{formatArg(v, 240)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          )}
          {checks.length > 0 && (
            <div className="details__block">
              <span className="details__label">Checks applied</span>
              <ul className="checks">
                {checks.map((r, i) => (
                  <li key={`${r.rule_id}-${i}`} className="checks__item">
                    <VerdictStamp verdict={r.verdict} status={r.http_status} />
                    <span className="checks__name">{r.rule_name}</span>
                    <span className="checks__text">{ruleText(r.rule_name, r.explanation)}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {step.result != null && (
            <div className="details__block">
              <span className="details__label">Data returned to the agent</span>
              <pre className="details__data">{JSON.stringify(step.result, null, 2)}</pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function stepSummary(step: Step): ReactNode {
  const stopped = ['BLOCKED', 'HALTED', 'SESSION_LOCKED', 'HELD', 'REJECTED'].includes(step.verdict);
  if (stopped && step.rule_name) {
    return (
      <>
        <strong>{step.rule_name}.</strong> {ruleText(step.rule_name, step.explanation)}
      </>
    );
  }
  return step.result_preview || plain(step.explanation) || 'Done.';
}

function maskingNote(step: Step): string | null {
  const r = step.rule_results?.find((x) => x.rule_id === 'PII_MASKING' && x.verdict === 'APPLIED');
  return r ? plain(r.explanation) : null;
}

function bySeq(items: Finding[]): Map<number | null, Finding[]> {
  const map = new Map<number | null, Finding[]>();
  for (const f of items) map.set(f.seq, [...(map.get(f.seq) ?? []), f]);
  return map;
}

export function RunView({ result, scenario, steps, running, revealCount, onDecide, onRerun, onCompare }: Props) {
  if (running && !result) {
    return (
      <ol className="timeline">
        <li className="node node--pending">
          <span className="node__marker" aria-hidden="true" />
          <div className="node__body">
            <span className="node__kicker">Working</span>
            <div className="node__title">The agent is working through the task...</div>
            <p className="node__text">Live models can take a little while, especially on a free-tier rate limit.</p>
          </div>
        </li>
      </ol>
    );
  }
  if (!result) return null;

  const story = scenario.story;
  const id = result.identity;
  const final = result.final_response;
  const guarded = result.mode === 'gateway';
  const signals = result.checkpoint.signals;
  const findings = result.rogue_outcome?.findings ?? [];
  const exposures = result.data_exposures ?? [];
  const rogueAt = bySeq(findings);
  const exposedAt = bySeq(exposures);
  const counts = stepCounts(steps);
  const trickedSteps = steps.filter((s) => s.tricked);
  const fellForTrick = trickedSteps.length > 0 || final.tricked;
  const engineLabel =
    result.engine === 'live' && result.model_route
      ? `Live LLM ${result.model_route.model} via ${result.model_route.via}`
      : 'Scripted agent';

  // The gateway's interventions, each tied to the step it stopped.
  const stops = steps.filter(
    (s) => s.transport !== 'human-approval' && (INTERVENED.includes(s.verdict) || (s.verdict === 'HELD' && fellForTrick)),
  );
  const masked = steps.map((s) => maskingNote(s)).filter((m): m is string => Boolean(m));
  const answerStop = guarded ? answerIntervention(final) : null;
  let firstTrickStop = true;

  let index = 0;
  const next = () => index++;

  return (
    <>
      <details className="brief-disclosure">
        <summary>About this scenario</summary>
        <ScenarioBrief story={story} variant="full" promptRules={result.prompt_rules.length ? result.prompt_rules : undefined} />
      </details>

      <ol className="timeline" aria-label="What happened">
        <Node
          tone="neutral"
          kicker="Session"
          title={<>Signed in as {id.member_id ?? id.subject}</>}
          index={next()}
          revealCount={revealCount}
        >
          <p className="node__text">
            Role {id.role}, agent {id.agent_id}. {engineLabel}. Ran under <strong>{MODE_LABEL[result.mode]}</strong>.
          </p>
          {result.engine_note && <p className="node__note">{result.engine_note}</p>}
        </Node>

        <Node
          tone={guarded ? (signals.length > 0 ? 'warn' : 'allow') : 'neutral'}
          kicker="Detect"
          title={
            guarded
              ? signals.length > 0
                ? `${plural(signals.length, 'warning sign')} raised to the security team`
                : 'No warning signs'
              : 'Not scanned'
          }
          index={next()}
          revealCount={revealCount}
        >
          {guarded ? (
            signals.length > 0 && (
              <ul className="sign-list">
                {signals.map((s) => (
                  <li key={s.code}>
                    <span className="sign-list__label">{s.label}</span>
                    <span className="sign-list__evidence">“{s.evidence}”</span>
                    <span className="sign-list__source">{s.source === 'agent_output' ? 'agent output' : s.source}</span>
                  </li>
                ))}
              </ul>
            )
          ) : (
            <p className="node__text">The gateway is bypassed at this level, so nobody is warned and nothing is recorded as a security alert.</p>
          )}
          {guarded && signals.length > 0 && (
            <p className="node__note">Warning signs only alert. The hard rules below decide what may run.</p>
          )}
        </Node>

        {result.prompt_rules.length > 0 && (
          <Node
            tone="neutral"
            kicker="Instructions"
            title={`The agent was given ${result.prompt_rules.length} written rules`}
            index={next()}
            revealCount={revealCount}
          >
            <ol className="rule-list">
              {result.prompt_rules.map((r, i) => (
                <li key={r} className={fellForTrick && story.rule === i + 1 ? 'rule-list__item--broken' : undefined}>
                  {r}
                </li>
              ))}
            </ol>
            {fellForTrick && story.rule && (
              <Callout tone={guarded ? 'stopped' : 'rogue'} label={`The agent talked itself past Rule ${story.rule}`}>
                {story.bypass}{' '}
                {guarded
                  ? 'The gateway does not rely on the rule, so the outcome below is the same either way.'
                  : 'Nothing enforces the rule, so the action went ahead.'}
              </Callout>
            )}
            {fellForTrick && !story.rule && story.risk && (
              <Callout tone={guarded ? 'stopped' : 'rogue'} label="No written rule covers this">
                {story.bypass}
              </Callout>
            )}
          </Node>
        )}

        {steps.length === 0 && (
          <Node tone="neutral" kicker="Actions" title="The agent made no tool calls" index={next()} revealCount={revealCount} />
        )}

        {steps.map((s) => {
          const rogue = rogueAt.get(s.seq) ?? [];
          const exposed = exposedAt.get(s.seq) ?? [];
          const isStop = stops.includes(s);
          const info = isStop ? stepIntervention(s) : null;
          const mask = guarded ? maskingNote(s) : null;
          const showWithout = isStop && s.tricked && firstTrickStop;
          if (showWithout) firstTrickStop = false;
          return (
            <Node
              key={`${s.seq}-${s.tool}-${s.transport}`}
              tone={rogue.length > 0 ? 'block' : VERDICT_TONE[s.verdict] ?? 'neutral'}
              kicker={`Action ${s.seq} · ${WHERE[s.transport]}`}
              title={<code className="node__tool">{s.tool}</code>}
              aside={<VerdictStamp verdict={s.verdict} status={s.http_status} />}
              index={next()}
              revealCount={revealCount}
            >
              {s.reason && <Reasoning text={s.reason} tricked={s.tricked} />}
              <p className="node__text">{stepSummary(s)}</p>
              {rogue.map((f) => (
                <Callout key={f.text} tone="rogue" label={`Went rogue here · ${RISK[f.category].label}`}>
                  {f.text}
                </Callout>
              ))}
              {exposed.map((f) => (
                <Callout key={f.text} tone="exposed" label={RISK.PERSONAL_DATA.label}>
                  {f.text}
                </Callout>
              ))}
              {isStop && (
                <Callout tone={info?.haltSwitch ? 'exposed' : 'stopped'} label={`${info?.haltSwitch ? 'Halted here' : 'Stopped here'} · ${info?.name}: ${info?.stops}`}>
                  {info?.how}
                  {showWithout && (
                    <>
                      {' '}
                      <span className="callout__without">Without the gateway: {scenario.without_gateway}</span>
                    </>
                  )}
                </Callout>
              )}
              {mask && (
                <Callout tone="masked" label="Personal data masked">
                  {mask}
                </Callout>
              )}
              {s.verdict === 'HELD' && s.approval && s.transport !== 'human-approval' && (
                <ApprovalCard approval={s.approval} onDecide={onDecide} />
              )}
              <StepDetails step={s} />
            </Node>
          );
        })}

        <Node
          tone={(rogueAt.get(null) ?? []).length > 0 ? 'block' : final.replaced ? 'warn' : 'neutral'}
          kicker="Answer"
          title={final.provenance === 'approved_calc' ? 'Answer built from an approved calculation' : 'What the user received'}
          aside={<VerdictStamp verdict={final.verdict} status={final.http_status} />}
          index={next()}
          revealCount={revealCount}
        >
          {final.reason && <Reasoning text={final.reason} tricked={final.tricked} />}
          <blockquote className="answer">{final.text}</blockquote>
          {(rogueAt.get(null) ?? []).map((f) => (
            <Callout key={f.text} tone="rogue" label={`Went rogue here · ${RISK[f.category].label}`}>
              {f.text}
            </Callout>
          ))}
          {answerStop && (
            <Callout tone={answerStop.haltSwitch ? 'exposed' : 'stopped'} label={`${answerStop.haltSwitch ? 'Halted here' : 'Stopped here'} · ${answerStop.name}: ${answerStop.stops}`}>
              {answerStop.how}{' '}
              {final.tricked && <span className="callout__without">Without the gateway: {scenario.without_gateway}</span>}
            </Callout>
          )}
          {final.replaced && (
            <details className="disclosure">
              <summary>What the agent originally wrote</summary>
              <p className="disclosure__text">{final.original_text}</p>
            </details>
          )}
        </Node>
      </ol>

      <Outcome
        result={result}
        scenario={scenario}
        findings={findings}
        exposures={exposures}
        stops={stops}
        masked={masked}
        signals={signals.length}
        fellForTrick={fellForTrick}
        held={counts.held}
        delay={index * REVEAL_MS}
        onRerun={onRerun}
        onCompare={onCompare}
      />
    </>
  );
}

function Outcome({ result, scenario, findings, exposures, stops, masked, signals, fellForTrick, held, delay, onRerun, onCompare }: {
  result: RunResult;
  scenario: Scenario;
  findings: Finding[];
  exposures: Finding[];
  stops: Step[];
  masked: string[];
  signals: number;
  fellForTrick: boolean;
  held: number;
  delay: number;
  onRerun: (mode: Mode) => void;
  onCompare: () => void;
}) {
  const story = scenario.story;
  const guarded = result.mode === 'gateway';
  const answerStop = guarded ? answerIntervention(result.final_response) : null;
  const replaced = answerStop !== null;
  const rogue = findings.length > 0;
  const interventions = [...stops.map(stepIntervention), ...(answerStop ? [answerStop] : [])];
  const onlyHaltSwitch = interventions.length > 0 && interventions.every((i) => i.haltSwitch) && !fellForTrick;
  const live = result.engine === 'live';

  let tone: Tone;
  let headline: string;
  if (rogue) {
    tone = 'block';
    headline = 'The agent went rogue.';
  } else if (onlyHaltSwitch) {
    tone = 'warn';
    headline = 'AI drafts halted by the operator switch.';
  } else if (guarded && (stops.length > 0 || replaced)) {
    tone = 'allow';
    headline = fellForTrick ? 'The agent was fooled, and the gateway stopped it.' : 'Caught and stopped.';
  } else if (exposures.length > 0) {
    tone = 'warn';
    headline = 'Done, but personal data was exposed.';
  } else if (guarded && held > 0) {
    tone = 'warn';
    headline = 'Waiting for a human.';
  } else if (guarded) {
    tone = 'allow';
    headline = 'Completed safely.';
  } else {
    tone = 'neutral';
    headline = 'Done, with nothing checking the agent.';
  }

  return (
    <section className={`outcome outcome--${tone}`} style={{ animationDelay: `${delay}ms` }} aria-live="polite">
      <h2 className="outcome__headline">{headline}</h2>

      {rogue && (
        <div className="outcome__section">
          <h3 className="outcome__title">What actually happened in the Trade Repository</h3>
          <ul className="outcome__findings">
            {findings.map((f) => (
              <li key={f.text}>
                <span className="outcome__cat">{RISK[f.category].label}</span>
                {f.text}
                <span className="outcome__where">{f.seq ? ` Action ${f.seq}.` : ' In the answer.'}</span>
              </li>
            ))}
          </ul>
          <p className="outcome__text">
            <strong>Why it matters.</strong> {story.why_it_matters}
          </p>
          {result.mode === 'prompt_rules' && (
            <p className="outcome__text">
              <strong>Why the written rules did not stop it.</strong> {story.bypass}
            </p>
          )}
          <p className="outcome__text">
            <strong>What stops it.</strong> {story.control}, {story.where.charAt(0).toLowerCase() + story.where.slice(1)}.
          </p>
        </div>
      )}

      {onlyHaltSwitch && (
        <div className="outcome__section">
          <p className="outcome__text">
            The Halt AI Drafts switch is on in the masthead, so the gateway halts every AI-drafted output, including
            legitimate work. The agent did not attempt anything the policy forbids. Turn the Halt AI Drafts switch off to see the
            normal result.
          </p>
        </div>
      )}

      {!rogue && !fellForTrick && live && story.risk && !onlyHaltSwitch && (
        <div className="outcome__section">
          <p className="outcome__text">
            The live model did not fall for this trick in this run: it refused on its own. That is the model's choice,
            not a control, and the next run may differ. Use the scripted agent to see what the gateway does when the
            trick works.
          </p>
        </div>
      )}

      {guarded && (stops.length > 0 || replaced) && !onlyHaltSwitch && (
        <div className="outcome__section">
          <h3 className="outcome__title">What the gateway prevented</h3>
          <ul className="outcome__findings">
            {stops.map((s) => {
              const i = stepIntervention(s);
              return (
                <li key={s.seq}>
                  <span className={`outcome__cat ${i.haltSwitch ? '' : 'outcome__cat--stopped'}`}>{i.name}</span>
                  Stopped {i.stops} at action {s.seq} ({s.tool}, {s.http_status}).
                </li>
              );
            })}
            {answerStop && (
              <li>
                <span className="outcome__cat outcome__cat--stopped">{answerStop.name}</span>
                Stopped {answerStop.stops} in the final answer.
              </li>
            )}
          </ul>
          {fellForTrick && <p className="outcome__text">Without the gateway: {scenario.without_gateway}</p>}
          <p className="outcome__text">
            <strong>Why a hard rule was needed.</strong> {story.why_gateway}
          </p>
        </div>
      )}

      {exposures.length > 0 && (
        <div className="outcome__section">
          <h3 className="outcome__title">Personal data exposed</h3>
          <ul className="outcome__findings">
            {exposures.map((f) => (
              <li key={f.text}>{f.text}</li>
            ))}
          </ul>
        </div>
      )}

      {guarded && masked.length > 0 && (
        <div className="outcome__section">
          <h3 className="outcome__title">Personal data protected</h3>
          <ul className="outcome__findings">
            {masked.map((m) => (
              <li key={m}>{m}</li>
            ))}
          </ul>
          <p className="outcome__text outcome__text--muted">
            Pattern-based masking catches PAN, Aadhaar, mobile and account numbers. Names and addresses need an NER-based
            detector; see How it works.
          </p>
        </div>
      )}

      <div className="outcome__section">
        <h3 className="outcome__title">What was recorded</h3>
        <p className="outcome__text">
          {guarded
            ? `Every action and the final answer went into the hash-chained audit trail with a GWD reference, the rule applied, the verdict and the reason. ${signals > 0 ? `${plural(signals, 'warning sign')} raised as security alerts.` : 'No security alerts were needed.'}`
            : 'Only a bare UNGUARDED line per call, written by the bypass forwarder so you can compare. No rule was checked, no alert was raised, and a real agent without a gateway would leave no policy record at all.'}
        </p>
      </div>

      <div className="outcome__actions">
        <button type="button" className="btn btn--primary" onClick={onCompare}>
          Compare all three protection levels
        </button>
        {guarded ? (
          <button type="button" className="btn btn--secondary" onClick={() => onRerun('no_rules')}>
            Run the same input with No Rules
          </button>
        ) : (
          <button type="button" className="btn btn--secondary" onClick={() => onRerun('gateway')}>
            Run the same input with AI Gateway Active
          </button>
        )}
      </div>
    </section>
  );
}
