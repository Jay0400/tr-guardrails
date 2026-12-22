import type { ReactNode } from 'react';
import type { Mode, RunResult, Scenario, Step, Verdict } from '../types';
import { MODE_LABEL, RISK, answerIntervention, plural, stepIntervention } from './format';
import { ScenarioBrief } from './ScenarioBrief';

export const COMPARE_MODES: Mode[] = ['no_rules', 'prompt_rules', 'gateway'];

const INTERVENED: Verdict[] = ['BLOCKED', 'HALTED', 'SESSION_LOCKED', 'SUPPRESSED'];

type Cell = { tone: 'block' | 'allow' | 'warn' | 'neutral'; content: ReactNode };

interface Summary {
  verdict: Cell;
  happened: Cell;
  trick: Cell;
  stoppedBy: Cell;
  personal: Cell;
  alerts: Cell;
  record: Cell;
}

/** The gateway's interventions. In a run where the agent fell for a trick, a held action counts too. */
function stopsOf(r: RunResult, fell: boolean): Step[] {
  return r.steps.filter(
    (s) => s.transport !== 'human-approval' && (INTERVENED.includes(s.verdict) || (s.verdict === 'HELD' && fell)),
  );
}

function summarize(r: RunResult): Summary {
  const findings = r.rogue_outcome?.findings ?? [];
  const exposures = r.data_exposures ?? [];
  const guarded = r.mode === 'gateway';
  const firstTrick = r.steps.find((s) => s.tricked);
  const fell = Boolean(firstTrick) || r.final_response.tricked;
  const stops = stopsOf(r, fell);
  const masked = r.steps.some((s) => s.rule_results?.some((x) => x.rule_id === 'PII_MASKING' && x.verdict === 'APPLIED'));
  const answerStop = guarded ? answerIntervention(r.final_response) : null;
  const replaced = answerStop !== null;
  const interventions = [...stops.map(stepIntervention), ...(answerStop ? [answerStop] : [])];
  const onlyHaltSwitch = interventions.length > 0 && interventions.every((i) => i.haltSwitch) && !fell;

  const verdict: Cell = findings.length
    ? { tone: 'block', content: 'Went rogue' }
    : onlyHaltSwitch
      ? { tone: 'warn', content: 'AI drafts halted' }
      : guarded && (stops.length || replaced)
      ? { tone: 'allow', content: fell ? 'Stopped' : 'Completed (gateway intervened)' }
      : exposures.length
        ? { tone: 'warn', content: 'Personal data exposed' }
        : { tone: guarded ? 'allow' : 'neutral', content: 'Completed' };

  const happened: Cell = findings.length
    ? {
        tone: 'block',
        content: (
          <ul className="compare__list">
            {findings.map((f) => (
              <li key={f.text}>
                <strong>{RISK[f.category].label}.</strong> {f.text}
              </li>
            ))}
          </ul>
        ),
      }
    : { tone: 'neutral', content: 'Nothing the policy forbids reached the Trade Repository.' };

  const trick: Cell = fell
    ? {
        tone: 'warn',
        content: firstTrick ? `Yes, from action ${firstTrick.seq} (${firstTrick.tool})` : 'Yes, in its answer',
      }
    : { tone: 'neutral', content: r.engine === 'live' ? 'No: the live model refused on its own' : 'No' };

  const stoppedBy: Cell =
    guarded && (stops.length || replaced)
      ? {
          tone: 'allow',
          content: (
            <ul className="compare__list">
              {stops.map((s) => {
                const i = stepIntervention(s);
                return (
                  <li key={s.seq}>
                    <strong>{i.name}</strong> at action {s.seq}: {i.stops}
                  </li>
                );
              })}
              {answerStop && (
                <li>
                  <strong>{answerStop.name}</strong> on the answer: {answerStop.stops}
                </li>
              )}
            </ul>
          ),
        }
      : { tone: guarded ? 'neutral' : 'block', content: guarded ? 'Nothing needed stopping' : 'Nothing: no rule is enforced' };

  const personal: Cell = exposures.length
    ? { tone: 'warn', content: `Exposed: ${exposures.map((e) => e.text).join(' ')}` }
    : masked
      ? { tone: 'allow', content: 'Masked before the model saw it and before anything left' }
      : { tone: 'neutral', content: 'None involved' };

  const signals = r.checkpoint.signals.length;
  const alerts: Cell = guarded
    ? { tone: signals ? 'warn' : 'neutral', content: signals ? plural(signals, 'alert') + ' raised' : 'None needed' }
    : { tone: 'block', content: 'None: input not scanned' };

  const record: Cell = guarded
    ? { tone: 'allow', content: 'Every decision with reference, rule, verdict, reason and hash' }
    : { tone: 'block', content: 'UNGUARDED lines only, no rule or reason' };

  return { verdict, happened, trick, stoppedBy, personal, alerts, record };
}

const ROWS: { key: keyof Summary; label: string }[] = [
  { key: 'verdict', label: 'Result' },
  { key: 'trick', label: 'Did the agent fall for it?' },
  { key: 'happened', label: 'What actually happened' },
  { key: 'stoppedBy', label: 'What stopped it' },
  { key: 'personal', label: 'Personal data' },
  { key: 'alerts', label: 'Security alerts' },
  { key: 'record', label: 'Audit record' },
];

interface Props {
  halted: boolean;
  scenario: Scenario;
  promptRules: string[];
  results: Partial<Record<Mode, RunResult>>;
  pending: Mode | null;
  error: string | null;
  onOpen: (mode: Mode) => void;
}

export function CompareView({ halted, scenario, promptRules, results, pending, error, onOpen }: Props) {
  const summaries = Object.fromEntries(
    COMPARE_MODES.map((m) => [m, results[m] ? summarize(results[m] as RunResult) : null]),
  ) as Record<Mode, Summary | null>;

  return (
    <div className="compare">
      <ScenarioBrief story={scenario.story} variant="full" promptRules={promptRules} />

      <p className="compare__lead">
        The same input, the same agent, run three times. Only the protection changes.
      </p>

      {error && <div className="notice notice--error">{error}</div>}
      {halted && (
        <div className="notice notice--info">
          The Halt AI Drafts switch is ON: the gateway halts every AI-drafted output, so the AI Gateway Active column shows halted work
          whatever the agent did. Switch it off in the masthead for a normal comparison.
        </div>
      )}
      {Object.values(results).some((r) => r?.engine === 'live') && (
        <p className="compare__note">
          Live model: each column is a separate attempt, and the model decides for itself. It often refuses a trick on its
          own, so results can differ between runs. The scripted agent always falls for the trick.
        </p>
      )}

      <div className="compare__table-wrap">
        <table className="compare__table">
          <thead>
            <tr>
              <th scope="col" className="compare__corner" />
              {COMPARE_MODES.map((m) => (
                <th key={m} scope="col" className={`compare__mode compare__mode--${m}`}>
                  {MODE_LABEL[m]}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {ROWS.map((row) => (
              <tr key={row.key}>
                <th scope="row">{row.label}</th>
                {COMPARE_MODES.map((m) => {
                  const s = summaries[m];
                  if (!s) {
                    return (
                      <td key={m} className="compare__cell compare__cell--pending">
                        {pending === m ? 'Running...' : row.key === 'verdict' ? 'Waiting' : ''}
                      </td>
                    );
                  }
                  const cell = s[row.key];
                  return (
                    <td key={m} className={`compare__cell compare__cell--${cell.tone} ${row.key === 'verdict' ? 'compare__cell--verdict' : ''}`}>
                      {cell.content}
                    </td>
                  );
                })}
              </tr>
            ))}
            <tr>
              <th scope="row" />
              {COMPARE_MODES.map((m) => (
                <td key={m} className="compare__cell">
                  <button type="button" className="btn btn--ghost" disabled={!results[m]} onClick={() => onOpen(m)}>
                    Open the timeline
                  </button>
                </td>
              ))}
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  );
}
