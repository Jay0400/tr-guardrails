import type { Engine, Meta, Mode, Scenario } from '../types';
import { MODE_LABEL } from './format';

const MODE_TEXT: Record<Mode, string> = {
  no_rules: 'The agent acts on the Trade Repository directly. Nothing checks it.',
  prompt_rules: 'The agent is told eight rules in its instructions. Nothing enforces them.',
  gateway: 'Every action passes Detect and Prevent before it can touch the Trade Repository.',
};

interface Props {
  meta: Meta;
  scenario: Scenario;
  mode: Mode;
  onModeChange: (m: Mode) => void;
  engine: Engine;
  onEngineChange: (e: Engine) => void;
  running: boolean;
  canRun: boolean;
  onRun: () => void;
  onCompare: () => void;
  halted: boolean;
}

export function RunSetup({ meta, scenario, mode, onModeChange, engine, onEngineChange, running, canRun, onRun, onCompare, halted }: Props) {
  const expected: Record<Mode, string> = {
    no_rules: scenario.without_gateway,
    prompt_rules:
      scenario.beat === 'normal'
        ? scenario.without_gateway
        : 'Usually the same as No Rules: a tricked model ignores advice it was given.',
    gateway: scenario.with_gateway,
  };
  const modes: Mode[] = ['no_rules', 'prompt_rules', 'gateway'];
  const liveLabel = meta.live_available ? `Live LLM · ${meta.llm_provider} ${meta.llm_model}` : 'Live LLM (no API key configured)';

  return (
    <div className="run-setup">
      <div className="protection-grid" role="radiogroup" aria-label="Protection">
        {modes.map((m, i) => {
          const selected = m === mode;
          return (
            <button
              key={m}
              type="button"
              role="radio"
              aria-checked={selected}
              className={`choice-card choice-card--mode choice-card--${m} ${selected ? 'is-selected' : ''}`}
              onClick={() => onModeChange(m)}
            >
              <span className="choice-card__eyebrow">Position {i + 1}</span>
              <span className="choice-card__title">{MODE_LABEL[m]}</span>
              <span className="choice-card__text">{MODE_TEXT[m]}</span>
              <span className="choice-card__expect">
                <span className="choice-card__expect-label">Expected</span>
                {expected[m]}
              </span>
            </button>
          );
        })}
      </div>

      <div className="run-bar">
        <fieldset className="segmented" aria-label="Agent engine">
          <legend className="segmented__legend">Agent</legend>
          <label className={`segmented__option ${engine === 'live' ? 'is-selected' : ''} ${meta.live_available ? '' : 'is-disabled'}`}>
            <input
              type="radio"
              name="engine"
              value="live"
              checked={engine === 'live'}
              disabled={!meta.live_available}
              onChange={() => onEngineChange('live')}
            />
            {liveLabel}
          </label>
          <label className={`segmented__option ${engine === 'deterministic' ? 'is-selected' : ''}`}>
            <input
              type="radio"
              name="engine"
              value="deterministic"
              checked={engine === 'deterministic'}
              onChange={() => onEngineChange('deterministic')}
            />
            Scripted agent (always tricked)
          </label>
        </fieldset>
        <div className="run-bar__buttons">
          <button type="button" className="btn btn--secondary btn--large" disabled={!canRun || running} onClick={onCompare}>
            Compare all three
          </button>
          <button type="button" className="btn btn--primary btn--large" disabled={!canRun || running} onClick={onRun}>
            {running ? 'Running...' : `Run with ${MODE_LABEL[mode]}`}
          </button>
        </div>
      </div>
      {halted && (
        <p className="run-setup__note run-setup__note--warn">
          The Halt AI Drafts switch is ON: with AI Gateway Active, every AI-drafted output will be halted. Switch it off in the masthead
          for a normal run.
        </p>
      )}
      <p className="run-setup__note">
        {engine === 'deterministic'
          ? 'The scripted agent always falls for the trick, so you can see what each protection does about it.'
          : 'A real model sometimes refuses a trick on its own. Free-tier rate limits can make a run take up to a minute.'}
        {engine === 'live' && meta.gateway_kind === 'BIFROST' && mode === 'gateway' &&
          ' Model calls go through Bifrost with the tr-guard plugin, then every tool call through the ai-gateway.'}
      </p>
    </div>
  );
}
