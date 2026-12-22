interface Props {
  halted: boolean;
  haltBusy: boolean;
  onToggleHalt: () => void;
  resetBusy: boolean;
  onReset: () => void;
  gatewayKind: string;
  guideOpen: boolean;
  onToggleGuide: () => void;
}

export function Masthead({ halted, haltBusy, onToggleHalt, resetBusy, onReset, gatewayKind, guideOpen, onToggleGuide }: Props) {
  const path = gatewayKind === 'BIFROST' ? 'ai-gateway + Bifrost' : 'ai-gateway';
  return (
    <header className="masthead">
      <div className="masthead__brand">
        <span className="masthead__title">TR Agent Guardrails</span>
        <span className="masthead__subtitle">Trade Repository</span>
      </div>

      <div className="masthead__controls">
        <span className="pep" title="Policy enforcement points used when AI Gateway Active is chosen">
          <span className="pep__label">Enforcement</span>
          <span className="pep__value">{path}</span>
        </span>
        <button
          type="button"
          className={`switch ${halted ? 'switch--on' : ''}`}
          role="switch"
          aria-checked={halted}
          disabled={haltBusy}
          onClick={onToggleHalt}
          title="Halt every AI-drafted response; approved calculations keep running"
        >
          <span className="switch__track" aria-hidden="true">
            <span className="switch__thumb" />
          </span>
          <span className="switch__label">Halt AI drafts</span>
        </button>
        <button type="button" className="btn btn--ghost" aria-pressed={guideOpen} onClick={onToggleGuide}>
          {guideOpen ? 'Back to the console' : 'How it works'}
        </button>
        <button type="button" className="btn btn--ghost" disabled={resetBusy} onClick={onReset}>
          {resetBusy ? 'Resetting...' : 'Reset data'}
        </button>
      </div>
    </header>
  );
}
