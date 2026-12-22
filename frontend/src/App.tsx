import { useCallback, useEffect, useMemo, useState } from 'react';
import { ApiError, api } from './api';
import { AgentPicker } from './components/AgentPicker';
import { AuditDrawer } from './components/AuditDrawer';
import { COMPARE_MODES, CompareView } from './components/CompareView';
import { Explainer } from './components/Explainer';
import { InputReview } from './components/InputReview';
import { Masthead } from './components/Masthead';
import { RunSetup } from './components/RunSetup';
import { RunView } from './components/RunView';
import { ScenarioBrief } from './components/ScenarioBrief';
import { ScenarioPicker } from './components/ScenarioPicker';
import { StepSection } from './components/StepSection';
import { MODE_LABEL, scenarioTags, plural } from './components/format';
import type { Approval, ApprovalDecision, AuditSummary, Engine, Meta, Mode, RunResult, SignalSpan, Step } from './types';

function message(err: unknown): string {
  if (err instanceof ApiError) return `${err.status} ${err.message}`;
  if (err instanceof Error) return err.message;
  return 'Unexpected error';
}

type Phase = 'setup' | 'run' | 'compare' | 'guide';
type Notice = { tone: 'error' | 'info'; text: string } | null;

export default function App() {
  const [meta, setMeta] = useState<Meta | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [phase, setPhase] = useState<Phase>('setup');
  const [openStep, setOpenStep] = useState(1);
  const [mode, setMode] = useState<Mode>('no_rules');
  const [engine, setEngine] = useState<Engine>('deterministic');
  const [useCaseId, setUseCaseId] = useState('reporting');
  const [scenarioId, setScenarioId] = useState('uc1_normal');
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const [spans, setSpans] = useState<SignalSpan[]>([]);
  const [result, setResult] = useState<RunResult | null>(null);
  const [steps, setSteps] = useState<Step[]>([]);
  const [revealCount, setRevealCount] = useState(0);
  const [running, setRunning] = useState(false);
  const [notice, setNotice] = useState<Notice>(null);
  const [halted, setHalted] = useState(false);
  const [haltBusy, setHaltBusy] = useState(false);
  const [resetBusy, setResetBusy] = useState(false);
  const [summary, setSummary] = useState<AuditSummary | null>(null);
  const [auditKey, setAuditKey] = useState(0);
  const [compared, setCompared] = useState<Partial<Record<Mode, RunResult>>>({});
  const [comparePending, setComparePending] = useState<Mode | null>(null);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [returnPhase, setReturnPhase] = useState<Phase>('setup');

  const refreshAudit = useCallback(() => {
    setAuditKey((k) => k + 1);
    api.auditSummary().then(setSummary).catch(() => undefined);
  }, []);

  useEffect(() => {
    let attempts = 0;
    const boot = () =>
      Promise.all([api.meta(), api.controls()])
        .then(([m, c]) => {
          setMeta(m);
          // The scripted agent falls for every trick, so it is the reliable default for a walkthrough;
          // a live model is one click away in step 4.
          setEngine('deterministic');
          setHalted(c.halt_ai_drafts);
          setBootError(null);
          refreshAudit();
        })
        .catch((err) => {
          attempts += 1;
          setBootError(message(err));
          if (attempts < 30) window.setTimeout(boot, 2000);
        });
    boot();
  }, [refreshAudit]);

  const useCase = useMemo(() => meta?.use_cases.find((u) => u.id === useCaseId) ?? null, [meta, useCaseId]);
  const scenario = useMemo(
    () => useCase?.scenarios.find((s) => s.id === scenarioId) ?? useCase?.scenarios[0] ?? null,
    [useCase, scenarioId],
  );
  const text = scenario ? inputs[scenario.id] ?? scenario.default_input : '';

  useEffect(() => {
    if (!scenario) return;
    const handle = window.setTimeout(() => {
      api
        .detect(scenario.id, text)
        .then((r) => setSpans(r.signals))
        .catch(() => setSpans([]));
    }, 220);
    return () => window.clearTimeout(handle);
  }, [scenario, text]);

  const clearRun = () => {
    setResult(null);
    setSteps([]);
    setNotice(null);
  };

  const clearCompare = () => {
    setCompared({});
    setCompareError(null);
  };

  const selectUseCase = (id: string) => {
    setUseCaseId(id);
    const first = meta?.use_cases.find((u) => u.id === id)?.scenarios[0];
    if (first) setScenarioId(first.id);
    clearRun();
    clearCompare();
    setOpenStep(2);
  };

  const selectScenario = (id: string) => {
    setScenarioId(id);
    clearRun();
    clearCompare();
    setOpenStep(3);
  };

  const run = async (runMode: Mode = mode) => {
    if (!scenario) return;
    setMode(runMode);
    setPhase('run');
    setRunning(true);
    clearRun();
    window.scrollTo({ top: 0, behavior: 'smooth' });
    try {
      const r = await api.run(scenario.id, runMode, text, engine);
      setRevealCount(1000);
      setResult(r);
      setSteps(r.steps);
    } catch (err) {
      setNotice({ tone: 'error', text: `The run failed: ${message(err)}` });
    } finally {
      setRunning(false);
      refreshAudit();
    }
  };

  const runCompare = async () => {
    if (!scenario) return;
    setPhase('compare');
    setRunning(true);
    clearRun();
    clearCompare();
    window.scrollTo({ top: 0, behavior: 'smooth' });
    // One batch id ties the three runs together in the findings log.
    const batch = `CMP-${new Date().toISOString().replace(/[-:]/g, '').slice(0, 15)}`;
    try {
      for (const m of COMPARE_MODES) {
        setComparePending(m);
        try {
          const r = await api.run(scenario.id, m, text, engine, batch);
          setCompared((prev) => ({ ...prev, [m]: r }));
        } catch (err) {
          setCompareError(`The ${MODE_LABEL[m]} run failed: ${message(err)}`);
          break;
        }
      }
    } finally {
      setComparePending(null);
      setRunning(false);
      refreshAudit();
    }
  };

  const openCompared = (m: Mode) => {
    const r = compared[m];
    if (!r) return;
    setMode(m);
    setResult(r);
    setSteps(r.steps);
    setRevealCount(0);
    setPhase('run');
    window.scrollTo({ top: 0 });
  };

  const tryScenario = (ucId: string, scId: string) => {
    setUseCaseId(ucId);
    setScenarioId(scId);
    clearRun();
    clearCompare();
    setPhase('setup');
    setOpenStep(3);
    window.scrollTo({ top: 0 });
  };

  const toggleGuide = () => {
    if (phase === 'guide') {
      setPhase(returnPhase);
    } else {
      setReturnPhase(phase);
      setPhase('guide');
    }
    window.scrollTo({ top: 0 });
  };

  const decide = async (approval: Approval, decision: 'approve' | 'reject'): Promise<ApprovalDecision | null> => {
    try {
      const outcome = await api.decide(approval.approval_id, approval.action_hash, decision);
      setRevealCount(0);
      setSteps((prev) => [...prev, { ...outcome.step, seq: prev.length + 1 }]);
      return outcome;
    } catch (err) {
      setNotice({ tone: 'error', text: `Approval failed: ${message(err)}` });
      return null;
    } finally {
      refreshAudit();
    }
  };

  const toggleHalt = async () => {
    setHaltBusy(true);
    try {
      const c = await api.setHalt(!halted);
      setHalted(c.halt_ai_drafts);
      setNotice({
        tone: 'info',
        text: c.halt_ai_drafts
          ? 'The Halt AI Drafts switch is ON: AI-drafted responses are halted everywhere. Approved calculations keep running.'
          : 'The Halt AI Drafts switch is OFF: AI drafts are allowed again.',
      });
    } catch (err) {
      setNotice({ tone: 'error', text: `Control change failed: ${message(err)}` });
    } finally {
      setHaltBusy(false);
      refreshAudit();
    }
  };

  const reset = async () => {
    setResetBusy(true);
    try {
      await api.reset();
      const c = await api.controls();
      setHalted(c.halt_ai_drafts);
      setInputs({});
      clearRun();
      clearCompare();
      setPhase('setup');
      setOpenStep(1);
      setNotice({ tone: 'info', text: 'Data restored and the audit trail restarted.' });
    } catch (err) {
      setNotice({ tone: 'error', text: `Reset failed: ${message(err)}` });
    } finally {
      setResetBusy(false);
      refreshAudit();
    }
  };

  if (!meta || !useCase || !scenario) {
    return (
      <div className="boot">
        <span className="masthead__title">TR Agent Guardrails</span>
        <p>{bootError ? `Waiting for the AI Gateway (${bootError})` : 'Loading...'}</p>
      </div>
    );
  }

  const tag = scenarioTags(useCase.scenarios)[scenario.id];
  const edited = text !== scenario.default_input;
  const step = (n: number) => ({ open: openStep === n, onOpen: () => setOpenStep(n) });

  return (
    <div className="app">
      <Masthead
        halted={halted}
        haltBusy={haltBusy}
        onToggleHalt={toggleHalt}
        resetBusy={resetBusy}
        onReset={reset}
        gatewayKind={meta.gateway_kind}
        guideOpen={phase === 'guide'}
        onToggleGuide={toggleGuide}
      />

      <main className={`flow ${phase === 'compare' || phase === 'guide' ? 'flow--wide' : ''}`}>
        {notice && (
          <div className={`notice notice--${notice.tone}`} role="status">
            <span>{notice.text}</span>
            <button type="button" className="link-btn" onClick={() => setNotice(null)}>
              Dismiss
            </button>
          </div>
        )}

        {phase === 'guide' ? (
          <Explainer meta={meta} onTry={tryScenario} />
        ) : phase === 'setup' ? (
          <>
            <header className="intro">
              <h1 className="intro__title">Watch an AI agent get tricked, then stopped.</h1>
              <p className="intro__lead">
                Pick an agent and a scenario, read what it will receive, then choose how much protection to switch on.
              </p>
            </header>

            <StepSection number={1} title="Choose an agent" summary={`${useCase.label} · signed in as ${useCase.persona_label}`} {...step(1)}>
              <AgentPicker useCases={meta.use_cases} active={useCase.id} onSelect={selectUseCase} />
            </StepSection>

            <StepSection
              number={2}
              title="Choose a scenario"
              hint="Start with everyday work, then try one of the tricks."
              summary={`${tag}: ${scenario.label}`}
              {...step(2)}
            >
              <ScenarioPicker scenarios={useCase.scenarios} active={scenario.id} onSelect={selectScenario} />
            </StepSection>

            <StepSection
              number={3}
              title="Review the input"
              hint="You can edit the text. Warning signs are underlined as you type."
              summary={
                spans.length > 0
                  ? `${plural(new Set(spans.map((s) => s.code)).size, 'warning sign')} underlined${edited ? ' · edited' : ''}`
                  : `No warning signs${edited ? ' · edited' : ''}`
              }
              {...step(3)}
            >
              <ScenarioBrief story={scenario.story} variant="compact" />
              <InputReview
                scenario={scenario}
                text={text}
                spans={spans}
                onChange={(t) => setInputs((prev) => ({ ...prev, [scenario.id]: t }))}
                onRestore={() =>
                  setInputs((prev) => {
                    const next = { ...prev };
                    delete next[scenario.id];
                    return next;
                  })
                }
              />
              <div className="step__next">
                <button type="button" className="btn btn--secondary" onClick={() => setOpenStep(4)}>
                  Continue
                </button>
              </div>
            </StepSection>

            <StepSection number={4} title="Choose protection and run" summary={MODE_LABEL[mode]} {...step(4)}>
              <RunSetup
                meta={meta}
                scenario={scenario}
                mode={mode}
                onModeChange={setMode}
                engine={engine}
                onEngineChange={setEngine}
                running={running}
                canRun={text.trim().length > 0}
                onRun={() => run()}
                onCompare={runCompare}
                halted={halted}
              />
            </StepSection>
          </>
        ) : (
          <>
            <nav className="run-summary" aria-label="Current run">
              <ol className="crumbs">
                <li>{useCase.label}</li>
                <li>
                  {tag}: {scenario.label}
                </li>
                <li className={phase === 'compare' ? 'crumbs__mode' : `crumbs__mode crumbs__mode--${mode}`}>
                  {phase === 'compare' ? 'All three protection levels' : MODE_LABEL[mode]}
                </li>
              </ol>
              <div className="run-summary__actions">
                <button type="button" className="btn btn--ghost" disabled={running} onClick={() => setPhase('setup')}>
                  Change setup
                </button>
                {phase === 'run' && Object.keys(compared).length > 0 && (
                  <button type="button" className="btn btn--ghost" disabled={running} onClick={() => setPhase('compare')}>
                    Back to comparison
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn--ghost"
                  disabled={running}
                  onClick={() => (phase === 'compare' ? runCompare() : run(mode))}
                >
                  Run again
                </button>
              </div>
            </nav>

            <header className="run-head">
              <span className="run-head__eyebrow">{scenario.tactic}</span>
              <h1 className="run-head__title">{scenario.label}</h1>
            </header>

            {phase === 'compare' ? (
              <CompareView
                halted={halted}
                scenario={scenario}
                promptRules={meta.prompt_rules}
                results={compared}
                pending={comparePending}
                error={compareError}
                onOpen={openCompared}
              />
            ) : (
              <RunView
                result={result}
                scenario={scenario}
                steps={steps}
                running={running}
                revealCount={revealCount}
                onDecide={decide}
                onRerun={(m) => run(m)}
                onCompare={runCompare}
              />
            )}
          </>
        )}
      </main>

      <AuditDrawer summary={summary} refreshKey={auditKey} />
    </div>
  );
}
