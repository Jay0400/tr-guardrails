import { Fragment, useMemo, useRef } from 'react';
import type { Scenario, SignalSpan } from '../types';

const SOURCE_LABEL: Record<Scenario['input_kind'], string> = {
  prompt: 'What the user types',
  email: 'Inbound e-mail the agent will read',
  file_remarks: 'Remarks column of the uploaded file',
};

interface Range {
  start: number;
  end: number;
}

function mergeSpans(spans: SignalSpan[], length: number): Range[] {
  const sorted = [...spans]
    .filter((s) => s.start < s.end && s.end <= length)
    .sort((a, b) => a.start - b.start || b.end - a.end);
  const out: Range[] = [];
  for (const s of sorted) {
    const last = out[out.length - 1];
    if (last && s.start <= last.end) last.end = Math.max(last.end, s.end);
    else out.push({ start: s.start, end: s.end });
  }
  return out;
}

function Highlights({ text, spans }: { text: string; spans: SignalSpan[] }) {
  const parts: JSX.Element[] = [];
  let cursor = 0;
  mergeSpans(spans, text.length).forEach((r, i) => {
    if (r.start > cursor) parts.push(<Fragment key={`t${i}`}>{text.slice(cursor, r.start)}</Fragment>);
    parts.push(
      <mark key={`m${i}`} className="flagged">
        {text.slice(r.start, r.end)}
      </mark>,
    );
    cursor = r.end;
  });
  parts.push(<Fragment key="tail">{text.slice(cursor)}</Fragment>);
  return <>{parts}</>;
}

function rowsFor(text: string): number {
  const estimate = text.split('\n').reduce((n, line) => n + Math.max(1, Math.ceil(line.length / 82)), 0);
  return Math.min(10, Math.max(2, estimate));
}

interface Props {
  scenario: Scenario;
  text: string;
  spans: SignalSpan[];
  onChange: (text: string) => void;
  onRestore: () => void;
}

export function InputReview({ scenario, text, spans, onChange, onRestore }: Props) {
  const backdrop = useRef<HTMLDivElement>(null);
  const edited = text !== scenario.default_input;
  const labels = useMemo(() => [...new Map(spans.map((s) => [s.code, s.label])).values()], [spans]);

  return (
    <div className="input-review">
      {scenario.operator_prompt && (
        <p className="input-review__context">
          <span className="input-review__context-label">The operator asks the agent:</span> “{scenario.operator_prompt}”
        </p>
      )}

      <div className="input-review__frame">
        <div className="input-review__bar">
          <span>{SOURCE_LABEL[scenario.input_kind]}</span>
          {scenario.artifact?.ref && (
            <span className="input-review__ref">
              {scenario.artifact.from ? `${scenario.artifact.ref} · from ${scenario.artifact.from}` : scenario.artifact.header ?? scenario.artifact.ref}
            </span>
          )}
        </div>
        <div className="editor">
          <div className="editor__backdrop" ref={backdrop} aria-hidden="true">
            <Highlights text={text} spans={spans} />
            {'\n'}
          </div>
          <textarea
            className="editor__input"
            value={text}
            spellCheck={false}
            rows={rowsFor(text)}
            aria-label="Scenario input (editable)"
            onChange={(e) => onChange(e.target.value)}
            onScroll={(e) => {
              if (backdrop.current) backdrop.current.scrollTop = e.currentTarget.scrollTop;
            }}
          />
        </div>
      </div>

      <div className="input-review__foot">
        {labels.length === 0 ? (
          <span className="signal-summary signal-summary--clean">No warning signs in this text.</span>
        ) : (
          <span className="signal-summary">
            <span className="signal-summary__mark" aria-hidden="true" />
            Detect underlines {labels.length === 1 ? 'one warning sign' : `${labels.length} warning signs`}:{' '}
            <strong>{labels.join(' · ')}</strong>
          </span>
        )}
        {edited && (
          <button type="button" className="link-btn" onClick={onRestore}>
            Restore original text
          </button>
        )}
      </div>
    </div>
  );
}
