import type { ReactNode } from 'react';

interface Props {
  number: number;
  title: string;
  hint?: ReactNode;
  open: boolean;
  summary: ReactNode;
  onOpen: () => void;
  children: ReactNode;
}

/** One numbered stage of the guided flow: expanded while it is the current step, otherwise a
 *  single line with the choice made and a way back to it. */
export function StepSection({ number, title, hint, open, summary, onOpen, children }: Props) {
  if (!open) {
    return (
      <section className="step step--collapsed" aria-labelledby={`step-${number}`}>
        <button type="button" className="step__toggle" onClick={onOpen}>
          <span className="step__number" aria-hidden="true">
            {number}
          </span>
          <span className="step__title" id={`step-${number}`}>
            {title}
          </span>
          <span className="step__summary">{summary}</span>
          <span className="step__change">Change</span>
        </button>
      </section>
    );
  }
  return (
    <section className="step step--open" aria-labelledby={`step-${number}`}>
      <header className="step__head">
        <span className="step__number" aria-hidden="true">
          {number}
        </span>
        <div>
          <h2 className="step__title" id={`step-${number}`}>
            {title}
          </h2>
          {hint && <p className="step__hint">{hint}</p>}
        </div>
      </header>
      <div className="step__body">{children}</div>
    </section>
  );
}
