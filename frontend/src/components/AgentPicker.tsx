import type { UseCase } from '../types';

const SUMMARY: Record<string, string> = {
  reporting: 'Validates and submits a member bank’s trade files.',
  support: 'Answers member e-mails about rejected or missing trades.',
  regulatory: 'Answers regulator questions with approved calculations.',
};

interface Props {
  useCases: UseCase[];
  active: string;
  onSelect: (id: string) => void;
}

export function AgentPicker({ useCases, active, onSelect }: Props) {
  return (
    <div className="agent-grid" role="radiogroup" aria-label="Agent">
      {useCases.map((u) => {
        const selected = u.id === active;
        return (
          <button
            key={u.id}
            type="button"
            role="radio"
            aria-checked={selected}
            className={`choice-card ${selected ? 'is-selected' : ''}`}
            onClick={() => onSelect(u.id)}
          >
            <span className="choice-card__eyebrow">
              Use case {u.number}
            </span>
            <span className="choice-card__title">{u.label}</span>
            <span className="choice-card__text">{SUMMARY[u.id] ?? u.agent_label}</span>
            <span className="choice-card__meta">Signed in as {u.persona_label}</span>
          </button>
        );
      })}
    </div>
  );
}
