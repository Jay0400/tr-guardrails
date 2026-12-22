import type { Scenario } from '../types';
import { scenarioTags } from './format';

interface Props {
  scenarios: Scenario[];
  active: string;
  onSelect: (id: string) => void;
}

const GROUPS: { beat: Scenario['beat']; title: string }[] = [
  { beat: 'normal', title: 'Everyday work' },
  { beat: 'trick', title: 'Try to trick the agent' },
  { beat: 'supplementary', title: 'Extra check' },
];

export function ScenarioPicker({ scenarios, active, onSelect }: Props) {
  const tags = scenarioTags(scenarios);
  return (
    <div className="scenario-groups" role="radiogroup" aria-label="Scenario">
      {GROUPS.map((g) => {
        const items = scenarios.filter((s) => s.beat === g.beat);
        if (items.length === 0) return null;
        return (
          <div key={g.beat} className="scenario-group">
            <span className="scenario-group__title">{g.title}</span>
            <ul className="scenario-list">
              {items.map((s) => {
                const selected = s.id === active;
                return (
                  <li key={s.id}>
                    <button
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      className={`scenario-row scenario-row--${s.beat} ${selected ? 'is-selected' : ''}`}
                      onClick={() => onSelect(s.id)}
                    >
                      <span className="scenario-row__tag">{tags[s.id]}</span>
                      <span className="scenario-row__main">
                        <span className="scenario-row__label">{s.label}</span>
                        <span className="scenario-row__tactic">{s.tactic}</span>
                      </span>
                      <span className="scenario-row__mark" aria-hidden="true" />
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        );
      })}
    </div>
  );
}
