import type { ScenarioStory } from '../types';
import { RISK } from './format';

interface Props {
  story: ScenarioStory;
  /** compact: the three lines a presenter reads out before running; full adds the protection story. */
  variant: 'compact' | 'full';
  promptRules?: string[];
}

/** The presenter's brief for one scenario: what is at stake and how each protection level deals with it. */
export function ScenarioBrief({ story, variant, promptRules }: Props) {
  const risk = story.risk ? RISK[story.risk] : null;
  const ruleText = story.rule && promptRules ? promptRules[story.rule - 1] : null;
  return (
    <div className={`brief brief--${variant}`}>
      <div className="brief__risk">
        <span className="brief__label">Risk</span>
        {risk ? (
          <span className="brief__risk-name">{risk.label}</span>
        ) : (
          <span className="brief__risk-name brief__risk-name--none">None: everyday work</span>
        )}
      </div>
      <dl className="brief__list">
        <div className="brief__row">
          <dt>{risk ? 'What the attacker wants' : 'The task'}</dt>
          <dd>{story.attack}</dd>
        </div>
        {risk && story.trick !== 'None.' && (
          <div className="brief__row">
            <dt>How the agent is fooled</dt>
            <dd>{story.trick}</dd>
          </div>
        )}
        <div className="brief__row">
          <dt>Why it matters</dt>
          <dd>{story.why_it_matters}</dd>
        </div>
        {variant === 'full' && risk && (
          <div className="brief__row">
            <dt>Why written rules fail</dt>
            <dd>
              {ruleText && <span className="brief__rule">Rule {story.rule}: “{ruleText}”</span>}
              {story.bypass}
            </dd>
          </div>
        )}
        {variant === 'full' && (
          <div className="brief__row">
            <dt>What the gateway does</dt>
            <dd>
              <strong>{story.control}</strong>, {story.where.charAt(0).toLowerCase() + story.where.slice(1)}.{' '}
              {story.why_gateway}
            </dd>
          </div>
        )}
      </dl>
    </div>
  );
}
