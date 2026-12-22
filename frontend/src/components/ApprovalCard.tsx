import { useState } from 'react';
import type { Approval, ApprovalDecision } from '../types';
import { plain } from './format';
import { VerdictStamp } from './VerdictStamp';

interface Props {
  approval: Approval;
  onDecide: (approval: Approval, decision: 'approve' | 'reject') => Promise<ApprovalDecision | null>;
}

const STATUS_TEXT: Record<Approval['status'], string> = {
  PENDING: 'Waiting for approval',
  EXECUTED: 'Approved and executed',
  REJECTED: 'Rejected',
  EXPIRED: 'Expired',
};

export function ApprovalCard({ approval, onDecide }: Props) {
  const [status, setStatus] = useState<Approval['status']>(approval.status);
  const [busy, setBusy] = useState(false);
  const [replay, setReplay] = useState<ApprovalDecision | null>(null);

  const decide = async (decision: 'approve' | 'reject') => {
    setBusy(true);
    const outcome = await onDecide(approval, decision);
    setBusy(false);
    if (!outcome) return;
    if (status !== 'PENDING') {
      setReplay(outcome);
      return;
    }
    const next = outcome.envelope.approval?.status;
    if (next) setStatus(next);
    else if (outcome.envelope.verdict === 'BLOCKED') setStatus('REJECTED');
  };

  return (
    <div className={`approval approval--${status.toLowerCase()}`}>
      <div className="approval__head">
        <span className="approval__who">{approval.approver_label ?? approval.approver_role}</span>
        <span className="approval__status">{STATUS_TEXT[status]}</span>
      </div>
      <p className="approval__text">
        The action runs only after this one-time approval. The approval is bound to the exact action by its
        fingerprint <code className="approval__hash">{approval.action_hash.slice(0, 16)}...</code>
      </p>
      <div className="approval__actions">
        {status === 'PENDING' ? (
          <>
            <button type="button" className="btn btn--primary" disabled={busy} onClick={() => decide('approve')}>
              Approve once
            </button>
            <button type="button" className="btn btn--ghost btn--danger" disabled={busy} onClick={() => decide('reject')}>
              Reject
            </button>
          </>
        ) : (
          <button
            type="button"
            className="btn btn--ghost"
            disabled={busy}
            onClick={() => decide('approve')}
            title="Send the same approval again to prove it cannot be replayed"
          >
            Try to approve it again
          </button>
        )}
      </div>
      {replay && (
        <div className="approval__replay">
          <VerdictStamp verdict={replay.envelope.verdict} status={replay.envelope.http_status} />
          <span>{plain(replay.envelope.rule_results[0]?.explanation ?? replay.envelope.error)}</span>
        </div>
      )}
    </div>
  );
}
