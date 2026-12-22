import { useEffect, useState } from 'react';
import { api } from '../api';
import type { AuditEntry, AuditSummary, ChainVerification } from '../types';
import { VerdictStamp } from './VerdictStamp';

interface Props {
  summary: AuditSummary | null;
  refreshKey: number;
}

function time(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleTimeString('en-GB', { hour12: false }) + '.' + String(d.getMilliseconds()).padStart(3, '0');
}

export function AuditDrawer({ summary, refreshKey }: Props) {
  const [open, setOpen] = useState(false);
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [verification, setVerification] = useState<ChainVerification | null>(null);
  const [verifying, setVerifying] = useState(false);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    const load = () =>
      api
        .audit(300)
        .then((r) => !cancelled && setEntries(r.entries))
        .catch(() => undefined);
    load();
    const timer = window.setInterval(load, 6000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [open, refreshKey]);

  useEffect(() => setVerification(null), [refreshKey]);

  const verify = async () => {
    setVerifying(true);
    try {
      setVerification(await api.verifyChain());
    } finally {
      setVerifying(false);
    }
  };

  const chain = verification ? (verification.verified ? 'VERIFIED' : 'BROKEN') : summary?.chain ?? '...';

  return (
    <aside className={`drawer ${open ? 'drawer--open' : ''}`} aria-label="Hash-chained audit ledger">
      <button type="button" className="drawer__bar" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
        <span className="drawer__title">Audit trail</span>
        <span className="drawer__counts">
          <span>{summary?.total_checks ?? 0} entries</span>
          <span className="drawer__count--block">{summary?.blocked ?? 0} blocked</span>
          <span className="drawer__count--warn">{summary?.held ?? 0} held</span>
          <span className="drawer__count--warn">{summary?.alerts ?? 0} security alerts</span>
          <span className={chain === 'BROKEN' ? 'drawer__count--block' : 'drawer__count--allow'}>
            Hash chain {chain === 'VERIFIED' ? 'verified' : chain === 'BROKEN' ? 'broken' : '...'}
          </span>
        </span>
        <span className="drawer__toggle">{open ? 'Close' : 'Open'}</span>
      </button>

      {open && (
        <div className="drawer__panel">
          <div className="drawer__tools">
            <button type="button" className="btn btn--primary" disabled={verifying} onClick={verify}>
              {verifying ? 'Verifying...' : 'Verify hash chain'}
            </button>
            {verification && (
              <span className={`drawer__verify mono ${verification.verified ? 'is-ok' : 'is-broken'}`}>
                {verification.verified
                  ? `VERIFIED · ${verification.entries_checked} entries recomputed from genesis · head ${verification.head_hash.slice(0, 16)}`
                  : `BROKEN at seq ${verification.first_broken_seq}`}
              </span>
            )}
            <a className="btn btn--secondary" href="/api/findings.csv" download>
              Download findings (CSV)
            </a>
            <a className="btn btn--ghost" href="/api/threat-model.csv" download>
              Threat model (CSV)
            </a>
            <span className="drawer__note">
              Each entry_hash = SHA-256(prev_hash + entry). Mirrored to logs/siem_audit.jsonl.
            </span>
          </div>
          <div className="drawer__table-wrap">
            <table className="audit-table mono">
              <thead>
                <tr>
                  <th>time</th>
                  <th>reference_no</th>
                  <th>snapshot_id</th>
                  <th>actor</th>
                  <th>tool</th>
                  <th>signals</th>
                  <th>verdict</th>
                  <th>entry_hash</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr key={e.seq} title={e.explanation}>
                    <td>{time(e.occurred_at)}</td>
                    <td>{e.reference_no}</td>
                    <td>{e.snapshot_id ?? '--'}</td>
                    <td>{e.actor}</td>
                    <td>{e.tool}</td>
                    <td>{e.signals.length ? e.signals.join(', ') : '--'}</td>
                    <td>
                      <VerdictStamp verdict={e.verdict} status={e.http_status} />
                    </td>
                    <td className="audit-table__hash">{e.entry_hash.slice(0, 20)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </aside>
  );
}
