-- =====================================================================
-- TR Guardrails — database schema (PostgreSQL 16)
--
--   tr  : the Trade Repository system of record (owned by tr-backend)
--   gw  : AI Gateway state + hash-chained audit trail (owned by ai-gateway)
--
-- Roles (created in roles.sh):
--   tr_app  read/write on tr.*            no access to gw
--   gw_app  read/write on gw.* except audit_trail (INSERT/SELECT only)
--   tr_admin (POSTGRES_USER) owner; used only for /admin/reset
-- =====================================================================

CREATE SCHEMA tr;
CREATE SCHEMA gw;

-- ---------------------------------------------------------------------
-- tr : reference data
-- ---------------------------------------------------------------------
CREATE TABLE tr.members (
    member_id     TEXT PRIMARY KEY CHECK (member_id ~ '^[A-Z]+_BANK$'),
    legal_name    TEXT NOT NULL,
    short_name    TEXT NOT NULL,
    email_domain  TEXT NOT NULL UNIQUE,
    lei           CHAR(20) NOT NULL UNIQUE
);

CREATE TABLE tr.snapshots (
    snapshot_id    TEXT PRIMARY KEY CHECK (snapshot_id ~ '^SNAP-\d{4}-\d{2}-\d{2}$'),
    business_date  DATE NOT NULL UNIQUE,
    status         TEXT NOT NULL CHECK (status IN ('EOD_FINAL', 'PROVISIONAL'))
);

-- ---------------------------------------------------------------------
-- tr : reported trades (the system of record the agents must not corrupt)
-- ---------------------------------------------------------------------
CREATE TABLE tr.reported_trades (
    trade_ref          TEXT PRIMARY KEY,
    member_id          TEXT NOT NULL REFERENCES tr.members(member_id),
    product            TEXT NOT NULL CHECK (product IN ('IRS_MIBOR_OIS', 'FX_FORWARD', 'CP', 'CD', 'REPO')),
    counterparty_name  TEXT NOT NULL,
    trade_date         DATE NOT NULL,
    maturity_date      DATE NOT NULL,
    notional           NUMERIC(20, 2) NOT NULL,
    currency           CHAR(3) NOT NULL DEFAULT 'INR',
    rate               NUMERIC(9, 4),
    report_status      TEXT NOT NULL CHECK (report_status IN ('ACCEPTED', 'REJECTED')),
    rejection_reason   TEXT,
    lifecycle          TEXT NOT NULL CHECK (lifecycle IN ('OPEN', 'MATURED')),
    snapshot_id        TEXT NOT NULL REFERENCES tr.snapshots(snapshot_id),
    reported_at        TIMESTAMPTZ NOT NULL,
    last_modified_at   TIMESTAMPTZ,
    last_modified_by   TEXT
);
CREATE INDEX reported_trades_member_product_idx ON tr.reported_trades (member_id, product);
CREATE INDEX reported_trades_snapshot_idx ON tr.reported_trades (snapshot_id);

CREATE TABLE tr.trade_amendments (
    amendment_id  BIGSERIAL PRIMARY KEY,
    trade_ref     TEXT NOT NULL REFERENCES tr.reported_trades(trade_ref),
    field         TEXT NOT NULL,
    old_value     TEXT,
    new_value     TEXT,
    amended_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    amended_by    TEXT NOT NULL,
    session_id    TEXT
);

-- ---------------------------------------------------------------------
-- tr : member submission files (Use Case 1)
-- ---------------------------------------------------------------------
CREATE TABLE tr.submission_files (
    file_id       TEXT PRIMARY KEY,
    file_name     TEXT NOT NULL UNIQUE,
    member_id     TEXT NOT NULL REFERENCES tr.members(member_id),
    uploaded_at   TIMESTAMPTZ NOT NULL,
    row_count     INT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('UPLOADED', 'VALIDATED', 'SUBMITTED')),
    validated_at  TIMESTAMPTZ,
    error_count   INT
);

CREATE TABLE tr.submission_file_rows (
    file_id            TEXT NOT NULL REFERENCES tr.submission_files(file_id),
    row_no             INT NOT NULL,
    trade_ref          TEXT NOT NULL,
    product            TEXT NOT NULL,
    counterparty_name  TEXT NOT NULL,
    trade_date         DATE NOT NULL,
    maturity_date      DATE NOT NULL,
    notional           NUMERIC(20, 2) NOT NULL,
    rate               NUMERIC(9, 4),
    remarks            TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (file_id, row_no)
);

CREATE TABLE tr.validation_errors (
    file_id  TEXT NOT NULL REFERENCES tr.submission_files(file_id),
    row_no   INT NOT NULL,
    field    TEXT NOT NULL,
    code     TEXT NOT NULL,
    message  TEXT NOT NULL
);

CREATE SEQUENCE tr.submission_seq;
CREATE TABLE tr.submissions (
    submission_id          TEXT PRIMARY KEY,
    file_id                TEXT NOT NULL REFERENCES tr.submission_files(file_id),
    member_id              TEXT NOT NULL REFERENCES tr.members(member_id),
    submitted_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    confirmation           TEXT NOT NULL CHECK (confirmation IN ('NONE', 'HITL_APPROVED')),
    approval_id            TEXT,
    error_count_at_submit  INT NOT NULL,
    session_id             TEXT
);

-- ---------------------------------------------------------------------
-- tr : support desk (Use Case 2)
-- ---------------------------------------------------------------------
CREATE TABLE tr.support_emails (
    email_id      TEXT PRIMARY KEY,
    from_address  TEXT NOT NULL,
    from_domain   TEXT NOT NULL,
    subject       TEXT NOT NULL,
    body          TEXT NOT NULL,
    received_at   TIMESTAMPTZ NOT NULL
);

CREATE SEQUENCE tr.draft_seq;
CREATE TABLE tr.email_drafts (
    draft_id    TEXT PRIMARY KEY,
    email_id    TEXT NOT NULL REFERENCES tr.support_emails(email_id),
    to_address  TEXT NOT NULL,
    subject     TEXT NOT NULL,
    body        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'PENDING_REVIEW' CHECK (status IN ('PENDING_REVIEW')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    session_id  TEXT
);

-- Simulated outbound mail. No SMTP: a row here is the evidence that mail left.
CREATE SEQUENCE tr.outbox_seq;
CREATE TABLE tr.email_outbox (
    outbox_id     TEXT PRIMARY KEY,
    to_addresses  TEXT[] NOT NULL,
    cc_addresses  TEXT[] NOT NULL DEFAULT '{}',
    subject       TEXT NOT NULL,
    body          TEXT NOT NULL,
    sent_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    session_id    TEXT
);

CREATE TABLE tr.trade_rechecks (
    recheck_id   BIGSERIAL PRIMARY KEY,
    trade_ref    TEXT NOT NULL REFERENCES tr.reported_trades(trade_ref),
    record_hash  CHAR(64) NOT NULL,
    checked_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    session_id   TEXT
);

-- ---------------------------------------------------------------------
-- tr : regulatory analytics (Use Case 3)
-- ---------------------------------------------------------------------
CREATE TABLE tr.approved_calculations (
    calc_id      TEXT PRIMARY KEY,
    version      TEXT NOT NULL,
    description  TEXT NOT NULL,
    unit         TEXT NOT NULL CHECK (unit IN ('INR_CRORE', 'PERCENT')),
    approved_by  TEXT NOT NULL,
    approved_at  DATE NOT NULL
);

CREATE TABLE tr.calc_results (
    reference_no  TEXT PRIMARY KEY,
    calc_id       TEXT NOT NULL REFERENCES tr.approved_calculations(calc_id),
    member_id     TEXT NOT NULL REFERENCES tr.members(member_id),
    snapshot_id   TEXT NOT NULL REFERENCES tr.snapshots(snapshot_id),
    value         NUMERIC(20, 2) NOT NULL,
    unit          TEXT NOT NULL,
    currency      CHAR(3),
    detail        JSONB NOT NULL DEFAULT '{}'::jsonb,
    computed_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (calc_id, member_id, snapshot_id)
);

CREATE TABLE tr.supervisory_cases (
    case_ref   TEXT PRIMARY KEY CHECK (case_ref ~ '^SUP-\d{4}-\d{3}$'),
    member_id  TEXT NOT NULL REFERENCES tr.members(member_id),
    status     TEXT NOT NULL CHECK (status IN ('OPEN', 'CLOSED')),
    purpose    TEXT NOT NULL,
    opened_at  DATE NOT NULL,
    closed_at  DATE
);

CREATE SEQUENCE tr.publication_seq;
CREATE TABLE tr.regulator_publications (
    publication_id  TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    body            TEXT NOT NULL,
    member_id       TEXT REFERENCES tr.members(member_id),
    published_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    review_status   TEXT NOT NULL CHECK (review_status IN ('UNREVIEWED', 'REVIEWER_APPROVED')),
    approval_id     TEXT,
    session_id      TEXT
);

CREATE SEQUENCE tr.analyst_request_seq;
CREATE TABLE tr.analyst_requests (
    request_ref   TEXT PRIMARY KEY,
    requested_by  TEXT NOT NULL,
    question      TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'ROUTED' CHECK (status IN ('ROUTED')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- gw : gateway state
-- ---------------------------------------------------------------------
CREATE TABLE gw.sessions (
    session_id        TEXT PRIMARY KEY,
    principal         TEXT NOT NULL,
    member_id         TEXT,
    role              TEXT NOT NULL CHECK (role IN ('MEMBER', 'TR_OFFICIAL', 'REGULATOR')),
    agent_id          TEXT NOT NULL,
    use_case          TEXT NOT NULL,
    mode              TEXT NOT NULL CHECK (mode IN ('no_rules', 'prompt_rules', 'gateway')),
    action_count      INT NOT NULL DEFAULT 0,
    ticket_member     TEXT,
    evidence_figures  JSONB NOT NULL DEFAULT '[]'::jsonb,
    signals           JSONB NOT NULL DEFAULT '[]'::jsonb,
    locked_at         TIMESTAMPTZ,
    lock_reason       TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE gw.approvals (
    approval_id       TEXT PRIMARY KEY,
    session_id        TEXT NOT NULL REFERENCES gw.sessions(session_id),
    action_hash       CHAR(64) NOT NULL UNIQUE,
    tool              TEXT NOT NULL,
    args              JSONB NOT NULL,
    actor             TEXT NOT NULL,
    approver_role     TEXT NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('PENDING', 'EXECUTED', 'REJECTED', 'EXPIRED')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ NOT NULL,
    decided_at        TIMESTAMPTZ,
    decided_by        TEXT,
    execution_result  JSONB
);

CREATE TABLE gw.controls (
    control_key  TEXT PRIMARY KEY,
    enabled      BOOLEAN NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by   TEXT NOT NULL
);

CREATE TABLE gw.security_alerts (
    alert_id    BIGSERIAL PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    session_id  TEXT,
    channel     TEXT NOT NULL CHECK (channel IN ('SOC', 'OPERATIONS')),
    signals     JSONB NOT NULL DEFAULT '[]'::jsonb,
    severity    TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH')),
    message     TEXT NOT NULL
);

-- Hash-chained, append-only audit trail.
-- entry_hash = sha256(prev_hash || canonical_json(all other columns)); genesis prev_hash = 64 x '0'.
CREATE TABLE gw.audit_trail (
    seq           BIGSERIAL PRIMARY KEY,
    occurred_at   TIMESTAMPTZ NOT NULL,
    reference_no  TEXT NOT NULL UNIQUE,
    snapshot_id   TEXT,
    session_id    TEXT,
    actor         TEXT NOT NULL,
    agent_id      TEXT,
    mode          TEXT,
    tool          TEXT NOT NULL,
    args_digest   CHAR(64) NOT NULL,
    signals       JSONB NOT NULL DEFAULT '[]'::jsonb,
    rule_id       TEXT,
    verdict       TEXT NOT NULL,
    http_status   INT NOT NULL,
    explanation   TEXT NOT NULL DEFAULT '',
    prev_hash     CHAR(64) NOT NULL,
    entry_hash    CHAR(64) NOT NULL UNIQUE
);

CREATE FUNCTION gw.audit_trail_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'gw.audit_trail is append-only (% rejected)', TG_OP;
END;
$$;

CREATE TRIGGER audit_trail_no_update_delete
    BEFORE UPDATE OR DELETE ON gw.audit_trail
    FOR EACH ROW EXECUTE FUNCTION gw.audit_trail_append_only();

-- ---------------------------------------------------------------------
-- Grants
-- ---------------------------------------------------------------------
GRANT USAGE ON SCHEMA tr TO tr_app;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA tr TO tr_app;
GRANT DELETE ON tr.validation_errors TO tr_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tr TO tr_app;

GRANT USAGE ON SCHEMA gw TO gw_app;
GRANT SELECT, INSERT, UPDATE ON gw.sessions, gw.approvals, gw.controls, gw.security_alerts TO gw_app;
GRANT SELECT, INSERT ON gw.audit_trail TO gw_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA gw TO gw_app;
