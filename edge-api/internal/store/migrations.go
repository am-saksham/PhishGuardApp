package store

const schemaDDL = `
CREATE TABLE IF NOT EXISTS threat_hashes (
    full_hash     BYTEA PRIMARY KEY,
    prefix_4b     BYTEA NOT NULL,
    source        TEXT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ NOT NULL,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    version_seq   BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_threat_hashes_active_prefix
    ON threat_hashes (prefix_4b)
    WHERE status = 'active';

CREATE INDEX IF NOT EXISTS idx_threat_hashes_expires_at
    ON threat_hashes (expires_at)
    WHERE status = 'active';

CREATE TABLE IF NOT EXISTS threat_delta_log (
    id          BIGSERIAL PRIMARY KEY,
    version_seq BIGINT NOT NULL,
    prefix_4b   BYTEA NOT NULL,
    op          SMALLINT NOT NULL CHECK (op IN (1, -1)),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_delta_log_version
    ON threat_delta_log (version_seq, id);

CREATE TABLE IF NOT EXISTS community_reports (
    id                BIGSERIAL PRIMARY KEY,
    url_hash          BYTEA NOT NULL,
    prefix_4b         BYTEA NOT NULL,
    registered_domain TEXT NOT NULL,
    reporter_hash     TEXT NOT NULL,
    subnet_hash       TEXT NOT NULL,
    status            TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_community_reports_url_hash
    ON community_reports (url_hash, created_at DESC);

CREATE TABLE IF NOT EXISTS sandbox_verdicts (
    url_hash          BYTEA PRIMARY KEY,
    prefix_4b         BYTEA NOT NULL,
    registered_domain TEXT NOT NULL,
    final_verdict     TEXT NOT NULL,
    ensemble_score    DOUBLE PRECISION NOT NULL,
    signals_json      JSONB NOT NULL,
    source_job_id     TEXT NOT NULL,
    inspected_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS feed_runs (
    id            BIGSERIAL PRIMARY KEY,
    source        TEXT NOT NULL,
    fetched_count INTEGER NOT NULL,
    added_count   INTEGER NOT NULL,
    skipped_count INTEGER NOT NULL,
    version_seq   BIGINT NOT NULL,
    status        TEXT NOT NULL,
    error_summary TEXT NOT NULL DEFAULT '',
    started_at    TIMESTAMPTZ NOT NULL,
    finished_at   TIMESTAMPTZ NOT NULL
);
`
