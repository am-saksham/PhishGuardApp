package store

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const ledgerAdvisoryLockID int64 = 7468697368

// PostgresLedger implements ThreatLedger backed by PostgreSQL.
type PostgresLedger struct {
	pool *pgxpool.Pool
}

// NewPostgresLedger constructs a PostgresLedger using an initialized pgxpool.
func NewPostgresLedger(pool *pgxpool.Pool) *PostgresLedger {
	return &PostgresLedger{pool: pool}
}

func (p *PostgresLedger) Ping(ctx context.Context) error {
	return p.pool.Ping(ctx)
}

func (p *PostgresLedger) EnsureSchema(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, schemaDDL)
	return err
}

func (p *PostgresLedger) LatestVersion(ctx context.Context) (uint64, error) {
	var ver int64
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(MAX(version_seq), 0) FROM threat_delta_log`).Scan(&ver)
	if err != nil {
		return 0, err
	}
	if ver < 0 {
		return 0, nil
	}
	return uint64(ver), nil
}

func (p *PostgresLedger) UpsertThreatBatch(
	ctx context.Context,
	records []HashRecord,
	expiresAt time.Time,
) (uint64, [][4]byte, int, error) {
	if len(records) == 0 {
		v, err := p.LatestVersion(ctx)
		return v, nil, 0, err
	}

	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, nil, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, ledgerAdvisoryLockID); err != nil {
		return 0, nil, 0, err
	}

	var curVersion int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(version_seq), 0) FROM threat_delta_log`).Scan(&curVersion); err != nil {
		return 0, nil, 0, err
	}
	nextVersion := curVersion + 1

	// Stage unique records by full_hash in a temp table for set-based upsert.
	if _, err := tx.Exec(ctx, `
		CREATE TEMP TABLE tmp_threat_batch (
			full_hash BYTEA PRIMARY KEY,
			prefix_4b BYTEA NOT NULL,
			source    TEXT NOT NULL
		) ON COMMIT DROP
	`); err != nil {
		return 0, nil, 0, err
	}

	dedup := make(map[[32]byte]HashRecord, len(records))
	for _, r := range records {
		dedup[r.FullHash] = r
	}

	rows := make([][]any, 0, len(dedup))
	for _, r := range dedup {
		full := make([]byte, 32)
		copy(full, r.FullHash[:])
		pfx := make([]byte, 4)
		copy(pfx, r.Prefix4B[:])
		rows = append(rows, []any{full, pfx, r.Source})
	}

	if _, err := tx.CopyFrom(
		ctx,
		pgx.Identifier{"tmp_threat_batch"},
		[]string{"full_hash", "prefix_4b", "source"},
		pgx.CopyFromRows(rows),
	); err != nil {
		return 0, nil, 0, fmt.Errorf("copy temp threat batch: %w", err)
	}

	// Identify prefixes not currently active in threat_hashes so delta log only records genuine additions.
	pfxRows, err := tx.Query(ctx, `
		SELECT DISTINCT t.prefix_4b
		FROM tmp_threat_batch t
		WHERE NOT EXISTS (
			SELECT 1 FROM threat_hashes h
			WHERE h.prefix_4b = t.prefix_4b AND h.status = 'active'
		)
	`)
	if err != nil {
		return 0, nil, 0, err
	}
	var addedPrefixes [][4]byte
	for pfxRows.Next() {
		var b []byte
		if scanErr := pfxRows.Scan(&b); scanErr != nil {
			pfxRows.Close()
			return 0, nil, 0, scanErr
		}
		if len(b) == 4 {
			var p4 [4]byte
			copy(p4[:], b)
			addedPrefixes = append(addedPrefixes, p4)
		}
	}
	pfxRows.Close()
	if err := pfxRows.Err(); err != nil {
		return 0, nil, 0, err
	}

	tag, err := tx.Exec(ctx, `
		INSERT INTO threat_hashes (full_hash, prefix_4b, source, first_seen_at, last_seen_at, expires_at, status, version_seq)
		SELECT full_hash, prefix_4b, source, NOW(), NOW(), $1, 'active', $2
		FROM tmp_threat_batch
		ON CONFLICT (full_hash) DO UPDATE SET
			last_seen_at = NOW(),
			expires_at = GREATEST(threat_hashes.expires_at, EXCLUDED.expires_at),
			status = 'active',
			version_seq = CASE
				WHEN threat_hashes.status <> 'active' THEN EXCLUDED.version_seq
				ELSE threat_hashes.version_seq
			END
	`, expiresAt, nextVersion)
	if err != nil {
		return 0, nil, 0, err
	}

	if len(addedPrefixes) > 0 {
		deltaRows := make([][]any, 0, len(addedPrefixes))
		for _, p4 := range addedPrefixes {
			b := make([]byte, 4)
			copy(b, p4[:])
			deltaRows = append(deltaRows, []any{nextVersion, b, int16(1)})
		}
		if _, err := tx.CopyFrom(
			ctx,
			pgx.Identifier{"threat_delta_log"},
			[]string{"version_seq", "prefix_4b", "op"},
			pgx.CopyFromRows(deltaRows),
		); err != nil {
			return 0, nil, 0, err
		}
	} else {
		// Record version advance only if new prefixes were added; otherwise preserve curVersion.
		nextVersion = curVersion
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, nil, 0, err
	}
	return uint64(nextVersion), addedPrefixes, int(tag.RowsAffected()), nil
}

func (p *PostgresLedger) ExpireStaleHashes(ctx context.Context, now time.Time) (uint64, [][4]byte, error) {
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, ledgerAdvisoryLockID); err != nil {
		return 0, nil, err
	}

	var curVersion int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(version_seq), 0) FROM threat_delta_log`).Scan(&curVersion); err != nil {
		return 0, nil, err
	}
	nextVersion := curVersion + 1

	rows, err := tx.Query(ctx, `
		WITH expired AS (
			UPDATE threat_hashes
			SET status = 'revoked', version_seq = $2
			WHERE status = 'active' AND expires_at < $1
			RETURNING prefix_4b
		)
		SELECT DISTINCT e.prefix_4b
		FROM expired e
		WHERE NOT EXISTS (
			SELECT 1 FROM threat_hashes h
			WHERE h.prefix_4b = e.prefix_4b AND h.status = 'active'
		)
	`, now, nextVersion)
	if err != nil {
		return 0, nil, err
	}
	var removed [][4]byte
	for rows.Next() {
		var b []byte
		if scanErr := rows.Scan(&b); scanErr != nil {
			rows.Close()
			return 0, nil, scanErr
		}
		if len(b) == 4 {
			var p4 [4]byte
			copy(p4[:], b)
			removed = append(removed, p4)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}

	if len(removed) > 0 {
		deltaRows := make([][]any, 0, len(removed))
		for _, p4 := range removed {
			b := make([]byte, 4)
			copy(b, p4[:])
			deltaRows = append(deltaRows, []any{nextVersion, b, int16(-1)})
		}
		if _, err := tx.CopyFrom(
			ctx,
			pgx.Identifier{"threat_delta_log"},
			[]string{"version_seq", "prefix_4b", "op"},
			pgx.CopyFromRows(deltaRows),
		); err != nil {
			return 0, nil, err
		}
	} else {
		nextVersion = curVersion
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, nil, err
	}
	return uint64(nextVersion), removed, nil
}

func (p *PostgresLedger) RecordFeedRun(ctx context.Context, run FeedRunResult) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO feed_runs (source, fetched_count, added_count, skipped_count, version_seq, status, error_summary, started_at, finished_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, run.Source, run.FetchedCount, run.AddedCount, run.SkippedCount, int64(run.VersionSeq), run.Status, run.ErrorSummary, run.StartedAt, run.FinishedAt)
	return err
}

func (p *PostgresLedger) RecordCommunityReport(ctx context.Context, rep CommunityReportRecord) error {
	urlHash := make([]byte, 32)
	copy(urlHash, rep.URLHash[:])
	pfx := make([]byte, 4)
	copy(pfx, rep.Prefix4B[:])
	created := rep.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO community_reports (url_hash, prefix_4b, registered_domain, reporter_hash, subnet_hash, status, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, urlHash, pfx, rep.RegisteredDomain, rep.ReporterHash, rep.SubnetHash, rep.Status, created)
	return err
}

func (p *PostgresLedger) RecordSandboxVerdict(ctx context.Context, v SandboxVerdictRecord) error {
	urlHash := make([]byte, 32)
	copy(urlHash, v.URLHash[:])
	pfx := make([]byte, 4)
	copy(pfx, v.Prefix4B[:])
	inspected := v.InspectedAt
	if inspected.IsZero() {
		inspected = time.Now().UTC()
	}
	sig := v.SignalsJSON
	if len(sig) == 0 {
		sig = []byte("{}")
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO sandbox_verdicts (url_hash, prefix_4b, registered_domain, final_verdict, ensemble_score, signals_json, source_job_id, inspected_at)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
		ON CONFLICT (url_hash) DO UPDATE SET
			final_verdict = EXCLUDED.final_verdict,
			ensemble_score = EXCLUDED.ensemble_score,
			signals_json = EXCLUDED.signals_json,
			source_job_id = EXCLUDED.source_job_id,
			inspected_at = EXCLUDED.inspected_at
	`, urlHash, pfx, v.RegisteredDomain, v.FinalVerdict, v.EnsembleScore, string(sig), v.SourceJobID, inspected)
	return err
}

func (p *PostgresLedger) ComputeDiff(ctx context.Context, sinceVersion uint64) (PrefixDiff, error) {
	latest, err := p.LatestVersion(ctx)
	if err != nil {
		return PrefixDiff{}, err
	}
	if sinceVersion >= latest {
		return PrefixDiff{
			FromVersion: sinceVersion,
			ToVersion:   latest,
		}, nil
	}

	if sinceVersion == 0 {
		rows, err := p.pool.Query(ctx, `SELECT DISTINCT prefix_4b FROM threat_hashes WHERE status = 'active'`)
		if err != nil {
			return PrefixDiff{}, err
		}
		defer rows.Close()
		var adds [][4]byte
		for rows.Next() {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				return PrefixDiff{}, err
			}
			if len(b) == 4 {
				var p4 [4]byte
				copy(p4[:], b)
				adds = append(adds, p4)
			}
		}
		sortPrefixes(adds)
		return PrefixDiff{
			FromVersion: 0,
			ToVersion:   latest,
			Additions:   adds,
		}, rows.Err()
	}

	rows, err := p.pool.Query(ctx, `
		SELECT prefix_4b, op
		FROM threat_delta_log
		WHERE version_seq > $1 AND version_seq <= $2
		ORDER BY id ASC
	`, int64(sinceVersion), int64(latest))
	if err != nil {
		return PrefixDiff{}, err
	}
	defer rows.Close()

	netOps := make(map[[4]byte]int16)
	for rows.Next() {
		var b []byte
		var op int16
		if err := rows.Scan(&b, &op); err != nil {
			return PrefixDiff{}, err
		}
		if len(b) == 4 {
			var p4 [4]byte
			copy(p4[:], b)
			netOps[p4] += op
		}
	}
	if err := rows.Err(); err != nil {
		return PrefixDiff{}, err
	}

	var adds, rems [][4]byte
	for p4, net := range netOps {
		if net > 0 {
			adds = append(adds, p4)
		} else if net < 0 {
			rems = append(rems, p4)
		}
	}
	sortPrefixes(adds)
	sortPrefixes(rems)

	return PrefixDiff{
		FromVersion: sinceVersion,
		ToVersion:   latest,
		Additions:   adds,
		Removals:    rems,
	}, nil
}

func (p *PostgresLedger) ActiveHashesForWarmup(ctx context.Context) ([]HashRecord, uint64, error) {
	latest, err := p.LatestVersion(ctx)
	if err != nil {
		return nil, 0, err
	}
	rows, err := p.pool.Query(ctx, `SELECT full_hash, prefix_4b, source FROM threat_hashes WHERE status = 'active'`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []HashRecord
	for rows.Next() {
		var fullB, pfxB []byte
		var src string
		if err := rows.Scan(&fullB, &pfxB, &src); err != nil {
			return nil, 0, err
		}
		if len(fullB) == 32 && len(pfxB) == 4 {
			var rec HashRecord
			copy(rec.FullHash[:], fullB)
			copy(rec.Prefix4B[:], pfxB)
			rec.Source = src
			out = append(out, rec)
		}
	}
	return out, latest, rows.Err()
}

func sortPrefixes(slice [][4]byte) {
	sort.Slice(slice, func(i, j int) bool {
		return bytes.Compare(slice[i][:], slice[j][:]) < 0
	})
}
