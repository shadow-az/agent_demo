package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type AccessEntry struct {
	Action         string              `json:"action"`
	RequestedAt    time.Time           `json:"requested_at"`
	Operator       string              `json:"operator"`
	OperatorSource string              `json:"operator_source"`
	Fields         map[string][]string `json:"fields"`
}

// Read the archived files so that reused evidence also lists its original fields.
func evidenceFields(content []byte) (map[string][]string, error) {
	archive, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return nil, err
	}
	fields := map[string][]string{}
	for _, entry := range archive.File {
		reader, err := entry.Open()
		if err != nil {
			return nil, err
		}
		var object map[string]json.RawMessage
		err = json.NewDecoder(reader).Decode(&object)
		reader.Close()
		if err != nil {
			return nil, err
		}
		fields[entry.Name] = slices.Sorted(maps.Keys(object))
	}
	return fields, nil
}

func logAccess(ctx context.Context, db queries, artifact Artifact, action, operator string) error {
	if operator == "" {
		return errors.New("缺少网关运行账户")
	}
	var fields map[string][]string
	var err error
	if artifact.Kind == "evidence" {
		fields, err = evidenceFields(artifact.Content)
	} else if artifact.Kind == riskLibraryKind {
		fields = map[string][]string{"json": {"schema_ver", "library_id", "generated_at", "samples", "samples.match", "samples.review", "samples.record"}}
	} else if artifact.Kind == leadPackKind {
		var lead map[string]json.RawMessage
		err = decodeLeadArchive(artifact.Content, &lead)
		fields = map[string][]string{"lead.json": slices.Sorted(maps.Keys(lead))}
	} else {
		err = db.QueryRow(ctx, `SELECT COALESCE((SELECT fields FROM export_runs WHERE export_id=$1), '{}'::jsonb)`, artifact.ID).Scan(&fields)
	}
	if err != nil {
		return err
	}
	var id int64
	return db.QueryRow(ctx, `INSERT INTO artifact_access (artifact_id, action, operator_name, operator_source, fields)
		VALUES ($1,$2,$3,'gateway_os_account',$4) RETURNING access_id`, artifact.ID, action, operator, fields).Scan(&id)
}

func (s Store) requestEvidence(ctx context.Context, record Record, operator string) (Artifact, error) {
	artifact, err := makeEvidence(record)
	if err != nil {
		return Artifact{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Artifact{}, err
	}
	defer tx.Rollback(ctx)
	artifact, err = saveArtifact(ctx, tx, artifact)
	if err != nil {
		return Artifact{}, err
	}
	if err := logAccess(ctx, tx, artifact, "evidence_requested", operator); err != nil {
		return Artifact{}, err
	}
	return artifact, tx.Commit(ctx)
}

func (a API) accessHistory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validID(id) {
		apiError(w, http.StatusBadRequest, "制品 ID 无效")
		return
	}
	ctx := r.Context()
	var exists bool
	if err := a.store.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM artifacts WHERE id=$1)`, id).Scan(&exists); err != nil {
		serverError(w, err)
		return
	}
	if !exists {
		apiError(w, http.StatusNotFound, "找不到该制品")
		return
	}
	rows, err := a.store.pool.Query(ctx, `SELECT action, requested_at, operator_name, operator_source, fields
		FROM artifact_access WHERE artifact_id=$1 ORDER BY access_id DESC LIMIT 50`, id)
	if err != nil {
		serverError(w, err)
		return
	}
	entries, err := pgx.CollectRows(rows, pgx.RowToStructByPos[AccessEntry])
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}
