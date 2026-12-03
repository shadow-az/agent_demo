CREATE TABLE artifact_access (
    access_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    artifact_id text NOT NULL REFERENCES artifacts(id),
    action text NOT NULL CHECK (action IN ('evidence_requested', 'download_requested')),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    operator_name text NOT NULL,
    operator_source text NOT NULL,
    fields jsonb NOT NULL
);
CREATE INDEX artifact_access_recent ON artifact_access (artifact_id, access_id DESC);
