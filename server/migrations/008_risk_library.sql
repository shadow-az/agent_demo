CREATE TABLE event_reviews (
    revision bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id text NOT NULL REFERENCES events(event_id),
    verdict text NOT NULL CHECK (verdict IN ('risk', 'trusted', 'uncertain')),
    note text NOT NULL,
    reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    operator_name text NOT NULL,
    record jsonb NOT NULL
);
CREATE INDEX event_reviews_latest ON event_reviews (event_id, revision DESC);

ALTER TABLE artifact_access DROP CONSTRAINT artifact_access_action_check;
ALTER TABLE artifact_access ADD CONSTRAINT artifact_access_action_check
    CHECK (action IN ('evidence_requested', 'download_requested', 'library_exported'));
