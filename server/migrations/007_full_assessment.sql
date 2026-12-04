ALTER TABLE events DROP CONSTRAINT events_capture_mode;
ALTER TABLE events ADD CONSTRAINT events_capture_mode CHECK (
    (capture_mode = 'targeted' AND peer_scope IS NULL)
    OR (capture_mode = 'full' AND source = 'live' AND peer_scope IS NOT NULL
        AND (status = 'observed' OR (status IN ('normal', 'review', 'alert')
            AND (payload#>>'{tcp,open_kind}') IS NOT DISTINCT FROM 'connect')))
);

ALTER TABLE artifacts ADD COLUMN observation_only boolean NOT NULL DEFAULT false;
UPDATE artifacts a SET observation_only = true FROM events e
WHERE a.kind = 'evidence' AND a.event_id = e.event_id AND e.capture_mode = 'full';
DROP INDEX one_evidence_per_event;
CREATE UNIQUE INDEX one_evidence_per_event_state ON artifacts (event_id, observation_only) WHERE kind = 'evidence';
