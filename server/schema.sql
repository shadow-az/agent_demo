CREATE TABLE IF NOT EXISTS events (
    event_id text PRIMARY KEY,
    host_id text NOT NULL,
    ts_utc timestamptz NOT NULL,
    destination_ip inet NOT NULL,
    destination_port integer NOT NULL,
    source text NOT NULL,
    status text NOT NULL,
    payload jsonb NOT NULL,
    decision jsonb NOT NULL
);

CREATE INDEX IF NOT EXISTS events_time ON events (ts_utc DESC, event_id DESC);
CREATE INDEX IF NOT EXISTS events_destination ON events (source, host_id, destination_ip, destination_port);

CREATE TABLE IF NOT EXISTS artifacts (
    id text PRIMARY KEY,
    kind text NOT NULL,
    event_id text REFERENCES events(event_id),
    filename text NOT NULL,
    sha256 text NOT NULL,
    content bytea NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS one_evidence_per_event ON artifacts (event_id) WHERE kind = 'evidence';
