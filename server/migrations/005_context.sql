CREATE TABLE context_observations (
    event_id text PRIMARY KEY,
    batch_id text NOT NULL REFERENCES ingest_batches(batch_id),
    host_id text NOT NULL,
    ts_utc timestamptz NOT NULL,
    kind text NOT NULL CHECK (kind IN ('dns','udp_endpoint','asset')),
    pid bigint,
    payload jsonb NOT NULL
);
CREATE INDEX context_by_time ON context_observations (kind, ts_utc DESC, event_id DESC);
CREATE INDEX context_dns_process ON context_observations (host_id,pid,ts_utc DESC) WHERE kind='dns';
