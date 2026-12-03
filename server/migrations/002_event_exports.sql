CREATE TABLE ingest_batches (
    batch_id text PRIMARY KEY,
    schema_ver integer NOT NULL,
    agent_ver text NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    content_sha256 text NOT NULL,
    event_count integer NOT NULL CHECK (event_count BETWEEN 1 AND 200)
);

ALTER TABLE events
    ADD COLUMN environment text NOT NULL DEFAULT 'unknown' CHECK (environment IN ('unknown', 'demo')),
    ADD COLUMN batch_id text REFERENCES ingest_batches(batch_id),
    ADD COLUMN pid bigint,
    ADD COLUMN process_path text,
    ADD COLUMN source_ip inet,
    ADD COLUMN source_port integer,
    ADD COLUMN protocol text;

UPDATE events SET
    pid = (payload->>'pid')::bigint,
    process_path = payload->>'process_path',
    source_ip = (payload->>'src_ip')::inet,
    source_port = (payload->>'src_port')::integer,
    protocol = payload->>'protocol';

ALTER TABLE events
    ALTER COLUMN pid SET NOT NULL,
    ALTER COLUMN source_ip SET NOT NULL,
    ALTER COLUMN source_port SET NOT NULL,
    ALTER COLUMN protocol SET NOT NULL,
    ADD CONSTRAINT events_pid_range CHECK (pid BETWEEN 1 AND 4294967295),
    ADD CONSTRAINT events_source_port_range CHECK (source_port BETWEEN 1 AND 65535),
    ADD CONSTRAINT events_protocol_tcp CHECK (protocol = 'TCP');

CREATE INDEX events_batch ON events (batch_id) WHERE batch_id IS NOT NULL;
CREATE INDEX events_environment_source_time ON events (environment, source, ts_utc);

CREATE TABLE export_runs (
    export_id text PRIMARY KEY REFERENCES artifacts(id),
    product_code text NOT NULL,
    product_version integer NOT NULL,
    exported_at timestamptz NOT NULL,
    operator_name text NOT NULL,
    operator_source text NOT NULL,
    selection jsonb NOT NULL,
    fields jsonb NOT NULL,
    rule_policies jsonb NOT NULL,
    event_count integer NOT NULL CHECK (event_count >= 0),
    reproduced_from text REFERENCES export_runs(export_id)
);

CREATE TABLE export_members (
    export_id text NOT NULL REFERENCES export_runs(export_id),
    event_id text NOT NULL REFERENCES events(event_id),
    decision jsonb NOT NULL,
    PRIMARY KEY (export_id, event_id)
);
