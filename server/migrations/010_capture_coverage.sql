ALTER TABLE context_observations
    DROP CONSTRAINT context_observations_kind_check,
    ADD CONSTRAINT context_observations_kind_check CHECK (kind IN ('dns','udp_endpoint','asset','capture_status'));

CREATE INDEX context_capture_scope_time ON context_observations (
    host_id, (payload #>> '{capture_status,capture_mode}'),
    (COALESCE(payload #>> '{capture_status,target_ip}', '')),
    (COALESCE(payload #>> '{capture_status,target_port}', '')),
    ts_utc DESC, event_id DESC
) WHERE kind = 'capture_status';
