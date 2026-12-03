ALTER TABLE events
    ADD COLUMN capture_mode text NOT NULL DEFAULT 'targeted',
    ADD COLUMN peer_scope text CHECK (peer_scope IN ('loopback', 'private_link_local', 'other')),
    ADD CONSTRAINT events_capture_mode CHECK (
        (capture_mode = 'targeted' AND peer_scope IS NULL)
        OR (capture_mode = 'full' AND source = 'live' AND status = 'observed' AND peer_scope IS NOT NULL)
    );

CREATE INDEX events_capture_mode_time ON events (capture_mode, ts_utc DESC, event_id DESC);
