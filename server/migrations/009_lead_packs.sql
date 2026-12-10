CREATE INDEX events_peer_time ON events (destination_ip, ts_utc DESC, event_id DESC);

CREATE TABLE lead_packs (
    pack_id text PRIMARY KEY REFERENCES artifacts(id),
    previous_pack_id text REFERENCES lead_packs(pack_id),
    created_at timestamptz NOT NULL,
    selection jsonb NOT NULL
);
