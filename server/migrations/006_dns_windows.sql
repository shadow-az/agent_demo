CREATE INDEX context_dns_host_time ON context_observations (host_id, ts_utc) WHERE kind = 'dns';
