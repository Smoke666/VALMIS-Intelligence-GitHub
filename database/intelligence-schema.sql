CREATE TABLE checkpoints (
    name TEXT PRIMARY KEY,
    device INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    offset INTEGER NOT NULL,
    fingerprint TEXT NOT NULL
);

CREATE TABLE http_events (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    host TEXT NOT NULL,
    ip TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    referer_domain TEXT NOT NULL,
    category TEXT NOT NULL
);

CREATE TABLE http_inspection (
    event_id INTEGER PRIMARY KEY,
    path_preview TEXT NOT NULL,
    query_present INTEGER NOT NULL,
    query_count INTEGER NOT NULL,
    encoded_request INTEGER NOT NULL,
    target_length INTEGER NOT NULL,
    indicators TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    redacted INTEGER NOT NULL,
    FOREIGN KEY(event_id) REFERENCES http_events(id)
);

CREATE TABLE metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX events_category_ts
ON http_events(category, ts);

CREATE INDEX events_ip_ts
ON http_events(ip, ts);

CREATE INDEX events_status_ts
ON http_events(status, ts);

CREATE INDEX events_ts
ON http_events(ts);

CREATE INDEX inspection_risk
ON http_inspection(risk_score);
