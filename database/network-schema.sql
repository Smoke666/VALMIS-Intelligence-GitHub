-- VALMIS Network Intelligence

-- Schema only - no production records

PRAGMA foreign_keys = ON;

BEGIN TRANSACTION;

CREATE TABLE collector_state (
    source TEXT PRIMARY KEY,
    device INTEGER,
    inode INTEGER,
    offset INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER
);

CREATE TABLE metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE network_events (
    id INTEGER PRIMARY KEY,
    event_time INTEGER NOT NULL,
    source_file TEXT NOT NULL,
    source_offset INTEGER NOT NULL,
    event_key TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL
        CHECK(action IN ('ACCEPT','DROP','REJECT')),
    direction TEXT NOT NULL,
    interface_in TEXT,
    interface_out TEXT,
    source_ip TEXT,
    destination_ip TEXT,
    source_global INTEGER NOT NULL DEFAULT 0,
    protocol TEXT,
    source_port INTEGER,
    destination_port INTEGER,
    country TEXT,
    asn INTEGER,
    latitude REAL,
    longitude REAL
);

CREATE TABLE network_geoip_cache (
            ip TEXT PRIMARY KEY,
            country TEXT,
            asn INTEGER,
            latitude REAL,
            longitude REAL,
            refreshed_at INTEGER NOT NULL
        );

CREATE TABLE network_ingest_sources (
            fingerprint TEXT PRIMARY KEY,
            offset INTEGER NOT NULL,
            last_name TEXT NOT NULL,
            device INTEGER NOT NULL,
            inode INTEGER NOT NULL,
            compressed_done INTEGER NOT NULL DEFAULT 0,
            lines INTEGER NOT NULL DEFAULT 0,
            ignored INTEGER NOT NULL DEFAULT 0,
            invalid_time INTEGER NOT NULL DEFAULT 0,
            inserted INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL
        );

CREATE INDEX idx_network_country
    ON network_events(country, event_time);

CREATE INDEX idx_network_direction
    ON network_events(direction, event_time);

CREATE INDEX idx_network_source
    ON network_events(source_ip, event_time);

CREATE INDEX idx_network_time
    ON network_events(event_time);

PRAGMA user_version = 0;

COMMIT;
