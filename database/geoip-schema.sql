CREATE TABLE ip_geolocation (
    ip TEXT PRIMARY KEY,
    country_code TEXT,
    country_name TEXT,
    region TEXT,
    city TEXT,
    latitude REAL,
    longitude REAL,
    asn INTEGER,
    organization TEXT,
    resolution_status TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX geo_asn
ON ip_geolocation(asn);

CREATE INDEX geo_country
ON ip_geolocation(country_code);
