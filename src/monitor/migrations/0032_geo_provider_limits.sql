CREATE TABLE IF NOT EXISTS ip_geo_provider_limits (
    provider TEXT PRIMARY KEY,
    retry_at REAL NOT NULL
);
