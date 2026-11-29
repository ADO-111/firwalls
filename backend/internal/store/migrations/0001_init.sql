CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    token_hash BYTEA PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX sessions_user_id_idx ON sessions(user_id);
CREATE INDEX sessions_expires_at_idx ON sessions(expires_at);

CREATE TABLE sites (
    id            BIGSERIAL PRIMARY KEY,
    user_id       BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain        TEXT NOT NULL UNIQUE,
    origin_url    TEXT NOT NULL,
    preserve_host BOOLEAN NOT NULL DEFAULT true,
    enabled       BOOLEAN NOT NULL DEFAULT true,
    verified      BOOLEAN NOT NULL DEFAULT false,
    verify_token  TEXT NOT NULL,
    settings      JSONB NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX sites_user_id_idx ON sites(user_id);

CREATE TABLE events (
    id         BIGSERIAL PRIMARY KEY,
    site_id    BIGINT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    ts         TIMESTAMPTZ NOT NULL,
    ip         TEXT NOT NULL,
    method     TEXT NOT NULL,
    path       TEXT NOT NULL,
    rule       TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL,
    user_agent TEXT NOT NULL DEFAULT '',
    ray_id     TEXT NOT NULL
);
CREATE INDEX events_site_id_id_idx ON events(site_id, id DESC);
CREATE INDEX events_ts_idx ON events(ts);

CREATE TABLE site_stats (
    site_id  BIGINT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    day      DATE NOT NULL,
    requests BIGINT NOT NULL DEFAULT 0,
    blocked  BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, day)
);
