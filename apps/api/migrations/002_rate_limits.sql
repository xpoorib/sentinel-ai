CREATE TABLE rate_limit_buckets (
  bucket_key TEXT PRIMARY KEY,
  window_start TIMESTAMPTZ NOT NULL,
  hits INTEGER NOT NULL CHECK (hits > 0)
);
CREATE INDEX rate_limit_buckets_window_start ON rate_limit_buckets(window_start);
