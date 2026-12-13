ALTER TABLE applications ADD COLUMN retention_days INTEGER NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 30 AND 3650);
ALTER TABLE security_events ADD COLUMN archive_batch_id TEXT;
CREATE INDEX security_events_retention ON security_events(application_id, archive_batch_id, created_at);
CREATE TABLE retention_requests (
  id TEXT PRIMARY KEY,
  application_id TEXT NOT NULL REFERENCES applications(id),
  action TEXT NOT NULL CHECK (action IN ('archive', 'restore')),
  cutoff_at TIMESTAMPTZ,
  archive_batch_id TEXT REFERENCES retention_requests(id),
  requested_by TEXT NOT NULL REFERENCES users(id),
  approved_by TEXT REFERENCES users(id),
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'cancelled')),
  affected_count INTEGER CHECK (affected_count >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  resolved_at TIMESTAMPTZ,
  CHECK ((action = 'archive' AND cutoff_at IS NOT NULL AND archive_batch_id IS NULL) OR
         (action = 'restore' AND cutoff_at IS NULL AND archive_batch_id IS NOT NULL))
);
ALTER TABLE security_events ADD CONSTRAINT security_events_archive_batch_fk FOREIGN KEY (archive_batch_id) REFERENCES retention_requests(id);
