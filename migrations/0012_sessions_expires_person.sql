-- The device count per person (WHERE expires_at > ? GROUP BY person_id) scanned
-- the whole table; this index answers it with a range search.
CREATE INDEX IF NOT EXISTS sessions_expires_person ON sessions (expires_at, person_id);
