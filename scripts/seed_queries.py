"""Fills the local D1 file with exactly N rows per list (seed_queries.sh). Fake data only.
usage: seed_queries.py <n> <dir of the local D1 sqlite file>"""
import glob, hashlib, os, sqlite3, sys

n, d = int(sys.argv[1]), sys.argv[2]
db = sqlite3.connect([f for f in glob.glob(os.path.join(d, "*.sqlite")) if not f.endswith("metadata.sqlite")][0])
if not db.execute("SELECT name FROM sqlite_master WHERE name = 'people'").fetchone():
    for f in sorted(glob.glob("migrations/*.sql")):
        db.executescript(open(f).read())
for t in ("sessions", "people", "person_groups", "audit", "machine_keys", "agent_keys", "link_requests", "login_codes"):
    db.execute(f"DELETE FROM {t}")
NOW, LATER = "2026-12-01T00:00:00.000Z", "2099-01-01T00:00:00.000Z"
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()
db.execute("INSERT INTO people (id, name, phone) VALUES (1, 'Seed Admin', '5500000000001')")
db.execute("INSERT INTO person_groups VALUES (1, 'owner')")
db.execute("INSERT INTO sessions (id, person_id, token_hash, created_at, last_used_at, expires_at) VALUES (1, 1, ?, ?, ?, ?)",
           (sha("seed-session-token-" + "x" * 40), "2026-12-17T00:00:00.000Z", "2099-01-01T00:00:00.000Z", LATER))
for i in range(2, n + 2):
    db.execute("INSERT INTO people (id, name, phone) VALUES (?, ?, ?)", (i, f"Person {i}", f"55000000{i:05d}"))
    db.execute("INSERT INTO person_groups VALUES (?, 'residents')", (i,))
    db.execute("INSERT INTO sessions (person_id, token_hash, label, created_at, last_used_at, expires_at) VALUES (?, ?, 'seed', ?, ?, ?)",
               (i, sha(f"tok{i}"), NOW, NOW, LATER))
    db.execute("INSERT INTO audit (at, person_id, strength, action, target) VALUES (?, ?, 'weak', 'seed', ?)", (NOW, i, f"t{i}"))
    db.execute("INSERT INTO machine_keys (tab, label, key_hash, created_at) VALUES ('tab-a', ?, ?, ?)", (f"m{i}", sha(f"m{i}"), NOW))
    db.execute("INSERT INTO agent_keys (label, key_hash, created_at) VALUES (?, ?, ?)", (f"a{i}", sha(f"a{i}"), NOW))
    db.execute("INSERT INTO login_codes (id, code_hash, secret_hash, typed_phone, created_at, expires_at, state) VALUES (?, ?, ?, '5500', ?, ?, 'pending')",
               (i, sha(f"c{i}"), sha(f"s{i}"), NOW, LATER))
    db.execute("INSERT INTO link_requests (code_id, typed_phone, sender_phone, state, created_at, expires_at) VALUES (?, '5500', '5501', 'pending', ?, ?)", (i, NOW, LATER))
db.commit()
