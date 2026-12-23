import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "college_monitor.db"

def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db

def initialize():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY, email TEXT UNIQUE COLLATE NOCASE NOT NULL,
            role TEXT NOT NULL DEFAULT 'Student');
        CREATE TABLE IF NOT EXISTS breach_records(
            id INTEGER PRIMARY KEY, email TEXT COLLATE NOCASE NOT NULL,
            breach_name TEXT NOT NULL, breach_date TEXT NOT NULL,
            email_exposed INTEGER NOT NULL DEFAULT 1,
            password_exposed INTEGER NOT NULL DEFAULT 0,
            sensitive_data_exposed INTEGER NOT NULL DEFAULT 0,
            source_note TEXT);
        CREATE TABLE IF NOT EXISTS scan_results(
            id INTEGER PRIMARY KEY, email TEXT COLLATE NOCASE NOT NULL,
            scan_time TEXT NOT NULL, matching_breaches INTEGER NOT NULL,
            risk_score INTEGER NOT NULL, risk_level TEXT NOT NULL, summary TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS alerts(
            id INTEGER PRIMARY KEY, scan_result_id INTEGER NOT NULL,
            email TEXT COLLATE NOCASE NOT NULL, risk_level TEXT NOT NULL,
            action_required TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'OPEN',
            created_at TEXT NOT NULL,
            FOREIGN KEY(scan_result_id) REFERENCES scan_results(id));
        """)

def add_user(email, role="Student"):
    with connect() as db:
        db.execute("INSERT OR IGNORE INTO users(email,role) VALUES(?,?)",
                   (email.strip().lower(), role))

def breach_count():
    with connect() as db:
        return db.execute("SELECT COUNT(*) FROM breach_records").fetchone()[0]

def add_breach(row):
    with connect() as db:
        db.execute("""INSERT INTO breach_records
        (email,breach_name,breach_date,email_exposed,password_exposed,
         sensitive_data_exposed,source_note) VALUES(?,?,?,?,?,?,?)""",
        (row["email"].strip().lower(), row["breach_name"], row["breach_date"],
         int(row.get("email_exposed",1)), int(row.get("password_exposed",0)),
         int(row.get("sensitive_data_exposed",0)),
         row.get("source_note","Fictional lab record")))

def find_breaches(email):
    with connect() as db:
        rows = db.execute("""SELECT breach_name,breach_date,email_exposed,
        password_exposed,sensitive_data_exposed,source_note
        FROM breach_records WHERE email=? COLLATE NOCASE ORDER BY breach_date DESC""",
        (email.strip(),)).fetchall()
    return [dict(r) for r in rows]

def save_result(email, when, matches, score, level, summary):
    with connect() as db:
        cur = db.execute("""INSERT INTO scan_results
        (email,scan_time,matching_breaches,risk_score,risk_level,summary)
        VALUES(?,?,?,?,?,?)""", (email,when,len(matches),score,level,summary))
        return cur.lastrowid

def add_alert(scan_id,email,level,action,when):
    with connect() as db:
        cur = db.execute("""INSERT INTO alerts
        (scan_result_id,email,risk_level,action_required,created_at)
        VALUES(?,?,?,?,?)""", (scan_id,email,level,action,when))
        return cur.lastrowid

def history(limit=100):
    with connect() as db:
        return [dict(r) for r in db.execute(
            "SELECT * FROM scan_results ORDER BY id DESC LIMIT ?",(limit,)).fetchall()]

def alerts(status=None):
    with connect() as db:
        if status:
            rows = db.execute("SELECT * FROM alerts WHERE status=? ORDER BY id DESC",
                              (status.upper(),)).fetchall()
        else:
            rows = db.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

def set_alert_status(alert_id,status):
    status=status.upper()
    if status not in {"OPEN","IN_PROGRESS","RESOLVED"}:
        raise ValueError("Status must be OPEN, IN_PROGRESS, or RESOLVED")
    with connect() as db:
        cur=db.execute("UPDATE alerts SET status=? WHERE id=?",(status,alert_id))
        if cur.rowcount == 0:
            raise ValueError("Alert ID not found")

def stats():
    with connect() as db:
        scalar=lambda sql: db.execute(sql).fetchone()[0]
        risks=db.execute("SELECT risk_level,COUNT(*) n FROM scan_results GROUP BY risk_level").fetchall()
        return {"users":scalar("SELECT COUNT(*) FROM users"),
                "lab_records":scalar("SELECT COUNT(*) FROM breach_records"),
                "scans":scalar("SELECT COUNT(*) FROM scan_results"),
                "matched_scans":scalar("SELECT COUNT(*) FROM scan_results WHERE matching_breaches>0"),
                "open_alerts":scalar("SELECT COUNT(*) FROM alerts WHERE status='OPEN'"),
                "risk_counts":{r["risk_level"]:r["n"] for r in risks}}
