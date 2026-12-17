import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "phishguard.db"

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                scanned_at TEXT NOT NULL,
                result_json TEXT NOT NULL
            )
        """)
        conn.commit()

def save_scan(result: dict) -> int:
    with get_connection() as conn:
        cur = conn.execute(
            "INSERT INTO scans (url, verdict, risk_score, scanned_at, result_json) VALUES (?, ?, ?, ?, ?)",
            (result["url"], result["verdict"], result["risk_score"], result["scanned_at"], json.dumps(result))
        )
        conn.commit()
        return cur.lastrowid

def get_scans(limit: int = 20):
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, url, verdict, risk_score, scanned_at FROM scans ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
        return [dict(row) for row in rows]

def get_scan(scan_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        result = json.loads(row["result_json"])
        result["scan_id"] = scan_id
        return result
