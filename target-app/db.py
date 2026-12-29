from pathlib import Path
import sqlite3

DB_PATH = Path(__file__).resolve().parent / "app.db"

SEED_USERS: list[tuple[str, str]] = [
    ("admin", "administrator"),
    ("alice", "engineer"),
    ("bob", "analyst"),
]


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL
            )
            """
        )
        conn.executemany(
            "INSERT OR IGNORE INTO users (username, role) VALUES (?, ?)",
            SEED_USERS,
        )
        conn.commit()
