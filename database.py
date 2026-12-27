import sqlite3
import pandas as pd

from contextlib import closing
from pathlib import Path

DB_NAME = str(Path(__file__).resolve().parent / "analysis_history.db")


def init_db():

    with closing(sqlite3.connect(DB_NAME)) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                analyzed_at TEXT NOT NULL,
                total_packets INTEGER,
                total_bytes INTEGER,
                total_alerts INTEGER
            )
        """)

        conn.commit()


def save_report(filename, report):

    init_db()

    with closing(sqlite3.connect(DB_NAME)) as conn:

        conn.execute("""
            INSERT INTO analysis_history (
                filename,
                analyzed_at,
                total_packets,
                total_bytes,
                total_alerts
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            filename,
            report["generated_at"],
            report["total_packets"],
            report["total_bytes"],
            report["total_alerts"]
        ))

        conn.commit()


def get_history():

    init_db()

    with closing(sqlite3.connect(DB_NAME)) as conn:

        return pd.read_sql_query("""
            SELECT * FROM analysis_history
            ORDER BY id DESC
        """, conn)