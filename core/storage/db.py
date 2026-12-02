# -*- coding: utf-8 -*-
"""SQLite 回合日志：攻防每一次交互全量落库，复盘与面试展示的弹药库"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

DEFAULT_DB = ROOT_DB = Path(__file__).resolve().parent.parent.parent / "data" / "rounds.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS round_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    round_id    TEXT NOT NULL,
    step        TEXT,
    method      TEXT,
    url         TEXT,
    req_headers TEXT,
    status      INTEGER,
    verdict     TEXT,
    reason      TEXT,
    latency_ms  REAL,
    body        TEXT,
    error       TEXT
);
CREATE INDEX IF NOT EXISTS idx_round ON round_log (round_id, ts);
"""


class RoundLog:
    def __init__(self, db_path: Path | str | None = None):
        self.db_path = Path(db_path) if db_path else DEFAULT_DB
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def write(self, round_id: str, step: str, method: str, url: str,
              req_headers: dict, status: int, verdict: str | None,
              reason: str | None, latency_ms: float, body, error: str | None) -> None:
        self.conn.execute(
            "INSERT INTO round_log (ts, round_id, step, method, url, req_headers,"
            " status, verdict, reason, latency_ms, body, error)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                time.time(), round_id, step, method, url,
                json.dumps(req_headers, ensure_ascii=False),
                status, verdict, reason, latency_ms,
                json.dumps(body, ensure_ascii=False, default=str)[:2000] if body is not None else None,
                error,
            ),
        )
        self.conn.commit()

    def stats(self, round_id: str) -> dict:
        cur = self.conn.execute(
            "SELECT COALESCE(verdict,'ERROR'), COUNT(*) FROM round_log"
            " WHERE round_id=? GROUP BY COALESCE(verdict,'ERROR')",
            (round_id,),
        )
        return dict(cur.fetchall())

    def close(self) -> None:
        self.conn.close()
