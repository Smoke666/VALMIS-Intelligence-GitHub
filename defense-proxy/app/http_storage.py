import asyncio
import sqlite3
import logging
import time
from contextlib import closing

from http_telemetry import DATABASE

QUEUE_SIZE = 2048
BATCH_SIZE = 100
MAX_ROWS = 100000

logger = logging.getLogger("http-storage")

COLUMNS = (
    "request_id", "ts", "host", "ip",
    "method", "protocol", "path_preview",
    "query_count", "header_count",
    "content_type", "content_length",
    "status", "decision", "duration_ms",
    "response_bytes", "redacted",
    "encoded_path", "query_details",
    "header_details", "body_details",
    "response_origin"
)

def write_batch(rows):
    with closing(sqlite3.connect(
        str(DATABASE), timeout=1
    )) as db:
        db.execute("PRAGMA busy_timeout=1000")
        db.execute("PRAGMA trusted_schema=OFF")

        with db:
            enabled = db.execute(
                "SELECT value FROM metadata "
                "WHERE key='capture_enabled'"
            ).fetchone()

            if not enabled or enabled[0] != "1":
                return

            count = db.execute(
                "SELECT COUNT(*) FROM http_details"
            ).fetchone()[0]

            remaining = max(0, MAX_ROWS - count)

            if not remaining:
                logger.warning(
                    "HTTP telemetry storage limit reached"
                )
                return

            placeholders = ",".join("?" for _ in COLUMNS)

            db.executemany(
                "INSERT OR IGNORE INTO http_details ("
                + ",".join(COLUMNS)
                + ") VALUES (" + placeholders + ")",
                [
                    tuple(row.get(key) for key in COLUMNS)
                    for row in rows[:remaining]
                ]
            )


class Storage:
    def __init__(self):
        self.queue = asyncio.Queue(maxsize=QUEUE_SIZE)
        self.task = None
        self.dropped = 0

    async def start(self):
        self.task = asyncio.create_task(self.worker())

    def submit(self, row):
        try:
            self.queue.put_nowait(row)
        except asyncio.QueueFull:
            self.dropped += 1

    async def worker(self):
        while True:
            first = await self.queue.get()
            rows = [first]

            while len(rows) < BATCH_SIZE:
                try:
                    rows.append(self.queue.get_nowait())
                except asyncio.QueueEmpty:
                    break

            try:
                await asyncio.to_thread(write_batch, rows)
            except Exception:
                logger.warning(
                    "HTTP telemetry batch discarded"
                )
            finally:
                for _ in rows:
                    self.queue.task_done()

            await asyncio.sleep(0.1)

    async def stop(self):
        if self.task is None:
            return

        try:
            await asyncio.wait_for(
                self.queue.join(), timeout=3
            )
        except asyncio.TimeoutError:
            pass

        self.task.cancel()

        try:
            await self.task
        except asyncio.CancelledError:
            pass
