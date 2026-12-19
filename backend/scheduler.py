"""
Pentivo — Scheduled / continuous pentests.

A background thread re-runs the recon pipeline on a schedule, so the network is
re-assessed automatically (NodeZero-style "daily pentests") without anyone clicking
Run recon. Schedules persist in scheduled_scans.json. Additive — the manual flow is
untouched; if nothing is scheduled, this does nothing.
"""

import json
import threading
import time
from pathlib import Path
from datetime import datetime, timezone

from backend.logger_config import get_logger
from backend.orchestrator import run_recon_pipeline

logger = get_logger("scheduler")

STORE = Path(__file__).parent.parent / "scheduled_scans.json"
_lock = threading.Lock()
_thread = None


def _load():
    if STORE.exists():
        try:
            return json.loads(STORE.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return []
    return []


def _save(items):
    try:
        STORE.write_text(json.dumps(items, indent=2), encoding="utf-8")
    except OSError:
        pass


def list_schedules():
    return _load()


def add_schedule(target, interval_hours):
    items = _load()
    new_id = max([s["id"] for s in items], default=0) + 1
    entry = {
        "id": new_id,
        "target": target,
        "interval_hours": float(interval_hours),
        "last_run": None,
        "enabled": True,
    }
    items.append(entry)
    _save(items)
    logger.info(f"Added scheduled scan #{new_id} on {target} every {interval_hours}h")
    return entry


def remove_schedule(schedule_id):
    items = [s for s in _load() if s["id"] != int(schedule_id)]
    _save(items)
    return {"removed": int(schedule_id)}


def _is_due(s, now):
    if not s.get("enabled"):
        return False
    if not s.get("last_run"):
        return True
    try:
        last = datetime.fromisoformat(s["last_run"])
    except ValueError:
        return True
    return (now - last).total_seconds() >= s["interval_hours"] * 3600


def _loop():
    while True:
        try:
            now = datetime.now(timezone.utc)
            items = _load()
            changed = False
            for s in items:
                if _is_due(s, now):
                    logger.info(f"Scheduled scan #{s['id']} running on {s['target']}")
                    try:
                        run_recon_pipeline(s["target"])
                    except Exception as e:
                        logger.warning(f"Scheduled scan #{s['id']} failed: {e}")
                    s["last_run"] = now.isoformat()
                    changed = True
            if changed:
                _save(items)
        except Exception as e:
            logger.warning(f"Scheduler loop error: {e}")
        time.sleep(60)


def start_scheduler():
    """Start the background scheduler thread once (safe to call repeatedly)."""
    global _thread
    with _lock:
        if _thread and _thread.is_alive():
            return
        _thread = threading.Thread(target=_loop, daemon=True, name="pentivo-scheduler")
        _thread.start()
        logger.info("Scheduler started")