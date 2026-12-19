
import time

def validate_retention(db, now=None):

    now = int(time.time()) if now is None else int(now)

    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise RuntimeError("Integrite SQLite invalide")

    if db.execute("PRAGMA foreign_key_check").fetchall():
        raise RuntimeError("Relations SQLite invalides")

    tables = {
        row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }

    required = {
        "http_events",
        "http_inspection",
        "http_event_classification"
    }

    if not required.issubset(tables):
        raise RuntimeError("Schema HTTP incomplet")

    orphan_inspections = db.execute("""
        SELECT COUNT(*)
        FROM http_inspection i
        LEFT JOIN http_events h ON h.id=i.event_id
        WHERE h.id IS NULL
    """).fetchone()[0]

    orphan_classifications = db.execute("""
        SELECT COUNT(*)
        FROM http_event_classification c
        LEFT JOIN http_events h ON h.id=c.event_id
        WHERE h.id IS NULL
    """).fetchone()[0]

    if orphan_inspections or orphan_classifications:
        raise RuntimeError("References HTTP orphelines")

    missing = db.execute("""
        SELECT COUNT(*)
        FROM http_events h
        LEFT JOIN http_inspection i
            ON i.event_id=h.id
        WHERE i.event_id IS NULL
    """).fetchone()[0]

    allowed = db.execute("""
        SELECT COUNT(*)
        FROM http_events h
        LEFT JOIN http_inspection i
            ON i.event_id=h.id
        JOIN http_event_classification c
            ON c.event_id=h.id
        WHERE i.event_id IS NULL
          AND c.classification='ordinary'
          AND c.legal_hold=0
          AND c.protected_until <= ?
          AND typeof(h.ts)='integer'
          AND h.ts > 0
          AND h.ts < ?
    """, (now, now - 30 * 86400)).fetchone()[0]

    if missing != allowed:
        raise RuntimeError(
            "Inspections manquantes non autorisees : "
            + str(missing - allowed)
        )

    return {
        "events": db.execute(
            "SELECT COUNT(*) FROM http_events"
        ).fetchone()[0],
        "inspections": db.execute(
            "SELECT COUNT(*) FROM http_inspection"
        ).fetchone()[0],
        "missing_inspections": missing,
        "allowed_missing_inspections": allowed,
        "orphan_inspections": orphan_inspections,
        "orphan_classifications": orphan_classifications
    }


# VALMIS_RETENTION_REGISTRY_VALIDATION

_validate_retention_base = validate_retention

def validate_retention(db, now=None):

    now = int(time.time()) if now is None else int(now)

    result = _validate_retention_base(db, now)

    exists = db.execute("""
        SELECT 1 FROM sqlite_master
        WHERE type='table'
          AND name='http_inspection_retention'
    """).fetchone()

    if not exists:
        raise RuntimeError("Registre de retention absent")

    unjustified = db.execute("""
        SELECT COUNT(*)
        FROM http_events h
        LEFT JOIN http_inspection i
            ON i.event_id=h.id
        LEFT JOIN http_inspection_retention r
            ON r.event_id=h.id
        WHERE i.event_id IS NULL
          AND (
              r.event_id IS NULL
              OR typeof(r.removed_at) != 'integer'
              OR r.removed_at <= 0
              OR r.removed_at > ?
              OR r.removed_at <= h.ts + 30 * 86400
              OR r.retention_days != 30
              OR r.classification_at_removal != 'ordinary'
              OR r.policy_version != '1'
              OR r.reason != 'retention_expired'
          )
    """, (now,)).fetchone()[0]

    inconsistent = db.execute("""
        SELECT COUNT(*)
        FROM http_inspection_retention r
        LEFT JOIN http_events h
            ON h.id=r.event_id
        LEFT JOIN http_inspection i
            ON i.event_id=r.event_id
        WHERE h.id IS NULL
           OR i.event_id IS NOT NULL
    """).fetchone()[0]

    if unjustified or inconsistent:
        raise RuntimeError(
            "Registre de retention incoherent : "
            + str(unjustified + inconsistent)
        )

    result["unjustified_missing"] = unjustified
    result["inconsistent_registry"] = inconsistent

    return result
