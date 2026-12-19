import requests
from backend.logger_config import get_logger
from backend.config import KALI_AGENT_URL, backend_timeout_for, AGENT_KEY

# Authenticated session — the agent refuses calls without the shared key.
_agent = requests.Session()
_agent.headers.update({"X-Pentivo-Key": AGENT_KEY})


logger = get_logger("orchestrator")
from backend.database import (
    create_scan_session, update_session_status,
    save_findings,
)


def run_recon_pipeline(target_range: str) -> dict:
    """Phase A — recon/assessment بس. Enumerate→CVE→AI→rank، ويقف قبل أي تنفيذ."""
    session_id = create_scan_session(target_range)
    logger.info(f"=== Recon pipeline started: session {session_id}, target {target_range} ===")

    try:
        scan_target = target_range
        if "/" in target_range:
            logger.info(f"Network range given — discovering live hosts in {target_range}...")
            disc_res = _agent.post(
                f"{KALI_AGENT_URL}/discover",
                json={"target_range": target_range},
                timeout=300
            )
            disc_res.raise_for_status()
            hosts = disc_res.json().get("hosts_found", [])
            if not hosts:
                update_session_status(session_id, "completed")
                return {
                    "session_id": session_id,
                    "status": "recon_complete",
                    "total_findings": 0,
                    "ranked": [],
                    "unscored": [],
                    "message": "No live hosts found in the range.",
                }
            scan_target = ",".join(hosts)
            logger.info(f"Discovered {len(hosts)} live hosts: {scan_target}")

        enum_res = _agent.post(
            f"{KALI_AGENT_URL}/enumerate",
            json={"host_range": scan_target},
            timeout=backend_timeout_for(scan_target)
        )
        enum_res.raise_for_status()
        enum_data = enum_res.json()

        from pentest_engine.cve_lookup import enrich_with_cves
        enriched = enrich_with_cves(enum_data["results"])

        from ai_service.decision_engine import assess_all
        assessments = assess_all(enriched)

        from pentest_engine.ranking_engine import rank_assessments
        ranked_result = rank_assessments(assessments)
        ranked = ranked_result["ranked"]
        unscored = ranked_result["unscored"]

        save_findings(session_id, ranked)
        update_session_status(session_id, "recon_complete")

        logger.info(f"=== Recon completed: session {session_id}, {len(ranked)} findings (NO execution) ===")

        return {
            "session_id": session_id,
            "status": "recon_complete",
            "total_findings": len(ranked),
            "ranked": ranked,
            "unscored": unscored,
        }
    except Exception as e:
        update_session_status(session_id, "failed")
        logger.error(f"Recon pipeline failed for session {session_id}: {e}")
        return {
            "session_id": session_id,
            "status": "failed",
            "error": str(e),
        }