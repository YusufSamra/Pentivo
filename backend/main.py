from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
import requests
from ai_service.decision_engine import assess_all, choose_action
from pentest_engine.ranking_engine import rank_assessments
from pentest_engine.decision_loop import decide_next_action
from pentest_engine.cve_lookup import enrich_with_cves
from fastapi.responses import HTMLResponse
from fastapi.responses import Response
from backend.report_generator import generate_html_report, generate_pdf_report
from backend.retest import generate_retest_html
from fastapi.middleware.cors import CORSMiddleware
from backend.orchestrator import run_recon_pipeline
from backend.config import KALI_AGENT_URL, backend_timeout_for, EXECUTION_TIMEOUT, PENTIVO_KEY, AGENT_KEY, CORS_ALLOWED_ORIGINS

# Every call to the Kali agent carries the shared key. The agent refuses
# requests without it, so the executor can't be driven by anyone who merely
# reaches its port.
_agent = requests.Session()
_agent.headers.update({"X-Pentivo-Key": AGENT_KEY})
from typing import Union
from ai_service.assistant import answer_question
from ai_service.decision_engine import get_engine, set_ai_mode



from backend.database import (
    init_db, create_scan_session, update_session_status,
    save_findings, save_execution,
    get_session_findings, get_session_executions, get_all_sessions
)


app = FastAPI(title="Pentivo API")


def require_key(x_pentivo_key: str = Header(default="")):
    """Gate for exploitation actions — the client must send the access key."""
    if x_pentivo_key != PENTIVO_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing access key.")

init_db()

from backend.scheduler import start_scheduler, list_schedules, add_schedule, remove_schedule
start_scheduler()

app.add_middleware(
    CORSMiddleware,
    # Lockable via CORS_ALLOWED_ORIGINS in .env. Methods and headers are
    # restricted to only what the dashboard actually uses, so a browser on a
    # malicious site cannot probe the API with arbitrary verbs/headers.
    allow_origins=CORS_ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["X-Pentivo-Key", "Content-Type"],
)


class ScanRequest(BaseModel):
    target_range: str


class EnumerateRequest(BaseModel):
    host_range: str


class AnalyzeRequest(BaseModel):
    host_range: str


@app.get("/")
def root():
    return {
        "project": "Pentivo",
        "status": "running"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy"
    }


@app.post("/scan")
def scan(request: ScanRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/discover",
            json={"target_range": request.target_range},
            timeout=130
        )
        response.raise_for_status()
        return response.json()
    except requests.exceptions.ConnectionError:
        raise HTTPException(
            status_code=503,
            detail="Cannot reach Kali agent. Is it running?"
        )
    except requests.exceptions.Timeout:
        raise HTTPException(
            status_code=504,
            detail="Scan timed out."
        )
    except requests.exceptions.HTTPError as e:
        raise HTTPException(
            status_code=502,
            detail=f"Kali agent returned an error: {e}"
        )


@app.post("/enumerate")
def enumerate(request: EnumerateRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/enumerate",
            json={"host_range": request.host_range},
            timeout=backend_timeout_for(request.host_range)        )
        response.raise_for_status()
        return response.json()
    except requests.exceptions.ConnectionError:
        raise HTTPException(
            status_code=503,
            detail="Cannot reach Kali agent. Is it running?"
        )
    except requests.exceptions.Timeout:
        raise HTTPException(
            status_code=504,
            detail="Enumeration timed out."
        )
    except requests.exceptions.HTTPError as e:
        raise HTTPException(
            status_code=502,
            detail=f"Kali agent returned an error: {e}"
        )


@app.post("/analyze")
def analyze(request: AnalyzeRequest):
    try:
        enum_response = _agent.post(
            f"{KALI_AGENT_URL}/enumerate",
            json={"host_range": request.host_range},
            timeout=backend_timeout_for(request.host_range)        
            )
        enum_response.raise_for_status()
        enum_data = enum_response.json()

        enriched = enrich_with_cves(enum_data["results"])

        return {"results": enriched}
    except requests.exceptions.ConnectionError:
        raise HTTPException(
            status_code=503,
            detail="Cannot reach Kali agent. Is it running?"
        )
    except requests.exceptions.Timeout:
        raise HTTPException(
            status_code=504,
            detail="Analysis timed out."
        )
    except requests.exceptions.HTTPError as e:
        raise HTTPException(
            status_code=502,
            detail=f"Kali agent returned an error: {e}"
        )


class DecideRequest(BaseModel):
    results: list


@app.post("/decide")
def decide(request: DecideRequest):
    try:
        assessments = assess_all(request.results)
        return {"assessments": assessments}
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"AI service error: {e}")


class RankRequest(BaseModel):
    assessments: list


@app.post("/rank")
def rank(request: RankRequest):
    try:
        return rank_assessments(request.assessments)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ranking error: {e}")

class AnalyzeResultRequest(BaseModel):
    execution_result: dict


@app.post("/analyze_result")
def analyze_result(request: AnalyzeResultRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/analyze_result",
            json={"execution_result": request.execution_result},
            timeout=120     
               )
        response.raise_for_status()
        return response.json()
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Result analysis timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class NextActionRequest(BaseModel):
    analysis_result: dict
    ranked_list: list
    current_index: int


@app.post("/next_action")
def next_action(request: NextActionRequest):
    try:
        return decide_next_action(
            request.analysis_result,
            request.ranked_list,
            request.current_index,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Decision loop error: {e}")

class ReconRequest(BaseModel):
    target_range: str


@app.post("/recon")
def recon(request: ReconRequest):
    """Phase A: recon كامل، يقف قبل أي تنفيذ. يرجّع الشجرة المرتبة."""
    return run_recon_pipeline(request.target_range)


class ExploitRequest(BaseModel):
    session_id: int
    target: str
    exploit_info: dict = {}          # optional: empty for catalog-resolved CVEs (agent resolves by cve_id)
    cve_id: str
    ranked: list
    current_index: int


@app.post("/exploit", dependencies=[Depends(require_key)])
def exploit(request: ExploitRequest):
    """Phase B: تنفيذ ثغرة واحدة اخترتها انت على هدف واحد، تحليل، وتوصية بالخطوة الجاية."""
    if not request.cve_id:
        raise HTTPException(status_code=400, detail="cve_id is required.")
    try:
        exec_res = _agent.post(
            f"{KALI_AGENT_URL}/execute",
            json={"target": request.target, "cve_id": request.cve_id},
            timeout=EXECUTION_TIMEOUT
        )
        exec_res.raise_for_status()
        execution_result = exec_res.json()

        analysis_res = _agent.post(
            f"{KALI_AGENT_URL}/analyze_result",
            json={"execution_result": execution_result},
            timeout=120
        )
        analysis_res.raise_for_status()
        analysis = analysis_res.json()

        save_execution(
            request.session_id,
            request.target,
            request.cve_id,
            (request.exploit_info or {}).get("module") or f"catalog:{request.cve_id}",
            execution_result,
            analysis,
        )

        next_action = decide_next_action(analysis, request.ranked, request.current_index)

        return {
            "execution_result": execution_result,
            "analysis": analysis,
            "next_action": next_action,
        }
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Execution timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class ExploitCredsRequest(BaseModel):
    session_id: int
    target: str
    service: str = ""
    port: int | None = None
    username: str
    password: str = ""
    cve_id: str = ""
    ranked: list = []
    current_index: int = 0


@app.post("/exploit_creds", dependencies=[Depends(require_key)])
def exploit_creds(request: ExploitCredsRequest):
    """Run an authenticated exploit with brute-forced creds, then analyze + recommend next."""
    if not request.username:
        raise HTTPException(status_code=400, detail="username is required.")
    try:
        exec_res = _agent.post(
            f"{KALI_AGENT_URL}/exploit_with_creds",
            json={"target": request.target, "service": request.service, "port": request.port,
                  "username": request.username, "password": request.password, "cve_id": request.cve_id},
            timeout=EXECUTION_TIMEOUT
        )
        exec_res.raise_for_status()
        execution_result = exec_res.json()
        cve_id = execution_result.get("cve_id") or request.cve_id

        analysis_res = _agent.post(
            f"{KALI_AGENT_URL}/analyze_result",
            json={"execution_result": execution_result},
            timeout=120
        )
        analysis_res.raise_for_status()
        analysis = analysis_res.json()

        save_execution(
            request.session_id, request.target, cve_id,
            f"authed:{cve_id}", execution_result, analysis,
        )

        next_action = decide_next_action(analysis, request.ranked, request.current_index)
        return {"execution_result": execution_result, "analysis": analysis, "next_action": next_action}
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Execution timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class BruteforceRequest(BaseModel):
    target: str
    service: str
    port: int | None = None
    scan_session_id: int | None = None
    seeds: list | None = None


@app.post("/bruteforce", dependencies=[Depends(require_key)])
def bruteforce(request: BruteforceRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/bruteforce",
            json={"target": request.target, "service": request.service, "port": request.port, "seeds": request.seeds},
            timeout=200
        )
        response.raise_for_status()
        data = response.json()
        if request.scan_session_id is not None:
            creds = data.get("credentials") or []
            save_execution(
                request.scan_session_id, request.target,
                f"(brute force) {request.service}",
                f"brute-force/{request.service}",
                {"success": bool(data.get("success") and creds)},
                {"current_user": ", ".join(creds) if creds else None, "is_root": False},
            )
        return data
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Brute force timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class RecommendRequest(BaseModel):
    candidates: list


@app.post("/recommend")
def recommend(request: RecommendRequest):
    try:
        return choose_action(request.candidates)
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"AI recommend error: {e}")


    
@app.get("/sessions")
def list_sessions():
    return {"sessions": get_all_sessions()}


@app.get("/sessions/{session_id}/findings")
def session_findings(session_id: int):
    return {"findings": get_session_findings(session_id)}


@app.get("/sessions/{session_id}/executions")
def session_executions(session_id: int):
    return {"executions": get_session_executions(session_id)}


@app.get("/sessions/{session_id}/report", response_class=HTMLResponse)
def session_report(session_id: int, lang: str = "bi"):
    return generate_html_report(session_id, lang)


@app.get("/sessions/{session_id}/report.pdf")
def session_report_pdf(session_id: int, lang: str = "bi"):
    """One-click PDF download. Falls back with a clear message if the PDF
    engine isn't installed (the in-browser Print button still works)."""
    try:
        pdf_bytes = generate_pdf_report(session_id, lang)
    except RuntimeError as e:
        raise HTTPException(status_code=501, detail=str(e))
    filename = f"pentivo_report_{session_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/retest/{old_id}/{new_id}", response_class=HTMLResponse)
def retest_report(old_id: int, new_id: int):
    return generate_retest_html(old_id, new_id)


@app.get("/sessions/{session_id}/export")
def export_session(session_id: int):
    data = {
        "session_id": session_id,
        "findings": get_session_findings(session_id),
        "executions": get_session_executions(session_id),
    }
    headers = {"Content-Disposition": f'attachment; filename="pentivo_session_{session_id}.json"'}
    return JSONResponse(content=data, headers=headers)

@app.post("/kill", dependencies=[Depends(require_key)])
def kill():
    try:
        response = _agent.post(f"{KALI_AGENT_URL}/kill", timeout=30)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent error: {e}")


class PostExploitRequest(BaseModel):
    session_id: Union[int, str]
    target: str = ""
    scan_session_id: int | None = None


@app.post("/postexploit", dependencies=[Depends(require_key)])
def postexploit(request: PostExploitRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/postexploit",
            json={"session_id": request.session_id, "target": request.target},
            timeout=90,
        )
        response.raise_for_status()
        data = response.json()
        if request.scan_session_id is not None:
            save_execution(
                request.scan_session_id, request.target,
                "(post-exploit)",
                "post-exploitation",
                {"success": bool(data.get("success"))},
                {"current_user": "root" if data.get("is_root") else "user",
                 "is_root": bool(data.get("is_root"))},
            )
        return data
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Post-exploitation timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class LootRequest(BaseModel):
    session_id: Union[int, str]
    target: str = ""
    scan_session_id: int | None = None


@app.post("/loot", dependencies=[Depends(require_key)])
def loot(request: LootRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/loot",
            json={"session_id": request.session_id, "target": request.target},
            timeout=120,
        )
        response.raise_for_status()
        data = response.json()
        if request.scan_session_id is not None:
            save_execution(
                request.scan_session_id, request.target,
                "(loot)", "credential-gathering",
                {"success": bool(data.get("success"))},
                {"current_user": "-", "is_root": bool(data.get("has_hashes"))},
            )
        return data
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Credential gathering timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class PrivescSuggestRequest(BaseModel):
    session_id: Union[int, str]
    target: str = ""


@app.post("/privesc_suggest", dependencies=[Depends(require_key)])
def privesc_suggest(request: PrivescSuggestRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/privesc_suggest",
            json={"session_id": request.session_id, "target": request.target},
            timeout=120,
        )
        response.raise_for_status()
        return response.json()
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Privesc suggestion timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class PrivescRunRequest(BaseModel):
    session_id: Union[int, str]
    module: str
    target: str = ""
    scan_session_id: int | None = None


@app.post("/privesc_run", dependencies=[Depends(require_key)])
def privesc_run(request: PrivescRunRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/privesc_run",
            json={"session_id": request.session_id, "module": request.module, "target": request.target},
            timeout=EXECUTION_TIMEOUT,
        )
        response.raise_for_status()
        data = response.json()
        if request.scan_session_id is not None:
            save_execution(
                request.scan_session_id, request.target,
                "(privesc)", request.module,
                {"success": bool(data.get("success"))},
                {"current_user": "root" if data.get("is_root") else "user",
                 "is_root": bool(data.get("is_root"))},
            )
        return data
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Privesc execution timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class CredReuseRequest(BaseModel):
    session_id: int
    username: str
    password: str = ""
    hosts: list
    service: str
    port: int | None = None


@app.post("/cred_reuse", dependencies=[Depends(require_key)])
def cred_reuse(request: CredReuseRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/cred_reuse",
            json={"username": request.username, "password": request.password,
                  "hosts": request.hosts, "service": request.service, "port": request.port},
            timeout=220,
        )
        response.raise_for_status()
        data = response.json()
        hits = data.get("successful_hosts") or []
        if hits:
            save_execution(
                request.session_id, ", ".join(hits),
                "(cred-reuse)", f"reuse:{request.service}",
                {"success": True},
                {"current_user": request.username, "is_root": False},
            )
        return data
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Credential reuse timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class PivotRequest(BaseModel):
    session_id: Union[int, str]
    subnet: str
    scan_session_id: int | None = None


@app.post("/pivot", dependencies=[Depends(require_key)])
def pivot(request: PivotRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/pivot",
            json={"session_id": request.session_id, "subnet": request.subnet},
            timeout=280,
        )
        response.raise_for_status()
        data = response.json()
        if request.scan_session_id is not None and data.get("hosts_found"):
            save_execution(
                request.scan_session_id, request.subnet,
                "(pivot)", f"pivot:{request.subnet}",
                {"success": True},
                {"current_user": "-", "is_root": False},
            )
        return data
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Pivot scan timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class KerberoastRequest(BaseModel):
    session_id: int
    dc_ip: str
    domain: str
    username: str
    password: str = ""


@app.post("/kerberoast", dependencies=[Depends(require_key)])
def kerberoast_ep(request: KerberoastRequest):
    try:
        response = _agent.post(
            f"{KALI_AGENT_URL}/kerberoast",
            json={"dc_ip": request.dc_ip, "domain": request.domain,
                  "username": request.username, "password": request.password},
            timeout=220,
        )
        response.raise_for_status()
        data = response.json()
        if data.get("hashes_found"):
            save_execution(
                request.session_id, request.dc_ip,
                "(kerberoast)", f"kerberoast:{request.domain}",
                {"success": True},
                {"current_user": request.username, "is_root": False},
            )
        return data
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Cannot reach Kali agent. Is it running?")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Kerberoast timed out.")
    except requests.exceptions.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Kali agent returned an error: {e}")


class ScheduleRequest(BaseModel):
    target: str
    interval_hours: float = 24


@app.get("/schedules")
def schedules_list():
    return {"schedules": list_schedules()}


@app.post("/schedule", dependencies=[Depends(require_key)])
def schedule_add(request: ScheduleRequest):
    return add_schedule(request.target, request.interval_hours)


@app.delete("/schedule/{schedule_id}", dependencies=[Depends(require_key)])
def schedule_remove(schedule_id: int):
    return remove_schedule(schedule_id)


class AskRequest(BaseModel):
    question: str
    session_id: int | None = None

@app.post("/ask")
def ask(request: AskRequest):
    findings, executions = [], []
    if request.session_id is not None:
        try:
            findings = get_session_findings(request.session_id)
            executions = get_session_executions(request.session_id)
        except Exception:
            pass
    return {"answer": answer_question(request.question, findings, executions)}



@app.get("/engine")
def engine_get():
    return get_engine()

class EngineRequest(BaseModel):
    mode: str

@app.post("/engine", dependencies=[Depends(require_key)])
def engine_set(request: EngineRequest):
    return set_ai_mode(request.mode)