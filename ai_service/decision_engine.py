import os
import re
import json
from dotenv import load_dotenv
from langchain_ollama import OllamaLLM

load_dotenv()

from backend.config import (
    OLLAMA_URL, OLLAMA_MODEL,
    AI_MODE, AZURE_ENDPOINT, AZURE_API_KEY, AZURE_DEPLOYMENT, AZURE_API_VERSION,
)
from ai_service.sanitizer import DataSanitizer


# Active engine can be switched at runtime (from the dashboard) without restarting.
# Starts from the .env AI_MODE and can be flipped with set_ai_mode().
_active_mode = AI_MODE


def _build_llm():
    """Pick the AI backend from the ACTIVE mode:
    - "local"  -> Ollama on your own machine
    - "azure"  -> Azure OpenAI via the v1 endpoint (no api-version needed)

    The v1 endpoint ( {endpoint}/openai/v1 ) uses the OpenAI-compatible client, so
    the 'API version not supported' class of error can't happen. AZURE_ENDPOINT
    must be the resource host only, e.g. https://<name>.services.ai.azure.com/
    (NOT the Foundry project URL with /api/projects/...). AZURE_DEPLOYMENT is the
    deployment name of the model (swap it to use a stronger model)."""
    if _active_mode == "azure":
        from langchain_openai import ChatOpenAI  # imported only when used
        base = AZURE_ENDPOINT.rstrip("/")
        if not base.endswith("/openai/v1"):
            base = base + "/openai/v1"
        return ChatOpenAI(
            base_url=base,
            api_key=AZURE_API_KEY,
            model=AZURE_DEPLOYMENT,
            temperature=0.1,
            timeout=90,
        )
    return OllamaLLM(
        model=OLLAMA_MODEL,
        base_url=OLLAMA_URL,
        format="json",
        temperature=0.1,
        client_kwargs={"timeout": 90},
    )


llm = _build_llm()


def get_engine() -> dict:
    """What the dashboard shows: the active engine + its model."""
    if _active_mode == "azure":
        return {"mode": "azure", "model": AZURE_DEPLOYMENT, "label": f"Azure · {AZURE_DEPLOYMENT}"}
    return {"mode": "local", "model": OLLAMA_MODEL, "label": f"Local · {OLLAMA_MODEL}"}


def set_ai_mode(mode: str) -> dict:
    """Switch the engine (local <-> azure) at runtime and rebuild the LLM.
    Reverts cleanly if the new engine can't be built."""
    global _active_mode, llm
    mode = (mode or "").strip().lower()
    if mode not in ("local", "azure"):
        return {"ok": False, "error": "mode must be 'local' or 'azure'"}
    previous = _active_mode
    _active_mode = mode
    try:
        llm = _build_llm()
    except Exception as e:
        _active_mode = previous
        llm = _build_llm()
        return {"ok": False, "error": str(e)}
    return {"ok": True, **get_engine()}


def _invoke(prompt: str) -> str:
    """Call the active LLM and always return a plain string.
    In azure mode the prompt is sanitized on the way out and the answer is restored,
    so real target IPs / hostnames / secrets never leave this machine."""
    if _active_mode == "azure":
        san = DataSanitizer()
        out = llm.invoke(san.mask(prompt))
        text = getattr(out, "content", out)       # ChatOpenAI returns a message object
        if not isinstance(text, str):
            text = str(text)
        return san.unmask(text)
    out = llm.invoke(prompt)
    return out if isinstance(out, str) else getattr(out, "content", str(out))


def _coerce_json(raw):
    """Parse a JSON object from the model output, tolerating ```json fences or stray text
    (cloud models sometimes wrap their JSON; local Ollama with format=json won't)."""
    if not isinstance(raw, str):
        raise ValueError("non-string LLM output")
    s = raw.strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z]*\n?", "", s).rstrip("`").strip()
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", s, re.DOTALL)
        if m:
            return json.loads(m.group(0))
        raise


def build_vulnerability_prompt(context: dict) -> str:
    return f"""You are a cybersecurity risk analysis engine inside an automated penetration testing system.

You will be given ONE discovered vulnerability. Analyze it and respond with ONLY a JSON object, no explanation outside the JSON, using exactly this schema:

{{
  "ai_severity": one of ["Critical", "High", "Medium", "Low"],
  "exploitability_estimate": one of ["Easy", "Moderate", "Hard"],
  "confidence": a number between 0 and 1 indicating how confident you are in this assessment,
  "reasoning": a short explanation, maximum 2 sentences
}}

Vulnerability details:
- Host: {context.get('host')}
- Port / Protocol: {context.get('port')}/{context.get('protocol')}
- Service: {context.get('service')}
- Product: {context.get('product')}
- Version: {context.get('version')}
- CVE ID: {context.get('cve_id')}
- CVSS Score: {context.get('cvss_score')}
- Official NVD Severity: {context.get('severity')}
- CVE Description: {(context.get('description') or '')[:300]}

Respond with the JSON object only."""


def _normalize_label(value, allowed):
    if not isinstance(value, str):
        return None
    value_clean = value.strip().lower()
    for option in allowed:
        if option.lower() == value_clean:
            return option
    return None


_assessment_cache = {}

def assess_vulnerability(context: dict) -> dict:
    cve_id = context.get("cve_id")

    if cve_id and cve_id in _assessment_cache:
        return {**context, **_assessment_cache[cve_id], "cached": True}

    prompt = build_vulnerability_prompt(context)

    try:
        raw = _invoke(prompt)
    except Exception as e:
        return {**context, "error": f"AI call failed: {e}"}

    try:
        ai_result = _coerce_json(raw)
    except (ValueError, json.JSONDecodeError):
        return {**context, "error": "Failed to parse AI response as JSON", "raw_response": raw}

    ai_result["ai_severity"] = _normalize_label(
        ai_result.get("ai_severity"), ["Critical", "High", "Medium", "Low"]
    )
    ai_result["exploitability_estimate"] = _normalize_label(
        ai_result.get("exploitability_estimate"), ["Easy", "Moderate", "Hard"]
    )

    if cve_id and ai_result.get("ai_severity") and ai_result.get("exploitability_estimate"):
        _assessment_cache[cve_id] = {
            "ai_severity": ai_result["ai_severity"],
            "exploitability_estimate": ai_result["exploitability_estimate"],
            "reasoning": ai_result.get("reasoning"),
            "confidence": ai_result.get("confidence"),
        }

    return {**context, **ai_result}


def assess_all(enriched_results: list, limit: int = None) -> list:
    assessments = []

    for host_entry in enriched_results:
        host = host_entry.get("host")
        for svc in host_entry.get("services", []):
            for cve in svc.get("cves", []):
                if not cve.get("cve_id"):
                    continue

                context = {
                    "host": host,
                    "port": svc.get("port"),
                    "protocol": svc.get("protocol"),
                    "service": svc.get("service"),
                    "product": svc.get("product"),
                    "version": svc.get("version"),
                    "cve_id": cve.get("cve_id"),
                    "cvss_score": cve.get("cvss_score"),
                    "severity": cve.get("severity"),
                    "description": cve.get("description"),
                }

                result = assess_vulnerability(context)
                assessments.append(result)

                if limit and len(assessments) >= limit:
                    return assessments

    return assessments


def choose_action(candidates: list) -> dict:
    """الـ AI يختار ثغرة واحدة من المرشحين الجاهزين للتنفيذ، والكود يفرض إن اختياره صالح."""
    if not candidates:
        return {"chosen_cve": None, "reason": "No executable candidates."}

    brief = [
        {
            "cve_id": c.get("cve_id"),
            "service": c.get("service"),
            "product": c.get("product"),
            "cvss_score": c.get("cvss_score"),
            "ai_severity": c.get("ai_severity"),
            "exploitability_estimate": c.get("exploitability_estimate"),
        }
        for c in candidates
    ]

    prompt = f"""You are the decision engine of an AUTHORIZED penetration-testing lab.
Below is a list of vulnerabilities that are ALL already validated as executable on one target host.
Pick EXACTLY ONE to attack first — the best balance of impact and reliability.
Reply with ONLY a JSON object, exactly this schema:
{{"chosen_cve": "<one cve_id from the list>", "reason": "<one short sentence>"}}

Candidates:
{json.dumps(brief, indent=2)}

Respond with the JSON object only."""

    valid_ids = {c.get("cve_id") for c in candidates}
    chosen, reason = None, ""

    try:
        raw = _invoke(prompt)
        result = _coerce_json(raw)
        chosen = result.get("chosen_cve")
        reason = result.get("reason", "")
    except Exception:
        pass

    if chosen not in valid_ids:
        chosen = candidates[0].get("cve_id")   # المرشحين جايين مرتّبين بالأولوية
        reason = reason or "Fallback: highest-priority executable vulnerability."

    return {"chosen_cve": chosen, "reason": reason}