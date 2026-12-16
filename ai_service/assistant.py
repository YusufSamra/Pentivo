"""
Pentivo — Ask assistant (advisory, read-only).

Answers questions about a session in plain language, GROUNDED in the real
findings + executions already stored for that session. It reuses the same LLM
(Ollama / Azure) and the same sanitizer as the decision engine.

SAFETY: this module only READS data and asks the model to explain it. It never
runs, triggers, or authorizes an exploit. Execution stays with the human in the
loop (the Exploit button + the fixed executor). Keep it that way.
"""

import json

# Reuse the decision engine's LLM call. In azure mode `_invoke` masks IPs /
# hostnames before the cloud call and un-masks the answer, so the data-masking
# story holds for Ask too.
from ai_service.decision_engine import _invoke


SYSTEM = (
    "You are Pentivo's security assistant for an AUTHORIZED penetration-testing lab.\n"
    "Rules you must follow:\n"
    "- Answer ONLY from the session data provided below. If something isn't in the "
    "data, say you don't have that information rather than guessing.\n"
    "- You are ADVISORY ONLY. You explain findings, summarize the session, and "
    "suggest next steps. You NEVER run, trigger, or authorize an exploit. Running an "
    "exploit is always the human operator's decision via the Exploit button.\n"
    "- Be concise and use plain language (short sentences). A beginner should "
    "understand you. Keep technical terms, but explain them simply when they appear.\n"
)


def _rows(items):
    """Coerce DB rows (sqlite3.Row or dict) to plain dicts."""
    out = []
    for x in items or []:
        try:
            out.append(dict(x))
        except Exception:
            if isinstance(x, dict):
                out.append(x)
    return out


def _compact(findings, executions):
    f = []
    rows = _rows(findings)
    rows.sort(key=lambda i: i.get("priority_score") or 0, reverse=True)
    for x in rows[:20]:
        f.append({
            "cve": x.get("cve_id"),
            "host": x.get("host"),
            "port": x.get("port"),
            "service": x.get("product") or x.get("service"),
            "version": x.get("version"),
            "severity": x.get("ai_severity") or x.get("severity"),
            "priority": x.get("priority_score"),
            "ready_to_exploit": bool(x.get("ready_to_execute")),
            "why": x.get("reasoning"),
        })
    e = []
    for x in _rows(executions)[:20]:
        e.append({
            "host": x.get("host"),
            "cve": x.get("cve_id"),
            "module": x.get("module"),
            "result": str(x.get("analysis") or x.get("execution_result") or "")[:200],
        })
    return f, e


def answer_question(question, findings, executions):
    f, e = _compact(findings, executions)
    if not f and not e:
        data = "No findings yet — recon has not been run for this session."
    else:
        data = (
            "FINDINGS (ranked, highest priority first):\n"
            + json.dumps(f, ensure_ascii=False, indent=1)
            + "\n\nEXECUTIONS so far:\n"
            + json.dumps(e, ensure_ascii=False, indent=1)
        )

    prompt = (
        SYSTEM
        + "\n\nSESSION DATA:\n"
        + data
        + "\n\nOPERATOR QUESTION: "
        + str(question)
        + "\n\nAnswer (advisory only — do not instruct to run anything automatically):"
    )

    try:
        out = _invoke(prompt)
    except Exception as ex:  # never 500 the dashboard over a chat message
        return "I couldn't reach the AI engine right now: " + str(ex)

    text = out if isinstance(out, str) else getattr(out, "content", str(out))
    return (text or "").strip() or "I don't have an answer for that from this session's data."