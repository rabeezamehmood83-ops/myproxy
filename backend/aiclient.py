"""
BYO-AI copilot — LLM assistance that ships your data to YOUR model, nobody
else's. Burp AI sends traffic context to PortSwigger and bills per credit;
here you point myproxy at any OpenAI-compatible endpoint:

  * a local Ollama:            http://127.0.0.1:11434/v1   (model llama3.2)
  * a local llama.cpp server:  http://127.0.0.1:8080/v1
  * any hosted OpenAI-compatible gateway you trust

Configure (Rules ▸ AI copilot or the settings API):
  ai_base_url — e.g. http://127.0.0.1:11434/v1
  ai_api_key  — "ollama" or a token (optional for local servers)
  ai_model    — e.g. llama3.2

Nothing is configured by default, nothing leaves the machine, and the three
buttons (explain, payloads, summarize) fail with a clear, actionable error
instead of pretending.
"""
import json

import httpx

from . import db

K_BASE = "ai_base_url"
K_KEY = "ai_api_key"
K_MODEL = "ai_model"


class AIError(Exception):
    pass


def config() -> dict:
    return {"base_url": db.get_setting(K_BASE, ""),
            "api_key": db.get_setting(K_KEY, ""),
            "model": db.get_setting(K_MODEL, ""),
            "configured": bool(db.get_setting(K_BASE, "") and db.get_setting(K_MODEL, ""))}


def set_config(base_url: str, api_key: str, model: str) -> dict:
    db.set_setting(K_BASE, base_url.strip().rstrip("/"))
    db.set_setting(K_KEY, api_key.strip())
    db.set_setting(K_MODEL, model.strip())
    return config()


async def chat(messages: list, timeout: float = 90.0) -> str:
    """POST /chat/completions to the configured endpoint. Raises AIError with
    a message meant for the UI toast, not a stack trace."""
    cfg = config()
    if not cfg["configured"]:
        raise AIError("AI is not configured — set the endpoint + model in "
                      "Rules ▸ AI copilot (works with a local Ollama, data "
                      "never leaves your machine)")
    url = f"{cfg['base_url']}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if cfg["api_key"]:
        headers["Authorization"] = f"Bearer {cfg['api_key']}"
    payload = {"model": cfg["model"], "messages": messages, "stream": False}
    try:
        async with httpx.AsyncClient(timeout=timeout) as c:
            r = await c.post(url, json=payload, headers=headers)
    except httpx.HTTPError as e:
        raise AIError(f"cannot reach the AI endpoint: {e}") from e
    if r.status_code != 200:
        raise AIError(f"AI endpoint returned {r.status_code}: {r.text[:200]}")
    try:
        return r.json()["choices"][0]["message"]["content"]
    except (KeyError, IndexError, ValueError) as e:
        raise AIError(f"unexpected AI response shape: {e}") from e


# ----------------------------------------------------------------- prompts
async def explain_request(req_head: str, req_body: str, resp_head: str,
                          resp_body: str) -> str:
    """Plain-language security read of one request/response pair."""
    sys = ("You are a web-security analyst. Explain the request/response to a "
           "junior tester: what it does, what is interesting from a security "
           "perspective, and ONE concrete next test. Be concise, use bullets, "
           "no preamble, max ~200 words. Never invent evidence you were not given.")
    user = (f"REQUEST:\n{req_head}\n\n{req_body[:6000]}\n\n"
            f"RESPONSE:\n{resp_head}\n\n{resp_body[:6000]}")
    return await chat([{"role": "system", "content": sys},
                       {"role": "user", "content": user}])


async def suggest_payloads(req_head: str, req_body: str) -> str:
    """Concrete, non-destructive payloads for the request's injection points."""
    sys = ("You are a web-security tester. Suggest 6-10 NON-DESTRUCTIVE test "
           "values (markers, quotes, template expressions, path sequences — "
           "never DROP/DELETE/shutdown/rm payloads) tailored to THIS request. "
           "For each: the exact value in backticks on its own line prefixed "
           "with '- ', then a 5-word reason. No preamble.")
    user = f"REQUEST:\n{req_head}\n\n{req_body[:4000]}"
    return await chat([{"role": "system", "content": sys},
                       {"role": "user", "content": user}])


async def summarize_issues(issues: list) -> str:
    """Executive summary of the current findings list."""
    sys = ("You are a pentest report writer. Given a findings list (severity, "
           "title, host, detail), produce: (1) a 3-sentence executive summary, "
           "(2) the top 3 priorities with why, (3) one pattern you noticed "
           "across findings. Concise, no preamble, markdown bullets.")
    compact = [{"severity": i.get("severity"), "title": i.get("title"),
                "host": i.get("host"), "detail": (i.get("detail") or "")[:300]}
               for i in issues[:200]]
    return await chat([{"role": "system", "content": sys},
                       {"role": "user",
                        "content": json.dumps(compact, indent=1)}])
