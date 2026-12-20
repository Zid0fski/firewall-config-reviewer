#!/usr/bin/env python3
# api.py - v0.4: a small web API around the tool, so n8n (or anything) can send a config over HTTP.
# Run inside Docker (see Dockerfile). Endpoints:
#   GET  /health                -> {"status": "ok"}  (is the API up?)
#   POST /review?explain=true   -> upload a config file, get the JSON report back

from fastapi import FastAPI, File, HTTPException, UploadFile   # web framework, file uploads, errors
from fortigate_parser import parse_fortigate                    # v0.1: text -> Python data
from checks import run_all_checks                               # v0.2: data -> findings + fixes
from explain import explain_findings                            # v0.3: LLM explanations

app = FastAPI(title="Firewall config reviewer")                 # the web application
MAX_BYTES = 5_000_000                                           # refuse uploads over 5 MB (protects memory)


@app.get("/health")
def health():
    """Quick check that the API is running."""
    return {"status": "ok"}


@app.post("/review")
async def review(file: UploadFile = File(...), explain: bool = True):
    """Upload a FortiGate config export; returns a summary and all findings (with LLM explanations if explain=true)."""
    data = await file.read(MAX_BYTES + 1)                       # read at most 5 MB + 1 byte
    if len(data) > MAX_BYTES:                                   # too big: refuse instead of running out of memory
        raise HTTPException(status_code=413, detail="File too large (max 5 MB)")
    conf = parse_fortigate(data.decode("utf-8", errors="replace"))   # same parser as the CLI
    findings = run_all_checks(conf)                             # Python decides what's risky
    if explain:
        try:
            findings = explain_findings(findings)               # the LLM explains (takes ~2-3 min for 41 findings)
        except RuntimeError as err:                             # Ollama unreachable
            raise HTTPException(status_code=503, detail=str(err))   # 503 = "service unavailable", the API keeps running
    summary = {}
    for f in findings:                                          # count findings per severity
        summary[f["severity"]] = summary.get(f["severity"], 0) + 1
    return {"file": file.filename, "total": len(findings), "summary": summary, "findings": findings}
