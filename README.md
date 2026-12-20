# firewall-config-reviewer

A self-hosted tool that reviews a **FortiGate firewall configuration export** and reports risky rules, each with evidence, a safe fix and a plain-language explanation from a **local LLM**. Upload a config in a web form and get the summary on Telegram. The config never leaves your machine.

![Telegram report](docs/telegram-report.png)

## The problem
Firewall configs pile up mess over the years: "temporary" allow-all rules nobody removed, admin access left open on the internet-facing interface, cleartext protocols, rules for partners whose contracts ended, rules that can never match. Reviewing hundreds of rules by hand is slow and error-prone. This tool does the first pass automatically.

## How it works
```
 n8n web form (upload .conf)
        │
        ▼
 n8n workflow ──HTTP POST──► reviewer API (FastAPI, Docker)
                                  │
                                  ├─ 1. parser   : config text  -> Python data      (fortigate_parser.py)
                                  ├─ 2. checks   : data -> findings + safe fixes     (checks.py, deterministic, unit-tested)
                                  └─ 3. explain  : each finding -> "why it's risky"  (explain.py -> Ollama, local LLM)
        ▲                         │
        └──── JSON report ────────┘
        │
        ▼
 Telegram message: totals per severity + critical findings
```

The n8n workflow: form trigger → HTTP request to the API → Telegram message.

![n8n workflow](docs/n8n-workflow.png)

### What it detects (Python, not the LLM)
| Check | Example | Severity |
|---|---|---|
| `any_any` | source `all` and destination `all` | critical with service ALL, else high |
| `exposed_management` | admin access (http/https/ssh/telnet/snmp) on an internet-facing interface, or rules from internet/guest into the management network | critical |
| `all_services` | service `ALL` on an allow rule | high |
| `untrusted_to_trusted` | internet/guest/DMZ into a more trusted zone, or anything into management | high / medium |
| `insecure_service` | Telnet, FTP, SNMP, detected **by port**, whatever the service is named | high / medium |
| `logging_disabled` | `set logtraffic disable` on an allow rule | medium |
| `shadowed` | a rule fully covered by an active rule above it (can never match) | medium |
| `unused_object` | addresses, groups, services never referenced | low |
| `disabled_policy` | rules switched off (clutter) | info |

On the included sample (`samples/fortigate-lab.conf`, fake data): **51 findings** (critical 3, high 11, medium 27, low 5, info 5).

## Design choices
- **Python decides, the LLM only explains.** Findings, severities and fixes come from deterministic, unit-tested code. A small local model was measured inventing FortiGate settings (`logtraffic enable`, which doesn't exist) and suggesting dangerous fixes (`service ALL`), so fixes are fixed Python templates and the LLM writes only the explanation.
- **Findings, not the raw config, go to the LLM**, one at a time: small inputs (no context-window truncation), and every explanation sits next to the evidence it is about.
- **JSON in three layers:** the prompt asks for JSON, Ollama enforces a JSON schema, Python validates the answer (retry once, then an error marker; one bad answer never breaks the report).
- **FortiGate defaults are handled explicitly:** exports omit settings at their default value (e.g. no `set status` line = enabled). Treating a missing line as "off" would cause silent false negatives; tests cover this.
- **Local LLM (Ollama).** A firewall config is a map of a network: it should not be sent to a cloud API.

## Security
- All ports are published on `127.0.0.1` only: the API, the n8n editor and the form are reachable from this machine only. Ollama also stays bound to `127.0.0.1`; containers reach it through `host.docker.internal`.
- No secrets in the repo: the Telegram bot token lives only in n8n's encrypted credentials (`n8n/workflow.json` contains a reference, not the token). `.gitignore` excludes `.env`, keys and `private/` (where real configs go).
- The API container runs as a non-root user, copies only the code it needs, and `.dockerignore` keeps `private/` and `.git/` out of the build.
- Uploads are capped at 5 MB. If Ollama is down, the API answers `503` instead of crashing.
- **Prompt injection:** policy and object names are attacker-controlled text that reaches the LLM. The model is told to treat findings as data, has no tools, and its answer is stored in a separate field: an injection can at worst mislead the explanation text, never change a finding, severity or fix. Rule comments are never sent to the LLM.
- Dependencies are pinned (Python packages, n8n `3.6.8`).

## Setup
**Requirements:** Docker Desktop, [Ollama](https://ollama.com) running on the host with `llama3.1:8b`.
```bash
ollama pull llama3.1:8b                 # the local model (≈5 GB)
git clone https://github.com/Zid0fski/firewall-config-reviewer.git
cd firewall-config-reviewer
docker compose up -d --build            # starts the API (port 8000) and n8n (port 5678), both on 127.0.0.1
```
Then in n8n (`http://localhost:5678`):
1. Create the owner account.
2. Import `n8n/workflow.json` (workflow menu → Import JSON).
3. Create a Telegram bot with @BotFather, add its token as a **Telegram** credential in the Telegram node, and set your chat ID.
4. Publish the workflow and open the form's Production URL.

### Without n8n
```bash
python checks.py samples/fortigate-lab.conf            # findings + fixes, no LLM
python checks.py samples/fortigate-lab.conf --json     # same, as JSON
python explain.py samples/fortigate-lab.conf           # full report with LLM explanations (~2-3 min)
curl -F "file=@samples/fortigate-lab.conf" "http://127.0.0.1:8000/review?explain=false"   # through the API
```

## Tests
```bash
python -m pytest        # 11 tests: defaults, rule order, membership vs equality, ports vs names, safe fixes...
```

## Known limits
- FortiGate only (OPNsense planned). Zones and their trust levels are set by hand in `ZONE_TRUST` (and repeated in the LLM prompt).
- Shadowing compares object **names**, not subnets: it can miss some shadowed rules, but never invents one.
- No check reads rule comments (e.g. a comment saying a partner contract ended).
- LLM output is validated for **shape**, not truth: the explanation is always shown next to Python's finding and evidence.
- No authentication on the API or the form: safe only because they are bound to localhost. Add authentication before exposing them anywhere.

## Repository layout
| Path | Contents |
|---|---|
| `fortigate_parser.py` | FortiGate config text -> nested Python dictionaries |
| `checks.py` | the 9 deterministic checks and fix templates |
| `explain.py` | LLM explanations through Ollama (CLI + reusable function) |
| `api.py` | FastAPI wrapper (`GET /health`, `POST /review`) |
| `Dockerfile`, `docker-compose.yml` | API container + n8n |
| `n8n/workflow.json` | the n8n workflow (form -> API -> Telegram) |
| `tests/` | pytest unit tests |
| `samples/` | fake test configs only |
| `private/` | your real configs (ignored by git) |
