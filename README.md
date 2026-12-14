# firewall-config-reviewer

A self-hosted tool that reads a firewall configuration export (FortiGate first, OPNsense later) and flags risky rules: any-any rules, shadowed rules, unused objects, exposed management access. Each finding comes with evidence and a plain-language explanation from a local LLM (Ollama), so configs never leave your machine.

> Status: **v0.1 in progress** (FortiGate parser). Not ready for real use yet.

## Design rule
- **Python decides** what is risky (deterministic, testable).
- **The LLM explains** and ranks findings. It never decides alone.

## Repository layout
| Path | Contents |
|---|---|
| `samples/` | Fake test configs only (private and documentation IP ranges) |
| `private/` | Your real configs. Ignored by git, never committed |

## Roadmap
- [ ] v0.1 FortiGate parser: config text -> list of policies and objects
- [ ] v0.2 Risk checks (Python)
- [ ] v0.3 LLM explanations as JSON, with evidence
- [ ] v0.4 Robust LLM calls, model comparison
- [ ] v0.5 n8n workflow: upload a config, get a report
- [ ] v1.0 Secure exposure, prompt-injection defenses, docker-compose, demo

## Security
Never commit a real firewall configuration, even "sanitized". It maps a network's addressing, exposed services and weak points.
