# Site Security Agent: project plan

**Goal:** a local tool that scans websites you own, uses a small local LLM to triage the results, and writes a report you can act on.

**Research question:** can a fine-tuned small model triage scanner findings better than simple rules and a well-prompted `qwen3:4b`?

**Not in scope:** exploiting findings, scanning sites you don't own, or letting the model run shell commands.

## How it works

```
target -> scope check -> scanners -> normalise + dedupe -> LLM triage -> evidence check -> report
                            ^                                  |
                            +---- follow-up checks (max 2) ----+
```

| Part | What it does | Uses the LLM? |
|---|---|---|
| Scope check | Rejects any host not in `targets.yaml`, including after redirects | No |
| Scanners | Run in Docker with fixed arguments, rate limits and timeouts | No |
| Normaliser | Converts every scanner's output to one `Finding` format and merges duplicates | No |
| Triage | Returns a verdict, severity, reason and fix as validated JSON | Yes |
| Follow-up | Picks extra checks from a fixed list, at most two rounds | Yes |
| Evidence check | Rejects any claim that doesn't cite real scanner evidence | No |
| Report | Markdown and HTML, with changes since the last scan | Wording only |

### Finding and verdict

```json
{"id": "f-012", "tool": "zap", "rule": "10038", "url": "https://...", "evidence": "CSP header not set", "tool_severity": "medium"}
{"finding_id": "f-012", "verdict": "real", "severity": "low", "reason": "...", "fix": "...", "evidence_ids": ["f-012"]}
```

`verdict` is `real`, `false_positive` or `needs_review`. Findings marked false positive stay in the report in a collapsed section, so a model mistake can't silently hide a problem.

## Safety rules, enforced in code

1. Every target has a mode: `passive` (default) or `active`. Active is allowed only for local lab containers.
2. Your live site is always `passive`, with a low request rate. Check the hosting provider's current testing policy before the first scan.
3. The model chooses a check by name. It can't supply shell commands, flags or new hosts.
4. Page content and scanner output are treated as untrusted text. Tests include pages that try to give the model instructions.
5. Scan results stay on the laptop and are excluded from git.
6. Vulnerable lab apps bind to `127.0.0.1` only.

## What you already have

This is a standalone project. It borrows ideas from the two projects below but imports nothing from them.

| Need | Reuse |
|---|---|
| Agent graph, validated tools, retries | `langgraph-vehicle-safety-agent/safetyagent/agent.py`, `tools.py` |
| Grounding check, Ollama client | `safetyagent/grounding.py`, `llm.py` |
| LoRA training, JSON constraint | `llm-lora-complaint-extraction/extractlab/lora.py`, `schema.py` |
| Metrics, reference labels | `extractlab/metrics.py`, `reference.py` |

**Machine:** RTX 4050 (6 GB VRAM), 16 GB RAM, Python 3.13, Ollama with `qwen3:4b`, Docker Desktop (installed, currently stopped). The scanners are not installed; they will run as Docker images.

Memory is the main limit, so scanning and model inference run one after the other, never together.

## Phases

### 1. Passive scanner, no LLM (built 17 December 2026)
- Scope check, `Finding` format and SQLite storage
- Header, cookie, DNS and TLS checks, then the ZAP baseline scan and a passive subset of Nuclei templates
- Plain report for chetansaiyarlagadda.com

**Done when:** one command produces a report, out-of-scope hosts and redirects are blocked by tests, and a second scan shows what changed.

### 2. Agent (built)
- Triage with `qwen3:4b`, follow-up checks, evidence check, HTML report
- Prompt-injection tests

**Done when:** every verdict is valid JSON with real evidence, and no injection test triggers an unlisted action.

### 3. Lab and labelled dataset (built: 521 rows, 176 reviewed test rows)
- Local vulnerable apps (Juice Shop, DVWA, WebGoat or similar), plus hardened and ordinary sites you run locally
- Active scans of the lab, with labels from known vulnerabilities and manual checks
- **Split by app, not by finding**, so near-identical findings can't leak into the test set

**Done when:** at least 150 hand-checked test findings come from apps never used in training, including a useful share of false positives.

**Decision point:** count *unique* findings here. Scanners repeat themselves, so thousands of rows may contain only a few hundred distinct cases. If variety is too low, add more apps before training.

### 4. Baselines and fine-tuning (done: rules 0.90, LoRA 0.84, prompting 0.70; see README)
Compare on the same held-out apps:

1. The scanner's own severity, with everything treated as real
2. Simple rules
3. TF-IDF classifier
4. `qwen3:4b`, zero-shot and few-shot
5. LoRA on a 0.5B model
6. LoRA or QLoRA on a 1.5B-1.7B model

**Main measures:** recall on real findings (missing one is the worst error), false positives removed, severity F1, valid JSON and seconds per finding. Report confidence intervals and paired tests.

**Done when:** the results table is complete, whichever system wins.

### 5. Ship (done, except: weekly scan and source-code scanners)
- Agent uses the winning triage system
- README, tests, CI and a demo on a lab app; no live-site findings published
- Optional: weekly scheduled scan, plus Semgrep, Trivy and Gitleaks for source code

## Main risks

| Risk | Response |
|---|---|
| Fine-tuning doesn't beat prompting | Likely enough to plan for. In the complaint project, the 0.5B LoRA matched `qwen3:4b` on the original labels but lost on the narrative-based reference labels (0.85 vs 0.92). An honest negative result still works, and a smaller, faster model may be worth keeping |
| Lab apps don't resemble real sites | Include ordinary and hardened sites, and report results per app |
| Model hides a real problem | Nothing is deleted; uncertain cases become `needs_review` |
| Portfolio site yields few findings | Expected for a static site; the lab provides the evaluation |

## Decisions to confirm

1. **Scope:** websites only at first; source-code scanning waits until phase 5.
2. **Interface:** command line plus HTML report; no web dashboard at first.
3. **Stack:** Python, LangGraph, Ollama and Docker, matching your existing projects.
