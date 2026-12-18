<!-- header:start -->
<div align="center">

<img src=".github/assets/banner.png" alt="Hand-written rules beat the fine-tuned model A local web security scanner, plus seven ways to triage its findings, tested on 6 unseen lab apps." width="100%">

<br>

[![CI](https://github.com/ChetanYarlagadda/site-security-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/ChetanYarlagadda/site-security-agent/actions/workflows/ci.yml)
![model: Qwen2.5 + LoRA](https://img.shields.io/badge/model-Qwen2.5_%2B_LoRA-1b1b1f?style=flat-square)
![scanners: OWASP ZAP + Nuclei](https://img.shields.io/badge/scanners-OWASP_ZAP_%2B_Nuclei-1b1b1f?style=flat-square)
![UI: local web app](https://img.shields.io/badge/UI-local_web_app-1b1b1f?style=flat-square)
![data: 16 lab apps](https://img.shields.io/badge/data-16_lab_apps-1b1b1f?style=flat-square)

**[Results](#results)** · **[Limits](#limits-of-this-evaluation)** · **[The web UI](#the-web-ui)** · **[Run it](#run-it)**

</div>
<!-- header:end -->

## What this is

Security scanners report long lists of findings, and most are harmless noise. This project builds a scanner that runs on your own computer, with a web page for the results, and tests seven ways to sort real problems from noise.

On 176 findings from apps none of the systems had seen, **fine-tuning a small language model beat prompting a larger one**, but **hand-written rules still scored highest** (0.90 against 0.84). The tool therefore uses the rules by default.

**Can a fine-tuned small model triage web scanner findings better than
hand-written rules or a prompted local LLM?** This project builds a local
security scanner with a web UI, creates a labelled dataset from 16 lab apps,
and compares seven triage systems on findings from apps none of them saw.

**Short answer: no, not yet.** Fine-tuning beat prompting by a wide margin but
did not beat the rules that labelled its training data. The tool therefore
uses the rules by default.

**Only scan sites you own or have written permission to test.**

![Comparison of seven triage systems in the web UI](docs/results.png)

## Results

176 findings from 6 held-out apps (75 real, 101 harmless). Everything runs on
a laptop with an RTX 4050 (6 GB).

| System | Real kept | Noise removed | Balanced (95% range) | Severity F1 | Real missed | Seconds each |
|---|---|---|---|---|---|---|
| Scanner output as is | 100% | 0% | 0.50 | 0.61 | 0 | 0 |
| **Hand-written rules** | 96% | 83% | **0.90** (0.85-0.94) | 0.93 | 3 | 0 |
| TF-IDF + logistic regression | 83% | 81% | 0.82 (0.76-0.87) | 0.76 | 13 | 0.08 |
| qwen3:4b, prompt only | 57% | 73% | 0.65 (0.58-0.72) | 0.41 | 32 | 3.45 |
| qwen3:4b, prompt + 6 examples | 72% | 68% | 0.70 (0.63-0.77) | 0.33 | 21 | 1.65 |
| Qwen2.5-0.5B + LoRA | 83% | 84% | 0.83 (0.77-0.89) | 0.69 | 13 | 0.67 |
| Qwen2.5-1.5B + LoRA | 95% | 74% | 0.84 (0.79-0.89) | 0.75 | 4 | 0.47 |

*Real kept*: real problems not dismissed. *Noise removed*: harmless findings
dismissed. *Balanced*: their average; dismissing nothing scores 0.50.

1. **Fine-tuning beats prompting.** The 1.5B LoRA model scores 0.84 against
   0.70 for qwen3:4b with six examples: +0.14 (+0.06 to +0.22). With the prompt
   alone, qwen3:4b scores 0.65 and dismisses 32 real findings, among them a
   verified SQL injection. Examples helped by +0.05 (-0.03 to +0.13), which
   this test cannot distinguish from no effect.
2. **Fine-tuning does not beat its teacher.** Training labels came from the
   rules. The 1.5B model agrees with the rules on 162 of 176 test rows and is
   right on only 2 of the 20 rows where review overruled them. Paired
   difference to the rules: -0.05 (-0.09 to -0.01).
3. **A word-counting classifier is nearly as good as the fine-tuned models.**
   1.5B LoRA minus TF-IDF: +0.03 (-0.02 to +0.07), not distinguishable here.
4. **The rules are not as good as 0.90 suggests.** They are wrong on all 20
   review-changed rows by definition, and the reviewer also wrote the rules,
   so the two are not independent.

## Limits of this evaluation

- **One reviewer, and it was an AI.** Test labels were reviewed by Claude, the
  assistant that built the project, in a single pass. No human has checked
  them. The web UI's Data page lets you override any label.
- **Small test set.** 176 rows from 6 apps; ranges are wide. 13 of the 20
  review-changed rows come from one app (Ghost).
- **Unauthenticated scans.** Apps behind a login show only their login pages.
- **Two labels were not verified** (Gitea's CSRF findings) and keep the rule label.
- **Lab apps are not real sites.** Results per app vary a lot; see the Results page.

## The web UI

A scan of the practice site, triaged by the rules. Each finding shows the
reason, the measured facts it relied on, and the evidence from each tool.

![A scan result with one finding expanded](docs/scan.png)

The dataset page lists every lab app and lets you review and override labels.

![The dataset page](docs/data.png)

## Run it

```powershell
uv venv .venv
uv pip install -r requirements.txt
.venv\Scripts\python -m sitesec ui                    # web UI at http://127.0.0.1:8470
.venv\Scripts\python lab\practice_site.py             # a weak local site to practise on
.venv\Scripts\python -m sitesec scan lab --triage rules
.venv\Scripts\python -m pytest -q
```

Full scans need Docker Desktop running. To reproduce the experiment (needs an
NVIDIA GPU, Ollama with `qwen3:4b`, and `requirements-train.txt`):

```powershell
.venv\Scripts\python scripts\build_dataset.py         # scan 16 lab apps, about an hour
.venv\Scripts\python scripts\prepare_dataset.py       # label train and test rows
.venv\Scripts\python scripts\train_lora.py Qwen/Qwen2.5-0.5B-Instruct models/lora-0.5b
.venv\Scripts\python scripts\train_lora.py Qwen/Qwen2.5-1.5B-Instruct models/lora-1.5b 1
.venv\Scripts\python scripts\run_experiments.py
```

Do not run training while Docker Desktop is running on a 16 GB machine: the
two together exhaust memory.

## How it fits together

```
targets.yaml -> scope guard -> checks + scanners -> one Finding format -> merge
             -> triage (rules, LoRA model or prompted model) -> code-level limits -> SQLite -> web UI
```

| File | Job |
|---|---|
| `targets.yaml` | The only sites the tool will contact |
| `sitesec/scope.py`, `http.py` | Refuse out-of-scope URLs and redirects; limit speed |
| `sitesec/checks/`, `scanners/` | Our own checks, plus OWASP ZAP and Nuclei in Docker |
| `sitesec/triage.py`, `followups.py` | The agent loop, its fact-gathering checks and its limits |
| `sitesec/rulebook.py` | The labelling rules, also the default triage system |
| `sitesec/web.py` | The local web UI |
| `sitesec/lab.py`, `dataset.py` | Lab apps and dataset rows |
| `sitesec/evaluate.py`, `ftmodel.py` | Scoring, and the fine-tuned model wrapper |
| `dataset/` | Rows, labels and the test review |
| `LEARN.md` | Twelve lessons with exercises |

## Safety design

- Live sites get passive checks only. Active scans are refused for anything
  but this computer, in two separate places.
- Lab apps are bound to `127.0.0.1` and run one at a time.
- The model picks follow-up checks by name; code chooses URLs and arguments.
- No triage system can dismiss a high-severity finding, and dismissed findings
  stay visible.
- `data/`, `reports/` and `models/` are excluded from git.

---

<div align="center">
<sub>Built by <a href="https://chetansaiyarlagadda.com">Chetan Sai Yarlagadda</a> · <a href="https://github.com/ChetanYarlagadda">more projects</a></sub>
</div>
