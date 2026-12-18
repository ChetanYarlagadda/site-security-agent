"""Compare every triage system on the held-out test apps:

    python scripts/run_experiments.py

Predictions are cached in results/predictions/, so re-running only does new work.
Delete a file there to redo that system.
"""
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sitesec import evaluate, rulebook
from sitesec.dataset import load
from sitesec.triage import SYSTEM

train = load(ROOT / "dataset" / "train.jsonl")
test = load(ROOT / "dataset" / "test.jsonl")
gold = [{"verdict": r["verdict"], "severity": r["severity"]} for r in test]
out = ROOT / "results"
(out / "predictions").mkdir(parents=True, exist_ok=True)
VERDICT_SCHEMA = {
    "type": "object",
    "properties": {"reason": {"type": "string"},
                   "verdict": {"type": "string", "enum": ["real", "false_positive", "needs_review"]},
                   "severity": {"type": "string", "enum": ["high", "medium", "low", "info"]}},
    "required": ["reason", "verdict", "severity"],
}


def cached(name: str, run) -> tuple[list[dict], float]:
    path = out / "predictions" / f"{name}.json"
    if path.exists():
        data = json.loads(path.read_text())
        return data["predictions"], data["seconds_per_finding"]
    start = time.time()
    preds = run()
    seconds = (time.time() - start) / len(test)
    path.write_text(json.dumps({"seconds_per_finding": seconds, "predictions": preds}, indent=1))
    return preds, seconds


def scanner():
    return [{"verdict": "real", "severity": r["scanner_severity"]} for r in test]


def rules():
    return [dict(zip(("verdict", "severity", "reason"), rulebook.label(r))) for r in test]


def tfidf():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline

    def body(r):  # drop the fixed first line; keep finding, evidence and facts
        return r["text"].split("\n", 2)[2]
    preds = {}
    for field in ("verdict", "severity"):
        model = make_pipeline(TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2),
                              LogisticRegression(max_iter=2000, class_weight="balanced", C=10))
        model.fit([body(r) for r in train], [r[field] for r in train])
        preds[field] = model.predict([body(r) for r in test])
    return [{"verdict": v, "severity": s} for v, s in zip(preds["verdict"], preds["severity"])]


def few_shot_examples(k: int = 6) -> str:
    """The same k training rows every time: half real, half not, from different issues."""
    picked, seen = [], set()
    for verdict in ("real", "false_positive") * k:
        row = next((r for r in train if r["verdict"] == verdict and r["issue"] not in seen), None)
        if row and len(picked) < k:
            seen.add(row["issue"])
            picked.append(row)
    return "\n\n".join(
        f"Example {i}:\n{r['text']}\nAnswer: " + json.dumps(
            {"reason": r["reason"], "verdict": r["verdict"], "severity": r["severity"]})
        for i, r in enumerate(picked, 1))


def ask_with_retry(model, system: str, text: str, ctx: int) -> dict:
    """A reply the model garbles counts against the model. A server that is down does not:
    we wait and retry, and stop the whole run if it stays down."""
    import subprocess

    import httpx
    for attempt in range(6):
        try:
            return model.ask(system, text, VERDICT_SCHEMA, num_ctx=ctx)
        except (httpx.TransportError, httpx.HTTPStatusError) as exc:
            print(f"    Ollama not answering ({type(exc).__name__}); retry {attempt + 1}", flush=True)
            subprocess.run(["ollama", "ps"], capture_output=True)  # starts the server if it stopped
            time.sleep(15)
        except ValueError as exc:  # the reply was not valid JSON
            return {"verdict": "invalid", "severity": "info", "reason": str(exc)[:100]}
    raise SystemExit("Ollama stayed down. Nothing was saved for this system; run it again.")


def prompted(shots: bool):
    from sitesec.llm import Ollama
    model = Ollama()
    system = SYSTEM + ("\n\nWorked examples:\n\n" + few_shot_examples() if shots else "")
    model_ctx = 8192 if shots else 4096
    preds = []
    for i, r in enumerate(test, 1):
        preds.append(ask_with_retry(model, system, r["text"], model_ctx))
        if i % 25 == 0:
            print(f"    {i}/{len(test)}", flush=True)
    return preds


def lora(folder: str):
    from sitesec.ftmodel import LoraTriager
    model = LoraTriager(ROOT / "models" / folder)
    return [p or {"verdict": "invalid", "severity": "info"} for p in model.predict([r["text"] for r in test])]


SYSTEMS = {
    "scanner": ("Scanner output as is", scanner),
    "rulebook": ("Hand-written rules", rules),
    "tfidf": ("TF-IDF + logistic regression", tfidf),
    "qwen3-zero": ("qwen3:4b, prompt only", lambda: prompted(False)),
    "qwen3-few": ("qwen3:4b, prompt + 6 examples", lambda: prompted(True)),
    "lora-0.5b": ("Qwen2.5-0.5B, fine-tuned", lambda: lora("lora-0.5b")),
    "lora-1.5b": ("Qwen2.5-1.5B, fine-tuned", lambda: lora("lora-1.5b")),
}

wanted = sys.argv[1:] or list(SYSTEMS)
results, all_preds = {}, {}
for name, (label, run) in SYSTEMS.items():
    if name not in wanted and not (out / "predictions" / f"{name}.json").exists():
        continue
    if name.startswith("lora") and not (ROOT / "models" / name).exists():
        print(f"{name}: no trained adapter yet, skipped")
        continue
    print(f"{name} ...", flush=True)
    preds, seconds = cached(name, run)
    all_preds[name] = preds
    results[name] = {"label": label, "seconds_per_finding": seconds,
                     "valid": sum(p.get("verdict") in ("real", "false_positive", "needs_review") for p in preds) / len(preds),
                     **evaluate.score(gold, preds)}
    by_app = {}
    for app in sorted({r["app"] for r in test}):
        rows = [(g, p) for r, g, p in zip(test, gold, preds) if r["app"] == app]
        by_app[app] = {"n": len(rows), "recall_real": evaluate.recall_real(rows), "noise_removed": evaluate.noise_removed(rows)}
    results[name]["by_app"] = by_app

comparisons = []
pairs = [("lora-1.5b", "qwen3-few"), ("lora-0.5b", "qwen3-few"), ("lora-1.5b", "tfidf"), ("lora-1.5b", "rulebook"),
         ("lora-1.5b", "lora-0.5b"), ("qwen3-few", "qwen3-zero")]
for a, b in pairs:
    if a in all_preds and b in all_preds:
        for metric in ("balanced", "recall_real", "noise_removed"):
            diff, low, high = evaluate.paired_difference(
                list(zip(gold, all_preds[a])), list(zip(gold, all_preds[b])), evaluate.METRICS[metric])
            comparisons.append({"a": a, "b": b, "metric": metric, "difference": diff, "low": low, "high": high})

summary = {
    "test_rows": len(test), "train_rows": len(train),
    "test_apps": sorted({r["app"] for r in test}), "train_apps": sorted({r["app"] for r in train}),
    "gold": {"real": sum(g["verdict"] == "real" for g in gold), "false_positive": sum(g["verdict"] == "false_positive" for g in gold)},
    "systems": results, "comparisons": comparisons,
}
(out / "results.json").write_text(json.dumps(summary, indent=1))

print(f"\n{len(test)} test findings: {summary['gold']['real']} real, {summary['gold']['false_positive']} not")
print(f"{'system':<32}{'kept real':>10}{'noise cut':>10}{'balanced':>16}{'sev F1':>8}{'missed':>8}{'s/each':>8}")
for name, r in results.items():
    b = r["balanced"]
    print(f"{r['label']:<32}{r['recall_real']['value']:>10.2f}{r['noise_removed']['value']:>10.2f}"
          f"{b['value']:>7.2f} ({b['low']:.2f}-{b['high']:.2f}){r['severity_f1']['value']:>6.2f}{r['missed_real']:>8}"
          f"{r['seconds_per_finding']:>8.2f}")
