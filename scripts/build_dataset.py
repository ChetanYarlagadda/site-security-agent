"""Scan every lab app and save its rows:  python scripts/build_dataset.py [app ...]

Apps already scanned are skipped, so it is safe to stop and restart.
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sitesec import dataset, lab
from sitesec.scan import run_scan

for name in sys.argv[1:] or list(lab.APPS):
    out = ROOT / "dataset" / "raw" / f"{name}.jsonl"
    if out.exists():
        continue
    app, start = lab.APPS[name], time.time()
    try:
        lab.up(name)
        target = lab.target(name)
        scan = run_scan(target, say=lambda _: None)
        rows = dataset.build_rows(name, app.split, app.kind, target, scan)
        failed = [f"{r.tool}: {r.detail[:120]}" for r in scan.runs if r.status == "failed"]
        if failed:
            print(f"{name}: NOT SAVED, a tool failed: {failed}", flush=True)
            continue
        dataset.save(out, rows)
        print(f"{name}: {len(scan.raw)} observations -> {len(rows)} rows in {time.time() - start:.0f} s", flush=True)
    except Exception as exc:
        print(f"{name}: FAILED {type(exc).__name__}: {exc}", flush=True)
    finally:
        lab.down()
