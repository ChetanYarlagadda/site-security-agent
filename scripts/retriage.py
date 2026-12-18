"""Run triage again on a saved scan:  python scripts/retriage.py <scan id>"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sitesec.llm import Ollama
from sitesec.scope import load_targets
from sitesec.store import Store
from sitesec.triage import triage_scan

root = Path(__file__).resolve().parent.parent
store = Store(root / "data" / "scans.db")
scan = store.load(int(sys.argv[1]))
start = time.time()
triage_scan(scan, load_targets(root / "targets.yaml")[scan.target], Ollama(), say=lambda _: None)
store.save_verdicts(scan)
for f in scan.findings:
    v = scan.verdicts[f.id]
    print(f"{f.severity:>6} -> {v.verdict:<14} {v.severity:<6} {f.title[:44]:<44} {','.join(v.checks_used)}\n         {v.reason[:170]}" + (f"\n         NOTE {v.note}" if v.note else ""))
print(f"{time.time() - start:.0f} s for {len(scan.findings)} findings")
