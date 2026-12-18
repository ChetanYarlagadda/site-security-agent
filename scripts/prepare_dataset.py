"""Label the scanned rows and write dataset/train.jsonl and dataset/test.jsonl.

    python scripts/prepare_dataset.py            # build the two files
    python scripts/prepare_dataset.py --sheet    # print test rows for review

Training rows get the rulebook's label. Test rows must each be reviewed:
dataset/test_review.json lists the reviewed row ids and any label the review
changed. Your own labels from the web UI (dataset/user_labels.json) win over both.
"""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sitesec import rulebook
from sitesec.dataset import load, save

data = ROOT / "dataset"
rows = [r for path in sorted((data / "raw").glob("*.jsonl")) for r in load(path)]
for r in rows:
    r["rule_verdict"], r["rule_severity"], r["reason"] = rulebook.label(r)
    r["verdict"], r["severity"], r["review_note"] = r["rule_verdict"], r["rule_severity"], ""

if "--sheet" in sys.argv:
    for r in sorted((r for r in rows if r["split"] == "test"), key=lambda r: (r["issue"], r["app"])):
        facts = " ".join(r["facts"]).replace("- page_facts: ", "").replace("forms that send data (POST)", "POST")
        evidence = r["evidence"][0]["detail"][:150].replace("\n", " ")
        print(f"{r['id']} {r['app']:<10} {r['issue']:<26} {r['rule_verdict'][:4]}/{r['rule_severity']:<6} "
              f"{r['title'][:34]:<34} [{r['param'][:16]}] {r['path'][:38]}\n      {facts[:120]}\n      {evidence}")
    raise SystemExit

review_file = data / "test_review.json"
review = json.loads(review_file.read_text(encoding="utf-8")) if review_file.exists() else {"reviewed": [], "changed": {}}
user_file = data / "user_labels.json"
mine = json.loads(user_file.read_text(encoding="utf-8")) if user_file.exists() else {}

unreviewed = [r["id"] for r in rows if r["split"] == "test" and r["id"] not in review["reviewed"]]
if unreviewed:
    raise SystemExit(f"{len(unreviewed)} test rows have not been reviewed. Run with --sheet, then update test_review.json.")
for r in rows:
    if r["split"] == "test" and r["id"] in review["changed"]:
        change = review["changed"][r["id"]]
        r["verdict"], r["severity"], r["review_note"] = change["verdict"], change["severity"], change["note"]
        r["reason"] = change["note"]
    if r["id"] in mine:
        r["verdict"], r["severity"] = mine[r["id"]]["verdict"], mine[r["id"]]["severity"]
        r["review_note"] = "Label set by you in the web UI."

for split in ("train", "test"):
    part = [r for r in rows if r["split"] == split]
    save(data / f"{split}.jsonl", part)
    verdicts = Counter(r["verdict"] for r in part)
    print(f"{split}: {len(part)} rows from {len({r['app'] for r in part})} apps, "
          f"{verdicts['real']} real, {verdicts['false_positive']} harmless, {len({r['issue'] for r in part})} issue types")
test = [r for r in rows if r["split"] == "test"]
changed = sum(r["verdict"] != r["rule_verdict"] for r in test)
print(f"review changed the verdict on {changed} of {len(test)} test rows ({len(mine)} labels are yours)")
train_issues = {r["issue"] for r in rows if r["split"] == "train"}
unseen = sum(r["issue"] not in train_issues for r in test)
print(f"{unseen} test rows have an issue type that never appears in training")
