"""The web UI. It listens on this computer only. Lesson 9.

    python -m sitesec ui      then open http://127.0.0.1:8470
"""
from __future__ import annotations

import threading
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import markdown
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .models import SEVERITY_ORDER
from .scan import run_scan
from .scope import load_targets
from .store import Store, compare, open_findings
from .triage import SYSTEMS, load_system, triage_scan

ROOT = Path(__file__).resolve().parent.parent
PORT = 8470
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
VERDICTS = [("real", "Fix these"), ("needs_review", "Check these yourself"), ("false_positive", "Dismissed as harmless")]

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
pages = Jinja2Templates(directory=Path(__file__).parent / "templates")  # autoescape is on for .html
CONFIG = {"db": ROOT / "data" / "scans.db", "model": None}  # tests replace these


@dataclass
class Job:
    target: str
    status: str = "running"  # running, done, failed
    log: list[str] = field(default_factory=list)
    scan_id: int | None = None


job_lock = threading.Lock()
current: Job | None = None


def same_site(request: Request) -> bool:
    """Did this request come from one of our own pages?

    Sec-Fetch-Site is set by the browser and page scripts cannot fake it. Origin
    is the older signal. (With Referrer-Policy: no-referrer the browser sends
    "Origin: null" on form posts, which is why this app uses same-origin.)
    """
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None:
        return fetch_site == "same-origin"
    return request.headers.get("origin") in {f"http://{h}" for h in ALLOWED_HOSTS}


@app.middleware("http")
async def guard(request: Request, call_next):
    """Two attacks a local web app must stop, plus the headers we tell others to send.

    - A web page you visit could silently POST to this app (CSRF). Browsers send
      an Origin header on POST, so we require ours.
    - A hostile domain could be pointed at 127.0.0.1 (DNS rebinding). Its
      requests carry its own name in Host, so we require ours.
    """
    if request.headers.get("host") not in ALLOWED_HOSTS:
        return Response("Unknown host", status_code=400)
    if request.method != "GET" and not same_site(request):
        return Response("Cross-site request refused", status_code=403)
    response = await call_next(request)
    response.headers.update({
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()", "Cache-Control": "no-store"})
    return response


def targets():
    return load_targets(ROOT / "targets.yaml")


def summary(scan) -> list[tuple[str, int]]:
    if scan.verdicts:
        n = Counter(v.verdict for v in scan.verdicts.values())
        return [("to fix", n["real"]), ("to check", n["needs_review"]), ("dismissed", n["false_positive"])]
    n = Counter(f.severity for f in scan.findings)
    return [(s, n[s]) for s in SEVERITY_ORDER]


def work(job: Job, quick: bool, system: str) -> None:
    store = Store(CONFIG["db"])
    try:
        target = targets()[job.target]
        scan = run_scan(target, quick=quick, say=job.log.append)
        job.scan_id = store.save(scan)  # saved first, so a model failure can't lose the scan
        if system in SYSTEMS and scan.findings:
            model = CONFIG["model"] or load_system(system)
            if model is None:
                job.log.append(f"  {SYSTEMS[system]} isn't available, so findings were not triaged")
            else:
                triage_scan(scan, target, model, say=job.log.append)
                store.save_verdicts(scan)
        job.status = "done"
    except Exception as exc:
        job.log.append(f"  stopped: {type(exc).__name__}: {exc}")
        job.status = "failed"
    finally:
        store.close()


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    store = Store(CONFIG["db"])
    rows = []
    for name, t in targets().items():
        history = store.history(name)
        last = history[-1] if history else None
        rows.append({"target": t, "last": last, "summary": summary(last) if last else [], "scans": history[::-1][:8]})
    store.close()
    return pages.TemplateResponse(request, "home.html", {"rows": rows, "job": current, "summary": summary, "systems": SYSTEMS})


@app.post("/scan")
def start_scan(target: str = Form(), depth: str = Form("full"), system: str = Form("rules")):
    global current
    if target not in targets():  # the UI can only scan what targets.yaml lists
        raise HTTPException(404, "That target is not in targets.yaml")
    with job_lock:
        if current and current.status == "running":
            raise HTTPException(409, "A scan is already running")
        current = Job(target)
        threading.Thread(target=work, args=(current, depth == "quick", system), daemon=True).start()
    return RedirectResponse("/", status_code=303)


@app.get("/job")
def job_status():
    if current is None:
        return JSONResponse({"status": "idle"})
    return JSONResponse({"status": current.status, "target": current.target,
                         "step": current.log[-1].strip() if current.log else "starting", "scan_id": current.scan_id})


@app.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_page(request: Request, scan_id: int):
    store = Store(CONFIG["db"])
    name = store.target_of(scan_id)
    if name is None or name not in targets():
        store.close()
        raise HTTPException(404, "No such scan")
    history = store.history(name)
    store.close()
    scan = next(s for s in history if s.id == scan_id)
    earlier = [s for s in history if s.id < scan_id]
    diff = compare(open_findings(earlier), scan) if earlier else None
    groups = []
    if scan.verdicts:
        for key, label in VERDICTS:
            items = [f for f in scan.findings if scan.verdicts[f.id].verdict == key]
            items.sort(key=lambda f: SEVERITY_ORDER[scan.verdicts[f.id].severity])
            groups.append((key, label, items))
    else:
        groups.append(("all", "Findings", scan.findings))
    return pages.TemplateResponse(request, "scan.html", {
        "target": targets()[name], "scan": scan, "diff": diff, "groups": groups, "summary": summary(scan),
        "new_ids": {f.id for f in diff.new} if diff else set()})


@app.get("/learn", response_class=HTMLResponse)
def learn(request: Request):
    text = (ROOT / "LEARN.md").read_text(encoding="utf-8")  # our own file, so its HTML is trusted
    html = markdown.markdown(text, extensions=["fenced_code", "tables"])
    return pages.TemplateResponse(request, "learn.html", {"lessons": html})


# --- phases 3 and 4: the dataset and the results ------------------------------

DATASET = ROOT / "dataset"
RESULTS = ROOT / "results" / "results.json"


def read_rows() -> list[dict]:
    import json
    rows = []
    for name in ("train.jsonl", "test.jsonl"):
        if (DATASET / name).exists():
            rows += [json.loads(line) for line in (DATASET / name).read_text(encoding="utf-8").splitlines() if line]
    return rows


def read_user_labels() -> dict:
    import json
    path = DATASET / "user_labels.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


@app.get("/data", response_class=HTMLResponse)
def data_page(request: Request, app_name: str = "", show: str = ""):
    rows, mine = read_rows(), read_user_labels()
    apps: dict[str, dict] = {}
    for r in rows:
        a = apps.setdefault(r["app"], {"split": r["split"], "kind": r["app_kind"], "n": 0, "real": 0})
        a["n"] += 1
        a["real"] += r["verdict"] == "real"
    chosen = [r for r in rows if r["app"] == app_name] if app_name else []
    if show == "disagree":
        chosen = [r for r in rows if r["split"] == "test" and r.get("rule_verdict") not in (None, r["verdict"])]
    return pages.TemplateResponse(request, "data.html", {
        "apps": apps, "rows": chosen, "mine": mine, "app_name": app_name, "show": show,
        "totals": {s: sum(r["split"] == s for r in rows) for s in ("train", "test")},
        "disagree": sum(r["split"] == "test" and r.get("rule_verdict") not in (None, r["verdict"]) for r in rows)})


@app.post("/data/label")
def save_label(row_id: str = Form(), verdict: str = Form(), severity: str = Form(), back: str = Form("")):
    import json
    if verdict not in ("real", "false_positive") or severity not in SEVERITY_ORDER:
        raise HTTPException(400, "Unknown label")
    if row_id not in {r["id"] for r in read_rows()}:
        raise HTTPException(404, "No such row")
    mine = read_user_labels()
    mine[row_id] = {"verdict": verdict, "severity": severity}
    (DATASET / "user_labels.json").write_text(json.dumps(mine, indent=1), encoding="utf-8")
    return RedirectResponse(f"/data?app_name={back}#{row_id}" if back.isalnum() or "-" in back else "/data",
                            status_code=303)


@app.get("/results", response_class=HTMLResponse)
def results_page(request: Request):
    import json
    data = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else None
    best = None
    if data:
        best = max(data["systems"], key=lambda k: data["systems"][k]["balanced"]["value"])
    return pages.TemplateResponse(request, "results.html", {"data": data, "best": best})
