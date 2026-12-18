"""Starts the web UI from any folder:  python scripts/ui.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sitesec.cli import main

raise SystemExit(main(["ui"]))
