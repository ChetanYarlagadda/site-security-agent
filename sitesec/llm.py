"""Talks to a local model through Ollama. Nothing leaves this computer."""
from __future__ import annotations

import json

import httpx

OLLAMA = "http://127.0.0.1:11434"


class Ollama:
    def __init__(self, model: str = "qwen3:4b"):
        self.model, self.name = model, f"ollama:{model}"

    def ask(self, system: str, user: str, schema: dict, num_ctx: int = 4096) -> dict:
        """One question, one JSON answer.

        `format=schema` is constrained decoding: the model can only produce
        text that fits the schema, so the reply always parses.
        """
        r = httpx.post(f"{OLLAMA}/api/chat", timeout=300, json={
            "model": self.model, "stream": False, "think": False, "format": schema,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "options": {"temperature": 0, "num_ctx": num_ctx, "num_predict": 300},
        })
        r.raise_for_status()
        return json.loads(r.json()["message"]["content"])


def running() -> bool:
    try:
        return httpx.get(f"{OLLAMA}/api/version", timeout=3).status_code == 200
    except httpx.HTTPError:
        return False
