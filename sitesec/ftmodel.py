"""A small model with a LoRA adapter, used for triage. Lesson 12.

LoRA leaves the original model untouched and trains a few small extra matrices
(the "adapter"). The adapter is a few megabytes; the base model is downloaded
once from Hugging Face.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

os.environ.setdefault("USE_HUB_KERNELS", "NO")  # optional kernels don't work on Windows

# Short on purpose: after training, the behaviour lives in the adapter, not the prompt.
SYSTEM = ("You triage website security scanner findings. Reply with JSON: "
          '{"verdict": "real" or "false_positive", "severity": "high|medium|low|info", "reason": "..."}')
MAX_INPUT_TOKENS = 700


def chat(tokenizer, text: str, answer: str | None = None) -> str:
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": text}]
    if answer is None:
        return tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
    return tokenizer.apply_chat_template(messages + [{"role": "assistant", "content": answer}], tokenize=False)


def parse(reply: str) -> dict | None:
    """The model's reply as a dict, or None if it isn't the JSON we asked for."""
    match = re.search(r"\{.*\}", reply, re.S)
    try:
        data = json.loads(match[0]) if match else None
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict) or data.get("verdict") not in ("real", "false_positive") \
            or data.get("severity") not in ("high", "medium", "low", "info"):
        return None
    return {"verdict": data["verdict"], "severity": data["severity"], "reason": str(data.get("reason", ""))[:300]}


class LoraTriager:
    def __init__(self, adapter: Path | str):
        import torch
        from peft import PeftModel
        from transformers import AutoModelForCausalLM, AutoTokenizer

        adapter = Path(adapter)
        base = json.loads((adapter / "adapter_config.json").read_text())["base_model_name_or_path"]
        self.name = f"lora:{adapter.name}"
        self.torch = torch
        self.tokenizer = AutoTokenizer.from_pretrained(base)
        self.tokenizer.padding_side = "left"  # so every prompt ends where generation starts
        device = "cuda" if torch.cuda.is_available() else "cpu"
        model = AutoModelForCausalLM.from_pretrained(base, dtype=torch.bfloat16 if device == "cuda" else torch.float32)
        self.model = PeftModel.from_pretrained(model, adapter).to(device).eval()

    def predict(self, texts: list[str], batch: int = 8) -> list[dict | None]:
        out: list[dict | None] = []
        for i in range(0, len(texts), batch):
            prompts = [chat(self.tokenizer, t) for t in texts[i:i + batch]]
            enc = self.tokenizer(prompts, return_tensors="pt", padding=True, truncation=True,
                                 max_length=MAX_INPUT_TOKENS).to(self.model.device)
            with self.torch.no_grad():
                gen = self.model.generate(**enc, max_new_tokens=80, do_sample=False,
                                          pad_token_id=self.tokenizer.pad_token_id)
            for row in gen[:, enc["input_ids"].shape[1]:]:
                out.append(parse(self.tokenizer.decode(row, skip_special_tokens=True)))
        return out

    def ask(self, system: str, user: str, schema: dict) -> dict:
        """Lets the agent use this model exactly like the Ollama one."""
        text = re.split(r"\n\n(?:Follow-up checks you may request|No more checks are available)", user)[0]
        answer = self.predict([text])[0]
        if answer is None:
            return {"need": "none", "verdict": "needs_review", "severity": "info",
                    "reason": "The fine-tuned model gave an unreadable answer.", "evidence_ids": ["e1"]}
        return {"need": "none", "evidence_ids": ["e1"], **answer}
