"""Fine-tune a small model on the training rows:

    python scripts/train_lora.py Qwen/Qwen2.5-0.5B-Instruct models/lora-0.5b
    python scripts/train_lora.py Qwen/Qwen2.5-1.5B-Instruct models/lora-1.5b 1

Lesson 12 walks through what each step does.
"""
import json
import os
import random
import sys
import time
from pathlib import Path

# transformers' optional speed-up kernels need a package that doesn't exist on Windows.
os.environ.setdefault("USE_HUB_KERNELS", "NO")

import torch
from peft import LoraConfig, get_peft_model
from transformers import AutoModelForCausalLM, AutoTokenizer

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sitesec.dataset import load
from sitesec.ftmodel import MAX_INPUT_TOKENS, chat

base, out = sys.argv[1], ROOT / sys.argv[2]
EPOCHS, LR = 3, 2e-4
BATCH = 8
# The loss scores every token against a 152,000-word vocabulary, so 8 rows at once
# need about 4 GB for that step alone. We process 2 rows at a time and add up the
# gradients ("gradient accumulation"): same result as a batch of 8, a quarter of the memory.
MICRO = int(sys.argv[3]) if len(sys.argv) > 3 else 2  # use 1 for the 1.5B model on a 6 GB card
torch.manual_seed(0)
random.seed(0)

rows = load(ROOT / "dataset" / "train.jsonl")
dev_apps = {"dsvw", "petstore"}  # held out from training to watch for overfitting; never the test apps
train = [r for r in rows if r["app"] not in dev_apps]
dev = [r for r in rows if r["app"] in dev_apps]

tokenizer = AutoTokenizer.from_pretrained(base)
tokenizer.padding_side = "right"
model = AutoModelForCausalLM.from_pretrained(base, dtype=torch.bfloat16).to("cuda")
model.gradient_checkpointing_enable()  # trades speed for memory: needed on a 6 GB card
model = get_peft_model(model, LoraConfig(r=16, lora_alpha=32, lora_dropout=0.05,
                                         target_modules="all-linear", task_type="CAUSAL_LM"))
trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
total = sum(p.numel() for p in model.parameters())
print(f"training {trainable:,} of {total:,} weights ({100 * trainable / total:.2f}%)", flush=True)


def answer(row: dict) -> str:
    return json.dumps({"verdict": row["verdict"], "severity": row["severity"], "reason": row["reason"]})


def encode(batch: list[dict]) -> dict:
    """Tokenise prompt + answer, and mark only the answer as something to learn."""
    ids, labels = [], []
    for row in batch:
        prompt = tokenizer(chat(tokenizer, row["text"]), add_special_tokens=False,
                           truncation=True, max_length=MAX_INPUT_TOKENS)["input_ids"]
        full = tokenizer(chat(tokenizer, row["text"], answer(row)), add_special_tokens=False)["input_ids"]
        target = full[len(tokenizer(chat(tokenizer, row["text"]), add_special_tokens=False)["input_ids"]):]
        ids.append(prompt + target)
        labels.append([-100] * len(prompt) + target)  # -100 = "don't score this token"
    width = max(len(i) for i in ids)
    pad = tokenizer.pad_token_id
    return {
        "input_ids": torch.tensor([i + [pad] * (width - len(i)) for i in ids]).to("cuda"),
        "attention_mask": torch.tensor([[1] * len(i) + [0] * (width - len(i)) for i in ids]).to("cuda"),
        "labels": torch.tensor([lab + [-100] * (width - len(lab)) for lab in labels]).to("cuda"),
    }


def loss_on(data: list[dict]) -> float:
    model.eval()
    with torch.no_grad():
        losses = [model(**encode(data[i:i + MICRO])).loss.item() for i in range(0, len(data), MICRO)]
    model.train()
    torch.cuda.empty_cache()  # hand unused memory back before training continues
    return sum(losses) / len(losses)


optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=LR)
steps = EPOCHS * ((len(train) + BATCH - 1) // BATCH)
schedule = torch.optim.lr_scheduler.LinearLR(optimizer, 1.0, 0.0, total_iters=steps)
log, start = [], time.time()
model.train()
for epoch in range(1, EPOCHS + 1):
    random.shuffle(train)
    running = []
    for i in range(0, len(train), BATCH):
        batch = train[i:i + BATCH]
        for j in range(0, len(batch), MICRO):
            part = batch[j:j + MICRO]
            loss = model(**encode(part)).loss
            (loss * len(part) / len(batch)).backward()  # gradients add up across the small pieces
            running.append(loss.item())
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        optimizer.step()
        schedule.step()
        optimizer.zero_grad()
    entry = {"epoch": epoch, "train_loss": sum(running) / len(running), "dev_loss": loss_on(dev) if dev else None}
    log.append(entry)
    print(entry, flush=True)

out.mkdir(parents=True, exist_ok=True)
model.save_pretrained(out)
(out / "train_log.json").write_text(json.dumps({
    "base": base, "train_rows": len(train), "dev_rows": len(dev), "epochs": log, "trainable_weights": trainable,
    "seconds": round(time.time() - start), "peak_gpu_gb": round(torch.cuda.max_memory_allocated() / 2**30, 2)}, indent=2))
print(f"saved to {out} in {time.time() - start:.0f} s, peak GPU memory "
      f"{torch.cuda.max_memory_allocated() / 2**30:.1f} GB", flush=True)
