"""Minimal Ollama /api/chat client (standard library only)."""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from validator.onos import load_env

NUM_CTX = 16384   # keep fixed for every call: changing it makes Ollama reload the model


@dataclass
class Reply:
    content: str
    thinking: str | None
    tokens_in: int | None
    tokens_out: int | None
    seconds: float
    done_reason: str | None = None   # "stop" = finished normally, "length" = hit max_tokens


class Ollama:
    def __init__(self, url: str, user: str = "", password: str = "", timeout: float = 900):
        self.url = url.rstrip("/")
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode() if user else None
        self.timeout = timeout

    @classmethod
    def from_env(cls) -> "Ollama":
        load_env()
        url = os.environ.get("LLM_URL", "")
        if not url:
            raise SystemExit("Set LLM_URL (and LLM_USER / LLM_PASS) in ~/Omega/.env")
        return cls(url, os.environ.get("LLM_USER", ""), os.environ.get("LLM_PASS", ""))

    def chat(self, model: str, messages: list[dict], seed: int, temperature: float = 0.0,
             think: bool | None = None, retries: int = 3, max_tokens: int | None = None) -> Reply:
        body = {"model": model, "messages": messages, "stream": False, "keep_alive": "30m",
                "options": {"temperature": temperature, "seed": seed, "num_ctx": NUM_CTX}}
        if max_tokens:
            body["options"]["num_predict"] = max_tokens   # stops answers that never end
        if think is not None:
            body["think"] = think
        headers = {"Content-Type": "application/json"}
        if self.auth:
            headers["Authorization"] = self.auth
        last = None
        for attempt in range(retries):
            req = urllib.request.Request(self.url + "/api/chat", data=json.dumps(body).encode(),
                                         method="POST", headers=headers)
            t0 = time.time()
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    data = json.load(r)
                msg = data.get("message", {})
                return Reply(msg.get("content", ""), msg.get("thinking"), data.get("prompt_eval_count"),
                             data.get("eval_count"), round(time.time() - t0, 2), data.get("done_reason"))
            except urllib.error.HTTPError as e:   # 4xx: our request is wrong, retrying will not help
                detail = e.read().decode(errors="replace")[:300]
                if e.code < 500:
                    raise RuntimeError(f"LLM HTTP {e.code}: {detail}") from None
                last = f"HTTP {e.code}: {detail}"
            except (OSError, ValueError) as e:      # connection / timeout / bad JSON: retry
                last = str(e)
            time.sleep(5 * (attempt + 1))
        raise RuntimeError(f"LLM unreachable after {retries} attempts: {last}")
