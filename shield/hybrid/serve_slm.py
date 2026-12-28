"""Serve the fine-tuned shield.local SLM behind the HttpSlmClassifier contract.

POST /classify {kind, text, path, process, file_magic, entropy}
  -> {label, confidence, rationale, signals}
GET /healthz (alias /health) -> {status, model_id}

Stdlib HTTP server; model inference via transformers+peft when installed.
Fails closed: any parse/inference error returns UNKNOWN (client escalates).
Run on loopback or behind TLS; HttpSlmClassifier requires HTTPS off-loopback.

  python -m shield.hybrid.serve_slm --adapter artifacts/hybrid-classifier/lora --port 8436
  # then: HttpSlmClassifier("http://127.0.0.1:8436/classify")
GGUF alternative: merge adapter, convert with llama.cpp convert_hf_to_gguf.py,
quantize Q4_K_M, serve with llama-server and adapt the same JSON contract.
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .dataset import SYSTEM_PROMPT
from .types import HybridLabel


class SlmService:
    def __init__(self, base_model: str, adapter: str = ""):
        self.model_id = f"shield.local.slm:{adapter or base_model}"
        self._pipe = None
        self._base, self._adapter = base_model, adapter

    def _load(self):
        if self._pipe is None:
            import torch
            from peft import PeftModel
            from transformers import AutoModelForCausalLM, AutoTokenizer, pipeline
            tok = AutoTokenizer.from_pretrained(self._adapter or self._base)
            model = AutoModelForCausalLM.from_pretrained(
                self._base, dtype=torch.bfloat16, device_map="auto")
            if self._adapter:
                model = PeftModel.from_pretrained(model, self._adapter)
            self._pipe = pipeline("text-generation", model=model, tokenizer=tok)
        return self._pipe

    def classify(self, obs: dict) -> dict:
        try:
            pipe = self._load()
            user = json.dumps({k: obs.get(k) for k in
                               ("kind", "text", "path", "process", "file_magic", "entropy")},
                              sort_keys=True)
            out = pipe([{"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": user}],
                       max_new_tokens=96, do_sample=False)
            text = out[0]["generated_text"][-1]["content"]
            payload = json.loads(text[text.index("{"):text.rindex("}") + 1])
            label = HybridLabel(str(payload["label"]))  # validates label space
            conf = min(1.0, max(0.0, float(payload["confidence"])))
            return {"label": label.value, "confidence": conf,
                    "rationale": str(payload.get("rationale", ""))[:300],
                    "signals": ["slm_finetuned"]}
        except Exception as exc:  # fail closed
            return {"label": "UNKNOWN", "confidence": 0.0,
                    "rationale": f"slm serve error ({type(exc).__name__}); escalate",
                    "signals": ["backend_failure"]}


def make_handler(service: SlmService):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _send(self, code: int, payload: dict):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in ("/healthz", "/health"):
                self._send(200, {"status": "ok", "model_id": service.model_id})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/classify":
                return self._send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 1_000_000:
                    return self._send(413, {"label": "UNKNOWN", "confidence": 0.0,
                                            "rationale": "request too large", "signals": []})
                obs = json.loads(self.rfile.read(length))
            except Exception:
                return self._send(400, {"label": "UNKNOWN", "confidence": 0.0,
                                        "rationale": "bad request", "signals": []})
            self._send(200, service.classify(obs))

    return Handler


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="serve shield.local SLM classifier")
    p.add_argument("--base-model", default="Qwen/Qwen2.5-0.5B-Instruct")
    p.add_argument("--adapter", default="")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--allow-non-loopback", action="store_true",
                   help="bind beyond loopback (plain HTTP: only behind a TLS proxy)")
    p.add_argument("--port", type=int, default=8436)
    args = p.parse_args(argv)
    from ..transport_security import is_loopback_host
    if not is_loopback_host(args.host) and not args.allow_non_loopback:
        p.error("refusing non-loopback bind without --allow-non-loopback (plain HTTP service)")
    server = ThreadingHTTPServer((args.host, args.port),
                                 make_handler(SlmService(args.base_model, args.adapter)))
    print(f"shield.local SLM serving on http://{args.host}:{args.port}/classify")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
