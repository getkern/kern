# kern's local speech-to-text: NVIDIA Parakeet TDT 0.6B v3 (int8, CPU) through onnx-asr, in a kern
# box. It answers OpenAI's POST /v1/audio/transcriptions ({"text": ...}) and GET /status.
#
# Runs in python:3.12-slim with a volume at /data: the packages are installed there and the model is
# downloaded there, once, the first time the person asks for it (about 700 MB). The audio never
# leaves the box.
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA = "/data"
PY = os.path.join(DATA, "py")
HF = os.path.join(DATA, "hf")
MODEL = "nemo-parakeet-tdt-0.6b-v3"
# THE MODEL KERN CHECKED, BYTE FOR BYTE: its repository's revision and each file's SHA-256 (measured
# 18/12 on the files this model ran with). A revision that is gone is not the end: the branch's
# files are taken if they are the same bytes, never otherwise.
REPO = "istupakov/parakeet-tdt-0.6b-v3-onnx"
REVISION = "12905fe4f1766394867ef901b8ef4673a1f4fe2b"
FILES = {
    "config.json": "eaab520009b972fb278a2ecdadb80661031aac7d14cda8b23b6a89eefe1ddd1c",
    "vocab.txt": "d58544679ea4bc6ac563d1f545eb7d474bd6cfa467f0a6e2c1dc1c7d37e3c35d",
    "encoder-model.int8.onnx": "e8d4ad9e39f32d3fa75d7b688bd125fb9e4e471f84ef633254d8407982c80642",
    "decoder_joint-model.int8.onnx": "f47653b884df8e3ff8fb8153140398c2e3cbc76ef90d1265e2051041e6822c2c",
}
VERIFIED = os.path.join(DATA, "verified-" + REVISION)
PACKAGES = ["onnx-asr[cpu,hub]==0.13.0"]
MODEL_BYTES = 666_525_000  # MEASURED 18/12: the int8 files' size on disk
sys.path.insert(0, PY)
os.environ["HF_HOME"] = HF
os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")

STATE = {"state": "starting", "detail": ""}
STATE_LOCK = threading.Lock()
ASR = None
RUN_LOCK = threading.Lock()


def set_state(state, detail=""):
    with STATE_LOCK:
        STATE["state"] = state
        STATE["detail"] = detail


def bytes_under(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def sha256_of(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def stamp_of(path):
    """What the files are now (name, size, time): the full check is not done again while it holds."""
    return "\n".join(
        f"{n} {os.stat(os.path.join(path, n)).st_size} {int(os.stat(os.path.join(path, n)).st_mtime)}" for n in sorted(FILES)
    )


def fetch_model():
    """The model's folder, its files checked against FILES; an error that says why otherwise."""
    from huggingface_hub import snapshot_download
    last = None
    for rev in (REVISION, None):
        try:
            path = snapshot_download(REPO, revision=rev, allow_patterns=list(FILES))
        except Exception as e:  # a revision gone (404), the network: the next way is tried
            last = e
            continue
        try:
            if open(VERIFIED).read() == path + "\n" + stamp_of(path):
                return path
        except OSError:
            pass
        bad = [n for n, want in FILES.items() if not os.path.exists(os.path.join(path, n)) or sha256_of(os.path.join(path, n)) != want]
        if not bad:
            with open(VERIFIED, "w") as f:
                f.write(path + "\n" + stamp_of(path))
            return path
        last = RuntimeError("files differ from the ones kern checked: " + ", ".join(bad))
    raise RuntimeError(f"Parakeet could not be had as kern checked it ({last}); kern's next version may name another")


def prepare():
    global ASR
    try:
        try:
            import onnx_asr  # noqa: F401
        except ImportError:
            set_state("installing", "onnx-asr and onnxruntime")
            r = subprocess.run(
                [sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                 "--no-cache-dir", "--quiet", "--target", PY] + PACKAGES,
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                raise RuntimeError("installing the packages failed: " + (r.stderr or r.stdout)[-400:])
            import importlib
            importlib.invalidate_caches()
        import onnx_asr
        set_state("downloading", MODEL)
        # FRUGAL. MEASURED 18/12 in this box: onnxruntime's defaults (a thread per core, its memory
        # arena) held 1177 MB and 200 threads and wrote a sentence in 386 ms; 4 threads and no arena,
        # 1016 MB, 56 threads, 152 ms.
        import onnxruntime as rt
        so = rt.SessionOptions()
        so.intra_op_num_threads = max(1, min(4, os.cpu_count() or 1))
        so.inter_op_num_threads = 1
        so.enable_cpu_mem_arena = False
        so.enable_mem_pattern = False
        path = fetch_model()
        model = onnx_asr.load_model(MODEL, path=path, quantization="int8", sess_options=so)
        # One run on a second of silence: the first recognition pays the session's warm-up.
        import numpy as np
        model.recognize(np.zeros(16000, dtype=np.float32))
        ASR = model
        set_state("ready", MODEL)
    except Exception as e:  # the reason is shown to the person, in Settings
        set_state("error", str(e)[-400:])


def wav_from_form(ctype, body):
    """The 'file' part of a multipart/form-data body, or the body itself when it is a WAV."""
    if body.startswith(b"RIFF"):
        return body
    marker = "boundary="
    at = ctype.find(marker)
    if at < 0:
        return None
    boundary = ctype[at + len(marker):].split(";")[0].strip().strip('"').encode()
    if not boundary:
        return None
    for part in body.split(b"--" + boundary):
        head, sep, data = part.partition(b"\r\n\r\n")
        if not sep or b'name="file"' not in head:
            continue
        if data.endswith(b"\r\n"):
            data = data[:-2]
        return data
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "kern-voice"

    def log_message(self, *_args):
        pass

    def answer(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.rstrip("/") in ("/status", "/v1/status"):
            with STATE_LOCK:
                out = dict(STATE)
            if out["state"] == "downloading":
                out["bytes"] = bytes_under(HF)
                out["of"] = MODEL_BYTES
            self.answer(200, out)
        else:
            self.answer(404, {"error": {"message": "not found"}})

    def do_POST(self):
        if self.path.rstrip("/") != "/v1/audio/transcriptions":
            self.answer(404, {"error": {"message": "not found"}})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length <= 0 or length > 50_000_000:
            self.answer(400, {"error": {"message": "a WAV of up to 50 MB is expected"}})
            return
        body = self.rfile.read(length)
        if ASR is None:
            with STATE_LOCK:
                st = dict(STATE)
            self.answer(503, {"error": {"message": "Parakeet is not ready: " + st["state"] + " " + st["detail"]}})
            return
        wav = wav_from_form(self.headers.get("Content-Type") or "", body)
        if not wav or not wav.startswith(b"RIFF"):
            self.answer(400, {"error": {"message": "no WAV file in the request"}})
            return
        try:
            with tempfile.NamedTemporaryFile(suffix=".wav", dir="/tmp") as f:
                f.write(wav)
                f.flush()
                with RUN_LOCK:
                    text = ASR.recognize(f.name)
        except Exception as e:
            self.answer(500, {"error": {"message": "Parakeet: " + str(e)[-300:]}})
            return
        self.answer(200, {"text": (text or "").strip()})


def main():
    os.makedirs(PY, exist_ok=True)
    os.makedirs(HF, exist_ok=True)
    threading.Thread(target=prepare, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()


main()
