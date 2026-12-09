"""Local model manager: prebuilt llama.cpp server + small GGUF, no key, no compiler, no root.

    python3 scripts/local_model.py plan|fetch|serve|check
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

HOME = Path.home() / ".nawa" / "models"
PORT = int(os.environ.get("NAWA_MODEL_PORT", "8099"))
MODEL_REPO = os.environ.get("NAWA_MODEL_REPO", "Qwen/Qwen2.5-0.5B-Instruct-GGUF")
MODEL_FILE = os.environ.get("NAWA_MODEL_FILE", "qwen2.5-0.5b-instruct-q4_k_m.gguf")
MODEL_URL = "https://huggingface.co/" + MODEL_REPO + "/resolve/main/" + MODEL_FILE
RELEASES = "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=60"
# Pinned: newer builds are compiled against glibc 2.38 and will not load here (2.35).
PINNED_TAG = os.environ.get("NAWA_LLAMA_TAG", "b12253")


def find_server_asset():
    arch = "x64" if platform.machine() in ("x86_64", "AMD64") else platform.machine()
    with urllib.request.urlopen(RELEASES, timeout=30) as resp:
        releases = json.load(resp)
    banned = ("cuda", "vulkan", "rocm", "sycl", "hip")
    releases.sort(key=lambda r: r["tag_name"] == PINNED_TAG, reverse=True)
    for release in releases:
        for asset in release.get("assets", []):
            name = asset["name"]
            if not (name.startswith("llama-") and "ubuntu" in name and arch in name
                    and name.endswith(".tar.gz")):
                continue
            if any(word in name for word in banned):
                continue
            return release["tag_name"], asset["browser_download_url"]
    return None


def plan():
    asset = find_server_asset()
    return {
        "server_release": asset[0] if asset else None,
        "server_url": asset[1] if asset else None,
        "model_url": MODEL_URL,
        "model_present": (HOME / MODEL_FILE).exists(),
        "server_present": (HOME / "llama-server").exists(),
        "ram_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1e9, 2),
        "cpu_count": os.cpu_count(),
        "port": PORT,
    }


def download(url, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".part")
    with urllib.request.urlopen(url, timeout=60) as resp, open(tmp, "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
    tmp.rename(target)


def fetch():
    info = plan()
    print(json.dumps(info, indent=2))
    if info["server_url"] and not info["server_present"]:
        archive = HOME / "llama.tar.gz"
        print("downloading llama.cpp " + str(info["server_release"]))
        download(info["server_url"], archive)
        with tarfile.open(archive) as tar:
            members = [m for m in tar.getmembers() if m.name.endswith("llama-server")]
            if not members:
                print("no llama-server in archive")
                return 1
            tar.extract(members[0], HOME)
            shutil.move(str(HOME / members[0].name), str(HOME / "llama-server"))
            (HOME / "llama-server").chmod(0o755)
        archive.unlink(missing_ok=True)
    if not info["model_present"]:
        print("downloading " + MODEL_FILE)
        download(MODEL_URL, HOME / MODEL_FILE)
    print("ready")
    return 0


def find_binary():
    dist = HOME / "models" / "dist"
    if dist.exists():
        for cand in sorted(dist.glob("*/llama-server")):
            if cand.exists():
                return cand
    flat = HOME / "llama-server"
    return flat if flat.exists() else None


def serve():
    model = HOME / MODEL_FILE
    binary = find_binary()
    if binary is None or not model.exists():
        print("run fetch first")
        return 1
    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = str(binary.parent) + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    with open(HOME / "server.log", "ab") as out:
        proc = subprocess.Popen(
            [str(binary), "-m", str(model), "--host", "127.0.0.1", "--port", str(PORT),
             "--jinja", "-c", "2048", "-t", str(os.cpu_count() or 1)],
            stdout=out, stderr=out, start_new_session=True, env=env)
    (HOME / "server.pid").write_text(str(proc.pid))
    print("started pid " + str(proc.pid))
    return 0


def check():
    base = "http://127.0.0.1:" + str(PORT)
    for _ in range(60):
        try:
            with urllib.request.urlopen(base + "/v1/models", timeout=3) as resp:
                print("server up: " + json.dumps(json.load(resp))[:200])
                break
        except Exception:
            time.sleep(1)
    else:
        print("not up; see " + str(HOME / "server.log"))
        return 1
    payload = {"model": MODEL_FILE,
               "messages": [{"role": "user", "content": "Call the tool named ping with value 1."}],
               "tools": [{"type": "function", "function": {"name": "ping", "description": "ping",
                           "parameters": {"type": "object", "properties": {"value": {"type": "integer"}}}}}],
               "tool_choice": "auto", "max_tokens": 128}
    req = urllib.request.Request(base + "/v1/chat/completions", data=json.dumps(payload).encode(),
                                 headers={"content-type": "application/json"})
    started = time.time()
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.load(resp)
    message = (data.get("choices") or [{}])[0].get("message") or {}
    print("tool_calls: " + json.dumps(message.get("tool_calls"), ensure_ascii=False))
    print("text: " + str(message.get("content"))[:200])
    print("latency_s: " + str(round(time.time() - started, 1)) + " usage: " + json.dumps(data.get("usage")))
    return 0


def probe():
    """serve, ask one closed-menu question, stop. One call, because background
    processes do not survive between tool calls."""
    if serve() != 0:
        return 1
    try:
        return check()
    finally:
        pid = HOME / "server.pid"
        if pid.exists():
            try:
                os.kill(int(pid.read_text().strip()), 15)
            except Exception:
                pass
            pid.unlink(missing_ok=True)
            print("server stopped")



if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "plan"
    if cmd == "plan":
        print(json.dumps(plan(), indent=2))
        raise SystemExit(0)
    raise SystemExit({"fetch": fetch, "serve": serve, "check": check, "probe": probe}[cmd]())
