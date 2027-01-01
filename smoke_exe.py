"""Native packaged-app smoke test with synthetic data only."""
import json, pathlib, queue, re, subprocess, sys, tempfile, threading, time, urllib.request

exe = str(pathlib.Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory() as data_dir:
    proc = subprocess.Popen([exe, "--no-browser", "--port", "0", "--data-dir", data_dir],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output = queue.Queue()
    def reader():
        for line in proc.stdout:
            output.put(line)
    threading.Thread(target=reader, daemon=True).start()
    try:
        url = None
        until = time.monotonic() + 90
        while time.monotonic() < until:
            if proc.poll() is not None:
                raise RuntimeError(f"Packaged application exited: {proc.returncode}")
            try:
                line = output.get(timeout=1)
            except queue.Empty:
                continue
            print(line.rstrip())
            m = re.search(r"http://127\.0\.0\.1:\d+/", line)
            if m:
                url = m.group(0)
                break
        if not url:
            raise RuntimeError("Application did not start within 90 seconds")
        with urllib.request.urlopen(url, timeout=10) as response:
            html = response.read().decode("utf-8")
        assert "India Social Watch" in html
        assert "বাংলা" in html and "অসমীয়া" in html and "X public topic counts" in html
        token = re.search(r'const NONCE="([^"]+)"', html).group(1)
        def api(path, body=None):
            headers = {"X-ISW-Token": token}
            if body is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(url+path, data=None if body is None else json.dumps(body).encode(),
                                         headers=headers)
            with urllib.request.urlopen(req, timeout=10) as response:
                return json.load(response)
        assert api("api/state?mode=demo")["total"] == 0
        api("api/run", {"mode": "demo", "continuous": False})
        until = time.monotonic() + 15
        while time.monotonic() < until:
            state = api("api/state?mode=demo")
            if not state["monitor"]["running"]:
                break
            time.sleep(.2)
        assert state["total"] == 12, state
        api("api/shutdown", {})
        assert proc.wait(timeout=20) == 0
        print("Packaged-app smoke test passed: multilingual local dashboard, 12 synthetic matches, SQLite and graceful shutdown.")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
