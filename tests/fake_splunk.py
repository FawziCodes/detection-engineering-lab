"""A stand-in for the parts of Splunk that load_test_events.ps1 talks to, for testing the loader.

It answers over HTTPS with a self-signed certificate like a new Splunk, starts with the event
collector off and the app missing, restarts when asked, and runs searches with mini_spl. It shows that
the loader does its steps in order and copes with waiting. It cannot show that Splunk agrees.
"""

from __future__ import annotations

import configparser
import json
import ssl
import subprocess
import tarfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import mini_spl
from check_spl import stages

USER, PASSWORD = "lab admin", 'p&ss=w+rd "1%'
WEEK = 7 * 86400


def read_conf(text: str) -> configparser.ConfigParser:
    """Read a .conf file the way Splunk does: a trailing backslash joins the next line."""
    conf = configparser.ConfigParser(interpolation=None, delimiters=("=",), comment_prefixes=("#",))
    conf.optionxform = str
    conf.read_string(text.replace("\\\n", " "))
    return conf


def certificate(folder: Path) -> ssl.SSLContext:
    key, cert = folder / "key.pem", folder / "cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=FakeSplunk"]
        + ["-keyout", str(key), "-out", str(cert)],
        check=True,
        capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


class Refused(Exception):
    pass


class FakeSplunk:
    def __init__(self, folder: Path):
        self.tls = certificate(folder)
        self.app: dict[str, configparser.ConfigParser] = {}
        self.indexes = {"main"}
        self.events: list[dict] = []
        self.alerts: list[dict] = []
        self.jobs: dict[str, int] = {}
        self.sessions: set[str] = set()
        self.tokens: dict[str, str] = {}
        self.collector = None
        self.collector_calls = 0
        self.log: list[str] = []
        self.started = self.down_until = 0.0
        self.api = self.listen(self.management)
        self.port = self.api.server_address[1]
        spare = self.listen(self.management)
        self.collector_port = spare.server_address[1]
        self.stop(spare)

    # -------------------------------------------------------------- plumbing

    def listen(self, handle, port: int = 0) -> ThreadingHTTPServer:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 30

            def setup(self):
                # Here and not in accept(), or one silent client would block all others
                self.request = fake.tls.wrap_socket(self.request, server_side=True)
                super().setup()

            def answer(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size)
                url = urlsplit(self.path)
                if time.time() < fake.down_until:
                    self.close_connection = True
                    return
                key = (self.headers.get("Authorization") or "").removeprefix("Splunk ")
                try:
                    status, reply = handle(self.command, unquote(url.path), body, key)
                except Refused as problem:
                    status, reply = (
                        problem.args[0],
                        {"messages": [{"type": "ERROR", "text": problem.args[1]}]},
                    )
                data = json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=UTF-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_DELETE = answer

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    @staticmethod
    def stop(server: ThreadingHTTPServer) -> None:
        server.shutdown()
        server.server_close()

    def close(self) -> None:
        self.stop(self.api)
        if self.collector:
            self.stop(self.collector)

    # ------------------------------------------------------------ management

    def management(self, method: str, path: str, body: bytes, key: str) -> tuple[int, dict]:
        form = {k: v[0] for k, v in parse_qs(body.decode(), keep_blank_values=True).items()}
        self.log.append(f"{method} {path}")
        if path == "/services/auth/login":
            if (form["username"], form["password"]) != (USER, PASSWORD):
                raise Refused(401, "Login failed")
            self.sessions.add(f"a^b_{len(self.log)}")
            return 200, {"sessionKey": f"a^b_{len(self.log)}"}
        if key not in self.sessions:
            raise Refused(401, "call not properly authenticated")

        name = path.rsplit("/", 1)[1]
        entry = {"entry": [{"name": name, "content": {}}]}
        content = entry["entry"][0]["content"]
        if path == "/services/server/info":
            content["startup_time"] = self.started
        elif path == "/services/server/control/restart":
            self.sessions.clear()
            self.started, self.down_until = time.time(), time.time() + 1
        elif path.startswith("/services/apps/local"):
            if method == "POST":
                assert form["filename"] == "true"
                self.install(Path(form["name"]))
            elif name not in self.app:
                raise Refused(404, "Could not find object")
        elif "/data/indexes" in path:
            if method == "POST":
                self.indexes.add(form["name"])
            elif name not in self.indexes:
                raise Refused(404, "Could not find object")
        elif "/data/inputs/http" in path:
            self.tokens_and_switch(method, path, name, form, content)
        elif path.endswith("/dispatch"):
            return 201, {"sid": self.dispatch(path.split("/")[-2], form)}
        elif path.endswith("/search/jobs"):
            return 200, {"results": self.oneshot(form)}
        elif "/search/jobs/" in path:
            self.jobs[name] += 1
            content["dispatchState"] = "DONE" if self.jobs[name] > 1 else "RUNNING"
        else:
            raise Refused(404, f"the loader called {path}, which this stand-in does not know")
        return 200, entry

    def install(self, package: Path) -> None:
        with tarfile.open(package) as tar:
            root = tar.getnames()[0]
            names = [n for n in tar.getnames() if n.endswith(".conf")]
            confs = {Path(n).name: tar.extractfile(n).read().decode() for n in names}
        self.app[root] = {name: read_conf(text) for name, text in confs.items()}
        self.indexes |= set(self.app[root]["indexes.conf"].sections())

    def tokens_and_switch(self, method: str, path: str, name: str, form: dict, content: dict) -> None:
        if path.endswith("/http/http"):
            content |= {
                "disabled": self.collector is None,
                "enableSSL": True,
                "port": self.collector_port,
            }
        elif path.endswith("/http/http/enable"):
            self.collector = self.listen(self.collect, self.collector_port)
        elif path.endswith("/http/http/disable"):
            self.stop(self.collector)
            self.collector = None
        elif method == "POST":
            self.tokens[form["name"]] = content["token"] = "made-up-token"
        elif name not in self.tokens:
            raise Refused(404, "Could not find object")
        elif method == "DELETE":
            del self.tokens[name]

    # ------------------------------------------------------ events and searches

    def collect(self, method: str, path: str, body: bytes, key: str) -> tuple[int, dict]:
        self.collector_calls += 1
        if self.collector_calls == 1 or key not in self.tokens.values():
            raise Refused(403, "Invalid token")
        assert (method, path) == ("POST", "/services/collector/event")
        props = self.app["detection_engineering_lab"]["props.conf"]
        for line in body.decode("utf-8").splitlines():
            event = json.loads(line)
            if event["index"] not in self.indexes:
                raise Refused(400, "Incorrect index")
            assert props[f"host::{event['host']}"]["KV_MODE"] == "json"
            meta = {k: event[k] for k in ("host", "source", "sourcetype", "index")}
            raw = json.dumps(event["event"], ensure_ascii=False)
            self.events.append(
                {**mini_spl.extract(event["event"]), **meta, "_raw": raw, "_time": event["time"]}
            )
        return 200, {"text": "Success", "code": 0}

    def recent(self, form: dict, prefix: str = "") -> list[dict]:
        assert (form[f"{prefix}earliest_time"], form[f"{prefix}latest_time"]) == ("-7d", "now")
        now = time.time()
        rows = [r for r in self.events + self.alerts if now - WEEK <= r["_time"] <= now]
        return sorted(rows, key=lambda r: -r["_time"])

    def oneshot(self, form: dict) -> list[dict]:
        assert form["exec_mode"] == "oneshot"
        macro = self.app["detection_engineering_lab"]["macros.conf"]["detections"]["definition"]
        query = form["search"].removeprefix("search ").replace("`detections`", macro)
        rows = mini_spl.run(stages(query)[0], self.recent(form))
        return [{k: str(v) for k, v in r.items()} for r in rows]

    def dispatch(self, title: str, form: dict) -> str:
        saved = self.app["detection_engineering_lab"]["savedsearches.conf"][title]
        rows = mini_spl.run(stages(saved["search"])[0], self.recent(form, "dispatch."))
        if form.get("trigger_actions") == "1" and saved["action.summary_index"] == "1":
            prefix = "action.summary_index."
            extra = {k.removeprefix(prefix): v for k, v in saved.items() if k.startswith(prefix)}
            index = extra.pop("_name")
            assert index in self.indexes
            for row in rows:
                # The index keeps the values of a multivalue field on separate lines
                flat = {
                    k: "\n".join(map(str, v)) if isinstance(v, list) else v
                    for k, v in row.items()
                    if v is not None
                }
                self.alerts.append({**flat, **extra, "search_name": title, "index": index})
        sid = f"lab__nobody__{len(self.jobs)}.1"
        self.jobs[sid] = 0
        return sid
