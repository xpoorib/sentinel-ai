"""Monitor-only WSGI integration. No request data is transmitted in findings."""
from __future__ import annotations

import json
import queue
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Callable, Optional

_RULES = (
    ("sqli.union_select", "high", re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I)),
    ("sqli.boolean_tautology", "high", re.compile(r"['\"]\s*(?:or|and)\s+(\d+)\s*=\s*\1\b", re.I)),
    ("xss.script_tag", "high", re.compile(r"<\s*script(?:\s|>|/)", re.I)),
    ("xss.event_handler", "medium", re.compile(r"<[^>]{0,512}\s+on(?:error|load|click|mouseover)\s*=", re.I)),
    ("path.traversal", "high", re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")),
    ("command.shell_chain", "medium", re.compile(r"(?:;|\|\||&&|\|)\s*(?:cat|curl|wget|bash|sh|powershell|cmd)\b", re.I)),
)


def inspect_path(path: str) -> list[dict[str, str]]:
    """Inspect at most 8192 characters; results contain no request content."""
    value = path[:8192]
    for _ in range(2):
        try:
            decoded = urllib.parse.unquote(value, errors="strict")
        except (UnicodeDecodeError, ValueError):
            break
        if decoded == value:
            break
        value = decoded
    return [{"ruleId": rule_id, "severity": severity} for rule_id, severity, pattern in _RULES if pattern.search(value)]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Reporter:
    """Bounded asynchronous event reporter. Create once per application process and close on shutdown."""
    def __init__(self, endpoint: str, token: str, *, allow_insecure_localhost: bool = False,
                 timeout: float = 2.0, queue_size: int = 32,
                 on_failure: Optional[Callable[[str], None]] = None):
        url = urllib.parse.urlsplit(endpoint)
        local_http = allow_insecure_localhost and url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1")
        if (url.scheme != "https" and not local_http) or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError("Endpoint must use HTTPS without URL credentials, query or fragment")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            raise ValueError("Invalid application credential")
        if not 0.1 <= timeout <= 30 or not 1 <= queue_size <= 1000:
            raise ValueError("Invalid client limits")
        self._url = endpoint.rstrip("/") + "/api/v1/events"
        self._token = token
        self._timeout = timeout
        self._callback = on_failure
        self._queue: queue.Queue[dict[str, str]] = queue.Queue(maxsize=queue_size)
        self._closed = threading.Event()
        self._lock = threading.Lock()
        self._opener = urllib.request.build_opener(_NoRedirect())
        self._thread = threading.Thread(target=self._run, name="sentinel-reporter", daemon=True)
        self._thread.start()

    def _failure(self, reason: str) -> None:
        if self._callback:
            try:
                self._callback(reason)
            except Exception:
                pass

    def report(self, finding: dict[str, str]) -> bool:
        event = {"eventType": "request.detected", "ruleId": finding["ruleId"], "severity": finding["severity"],
                 "occurredAt": datetime.now(timezone.utc).isoformat()}
        with self._lock:
            if self._closed.is_set():
                return False
            try:
                self._queue.put_nowait(event)
                return True
            except queue.Full:
                pass
        self._failure("busy")
        return False

    def _run(self) -> None:
        while not self._closed.is_set() or not self._queue.empty():
            try:
                event = self._queue.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                data = json.dumps(event, separators=(",", ":")).encode("utf-8")
                req = urllib.request.Request(self._url, data=data, method="POST", headers={"Authorization": "Bearer " + self._token, "Content-Type": "application/json"})
                with self._opener.open(req, timeout=self._timeout) as response:
                    if not 200 <= response.status < 300:
                        self._failure("http_error")
            except urllib.error.HTTPError:
                self._failure("http_error")
            except Exception:
                self._failure("network_error")
            finally:
                self._queue.task_done()

    def close(self, timeout: Optional[float] = None) -> bool:
        """Stop accepting events and wait for queued reports; returns whether the worker stopped."""
        with self._lock:
            self._closed.set()
        self._thread.join(timeout)
        return not self._thread.is_alive()


class SentinelMiddleware:
    """Inspect PATH_INFO only; never inspects query strings, headers or bodies and never blocks."""
    def __init__(self, app, reporter: Reporter):
        self.app = app
        self.reporter = reporter

    def __call__(self, environ, start_response):
        try:
            for finding in inspect_path(environ.get("PATH_INFO", "")):
                self.reporter.report(finding)
        except Exception:
            pass
        return self.app(environ, start_response)
