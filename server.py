"""Local PhishGuard server and Google Safe Browsing API proxy."""

import json
import mimetypes
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


PROJECT_ROOT = Path(__file__).resolve().parent
SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
MAX_URL_LENGTH = 2048
CACHE_TTL_SECONDS = 300
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS = 30

cache = {}
rate_limits = {}
state_lock = threading.Lock()


def validate_url(value):
    if not isinstance(value, str):
        return None, "URL must be a string."

    value = value.strip()
    if not value:
        return None, "Please enter a URL to analyze."
    if len(value) > MAX_URL_LENGTH:
        return None, "URL is too long."
    if any(character.isspace() for character in value):
        return None, "URLs cannot contain whitespace."

    normalized = value if urlsplit(value).scheme else "https://" + value
    parsed = urlsplit(normalized)
    if parsed.scheme not in ("http", "https"):
        return None, "Only HTTP and HTTPS URLs can be checked."
    if not parsed.hostname or "." not in parsed.hostname:
        return None, "Please provide a complete domain."

    return normalized, None


def normalize_cache_url(url):
    return url.rstrip("/") if url.endswith("/") else url


def check_rate_limit(client_ip):
    now = time.monotonic()
    with state_lock:
        timestamps = rate_limits.setdefault(client_ip, [])
        timestamps[:] = [timestamp for timestamp in timestamps if now - timestamp < RATE_LIMIT_WINDOW_SECONDS]
        if len(timestamps) >= RATE_LIMIT_MAX_REQUESTS:
            return False
        timestamps.append(now)
        return True


def get_cached_result(url):
    with state_lock:
        entry = cache.get(normalize_cache_url(url))
        if entry and time.monotonic() - entry["expires_at"] < CACHE_TTL_SECONDS:
            return entry["result"]
        if entry:
            cache.pop(normalize_cache_url(url), None)
    return None


def cache_result(url, result):
    with state_lock:
        cache[normalize_cache_url(url)] = {
            "expires_at": time.monotonic() + CACHE_TTL_SECONDS,
            "result": result,
        }


def google_safe_browsing_check(url, api_key):
    cached = get_cached_result(url)
    if cached is not None:
        return dict(cached)

    payload = {
        "client": {
            "clientId": "PhishGuard",
            "clientVersion": "1.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    endpoint = SAFE_BROWSING_ENDPOINT + "?key=" + urllib.parse.quote(api_key, safe="")
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            body = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        return {
            "status": "error",
            "provider": "google_safe_browsing",
            "message": "Google Safe Browsing returned an API error.",
            "http_status": error.code,
            "provider_detail": detail[:500],
        }
    except (urllib.error.URLError, TimeoutError):
        return {
            "status": "error",
            "provider": "google_safe_browsing",
            "message": "Google Safe Browsing did not respond.",
        }

    matches = body.get("matches", [])
    result = {
        "status": "dangerous" if matches else "clean",
        "provider": "google_safe_browsing",
        "threat_types": sorted({
            match["threatType"]
            for match in matches
            if isinstance(match, dict) and match.get("threatType")
        }),
        "match_count": len(matches),
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    cache_result(url, result)
    return result


class PhishGuardHandler(BaseHTTPRequestHandler):
    server_version = "PhishGuard/1.0"

    def send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if urlsplit(self.path).path != "/api/check-url":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
            return

        if not check_rate_limit(self.client_address[0]):
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {
                "error": "Too many live checks. Please wait and try again."
            })
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length <= 0 or content_length > 8192:
                raise ValueError("Invalid request size.")
            body = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Request body must be valid JSON."})
            return

        url, validation_error = validate_url(body.get("url"))
        if validation_error:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": validation_error})
            return

        api_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
        if not api_key:
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {
                "status": "error",
                "provider": "google_safe_browsing",
                "message": "Live checking is not configured.",
            })
            return

        result = google_safe_browsing_check(url, api_key)
        status = HTTPStatus.OK if result["status"] != "error" else HTTPStatus.BAD_GATEWAY
        self.send_json(status, result)

    def do_GET(self):
        requested_path = urlsplit(self.path).path
        if requested_path == "/":
            requested_path = "/index.html"

        relative_path = requested_path.lstrip("/")
        file_path = (PROJECT_ROOT / relative_path).resolve()
        if PROJECT_ROOT not in file_path.parents and file_path != PROJECT_ROOT:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if not file_path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        content_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        content = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format_string, *args):
        print("%s - %s" % (self.address_string(), format_string % args))


def run(host="127.0.0.1", port=8000):
    server = ThreadingHTTPServer((host, port), PhishGuardHandler)
    print("PhishGuard server running at http://%s:%d" % (host, port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run()
