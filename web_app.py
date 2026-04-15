from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

from src.awareness import build_awareness_document
from src.data_validation import load_and_validate_samples
from src.detector import analyze_email, summarize_dataset


PROJECT_ROOT = Path(__file__).resolve().parent
DATA_FILE = PROJECT_ROOT / "data" / "email_samples.json"
INDEX_FILE = PROJECT_ROOT / "web" / "index.html"


def _load_samples() -> List[Dict[str, Any]]:
    return load_and_validate_samples(DATA_FILE)


def _split_values(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        chunks: List[str] = []
        normalized = value.replace("\r", "\n")
        for line in normalized.split("\n"):
            for part in line.split(","):
                cleaned = part.strip()
                if cleaned:
                    chunks.append(cleaned)
        return chunks
    return []


def _normalize_email_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": str(payload.get("id", "custom_input")).strip() or "custom_input",
        "label": str(payload.get("label", "unknown")).strip() or "unknown",
        "from_name": str(payload.get("from_name", "")).strip(),
        "from_email": str(payload.get("from_email", "")).strip(),
        "subject": str(payload.get("subject", "")).strip(),
        "body": str(payload.get("body", "")).strip(),
        "links": _split_values(payload.get("links", [])),
        "attachments": _split_values(payload.get("attachments", [])),
        "trusted_domains": _split_values(payload.get("trusted_domains", [])),
    }


def _build_summary_payload() -> Dict[str, Any]:
    samples = _load_samples()
    results = [analyze_email(sample) for sample in samples]
    summary = summarize_dataset(results)
    return {"summary": summary, "results": results}


class PhishingWebHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status_code: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Dict[str, Any]:
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid Content-Length header.")

        raw = self.rfile.read(content_length) if content_length > 0 else b"{}"
        if not raw:
            return {}

        try:
            parsed = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as error:
            raise ValueError(f"Invalid JSON payload: {error.msg}") from error

        if not isinstance(parsed, dict):
            raise ValueError("Request JSON must be an object.")
        return parsed

    def do_GET(self) -> None:
        route = urlparse(self.path).path

        if route == "/":
            html = INDEX_FILE.read_text(encoding="utf-8")
            self._send_html(200, html)
            return

        if route == "/api/samples":
            self._send_json(200, {"samples": _load_samples()})
            return

        if route == "/api/summary":
            self._send_json(200, _build_summary_payload())
            return

        if route == "/api/awareness-report":
            summary_payload = _build_summary_payload()
            awareness = build_awareness_document(
                results=summary_payload["results"],
                summary=summary_payload["summary"],
            )
            self._send_json(200, {"awareness_report": awareness})
            return

        self._send_json(404, {"error": "Route not found."})

    def do_POST(self) -> None:
        route = urlparse(self.path).path
        if route != "/api/analyze":
            self._send_json(404, {"error": "Route not found."})
            return

        try:
            payload = self._read_json_body()
            normalized = _normalize_email_payload(payload)
            result = analyze_email(normalized)
            self._send_json(200, {"result": result})
        except ValueError as error:
            self._send_json(400, {"error": str(error)})
        except Exception:
            self._send_json(500, {"error": "Unexpected server error."})


def run_server(host: str, port: int) -> None:
    server = ThreadingHTTPServer((host, port), PhishingWebHandler)
    print(f"Web interface running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping web interface...")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the local web interface for phishing email analysis."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind.")
    parser.add_argument("--port", default=8080, type=int, help="Port to bind.")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
