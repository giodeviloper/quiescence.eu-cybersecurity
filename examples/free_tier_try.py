from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

BASE_URL = os.getenv("QUIESCENCE_API_BASE", "https://quiescence.eu/cybersecurity/api/")
ENDPOINT_PATH = os.getenv("QUIESCENCE_API_ENDPOINT", "")  # e.g. "report" or "domain"
API_KEY = os.getenv("QUIESCENCE_API_KEY", "")
AUTH_HEADER = os.getenv("QUIESCENCE_AUTH_HEADER", "X-API-Key")
DAILY_LIMIT = int(os.getenv("QUIESCENCE_DAILY_LIMIT", "4"))
STATE_FILE = Path(os.getenv("QUIESCENCE_USAGE_FILE", ".quiescence_usage.json"))


def _today_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _load_usage() -> dict[str, int]:
    if not STATE_FILE.exists():
        return {}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_usage(data: dict[str, int]) -> None:
    STATE_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def check_and_consume_quota(limit: int = DAILY_LIMIT) -> int:
    day = _today_utc()
    usage = _load_usage()
    used = int(usage.get(day, 0))
    if used >= limit:
        raise RuntimeError(f"Daily cap reached ({used}/{limit} requests for {day} UTC).")
    usage = {day: used + 1}
    _save_usage(usage)
    return used + 1


def query_cybersecurity_api(params: dict[str, str] | None = None) -> dict | str:
    request_num = check_and_consume_quota()
    url = BASE_URL.rstrip("/") + "/" + ENDPOINT_PATH.lstrip("/")
    if params:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{urlencode(params)}"

    headers = {
        "Accept": "application/json",
        "User-Agent": "quiescence.eu-cybersecurity-sample/0.1",
    }
    if API_KEY:
        headers[AUTH_HEADER] = API_KEY

    req = Request(url, headers=headers, method="GET")
    try:
        with urlopen(req, timeout=20) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            try:
                return json.loads(body)
            except json.JSONDecodeError:
                return body
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} on request #{request_num}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"Network error on request #{request_num}: {exc.reason}") from exc


if __name__ == "__main__":
    target_domain = os.getenv("QUIESCENCE_TARGET_DOMAIN", "example.com")
    result = query_cybersecurity_api({"domain": target_domain})
    print(json.dumps(result, indent=2) if isinstance(result, dict) else result)
