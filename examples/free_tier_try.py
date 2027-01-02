from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import requests

BASE_URL = "https://quiescence.eu/cybersecurity/api/v1"
VALID_SECTIONS = {
    "cves",
    "lookalikes",
    "phishing",
    "email",
    "web",
    "surface",
    "breaches",
    "fixes",
}


class CyberRiskAPIError(Exception):
    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.headers = headers or {}


@dataclass
class APIResponse:
    data: Any
    credits_cost: str | None
    limit: str | None
    remaining: str | None
    period: str | None
    reset_epoch: str | None


class CyberRiskClient:
    def __init__(self, api_key: str, base_url: str = BASE_URL, timeout: int = 30) -> None:
        if not api_key:
            raise ValueError("Missing API key. Set CYBER_RISK_API_KEY.")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {api_key}",
                "Accept": "application/json",
                "User-Agent": "github-cyber-risk-client/1.0",
            }
        )

    def _get(self, path: str) -> APIResponse:
        url = f"{self.base_url}{path}"
        resp = self.session.get(url, timeout=self.timeout)
        headers = resp.headers

        meta = APIResponse(
            data=None,
            credits_cost=headers.get("X-Credits-Cost"),
            limit=headers.get("X-RateLimit-Limit"),
            remaining=headers.get("X-RateLimit-Remaining"),
            period=headers.get("X-RateLimit-Period"),
            reset_epoch=headers.get("X-RateLimit-Reset"),
        )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise CyberRiskAPIError(
                f"Non-JSON response (HTTP {resp.status_code}): {resp.text[:200]}",
                status_code=resp.status_code,
                headers=dict(headers),
            ) from exc

        if not resp.ok or not payload.get("ok"):
            err = payload.get("error") or {}
            code = err.get("code")
            message = err.get("message") or f"HTTP {resp.status_code}"
            if resp.status_code == 401 and code == "key_revoked":
                message = f"API key revoked (check subscription or rotation): {message}"
            elif resp.status_code == 401:
                message = f"Unauthorized (check Bearer token): {message}"
            raise CyberRiskAPIError(
                message,
                status_code=resp.status_code,
                code=code,
                headers=dict(headers),
            )

        meta.data = payload.get("data")
        return meta

    def get_domain(self, domain: str) -> APIResponse:
        return self._get(f"/domain/{quote(domain, safe='')}")

    def get_domain_section(self, domain: str, section: str) -> APIResponse:
        if section not in VALID_SECTIONS:
            raise ValueError(f"Invalid section '{section}'. Expected one of: {sorted(VALID_SECTIONS)}")
        return self._get(f"/domain/{quote(domain, safe='')}/{quote(section, safe='')}")

    def get_score(self, domain: str) -> APIResponse:
        return self._get(f"/score/{quote(domain, safe='')}")

    def get_cve(self, cve_id: str) -> APIResponse:
        return self._get(f"/cve/{quote(cve_id, safe='')}")

    def get_industry(self, slug: str) -> APIResponse:
        return self._get(f"/industry/{quote(slug, safe='')}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Query the Cyber Risk API.")
    parser.add_argument("endpoint", choices=["domain", "section", "score", "cve", "industry"])
    parser.add_argument("target", help="Domain, CVE ID, or industry slug")
    parser.add_argument("--section", help="Required when endpoint is 'section'")
    args = parser.parse_args()

    api_key = os.environ.get("CYBER_RISK_API_KEY", "").strip()
    client = CyberRiskClient(api_key=api_key)

    try:
        if args.endpoint == "domain":
            res = client.get_domain(args.target)
        elif args.endpoint == "section":
            if not args.section:
                parser.error("--section is required for endpoint 'section'")
            res = client.get_domain_section(args.target, args.section)
        elif args.endpoint == "score":
            res = client.get_score(args.target)
        elif args.endpoint == "cve":
            res = client.get_cve(args.target)
        else:
            res = client.get_industry(args.target)
    except CyberRiskAPIError as exc:
        print(f"API error [{exc.code or exc.status_code}]: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(res.data, indent=2))
    print(
        f"\n# cost={res.credits_cost} remaining={res.remaining}/{res.limit} "
        f"period={res.period} reset={res.reset_epoch}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
