# quiescence.eu-cybersecurity
Domain posture and threat-intel starter for Quiescence Cyber Risk Intelligence (SPF, DMARC, TLS, DNSSEC, KEV/EPSS).

# Quiescence Cyber Risk — Integration & Posture Starter

Examples and workflows for pairing domain security checks with
[Quiescence Cyber Risk Intelligence](https://quiescence.eu/cybersecurity/).

## What It Covers
- Instant 0–100 Cyber Exposure Score and prioritized fixes (free report + PDF)
- Standalone checks: SPF, DKIM, DMARC, TLS, HTTP security headers, DNSSEC
- Public-source intelligence: CISA KEV, NVD, FIRST EPSS, CVSS-BT,
  Ransomware.live, and Have I Been Pwned (CC BY 4.0)

## Usage Notes
- Only public, aggregated metadata is used; no credentials or personal data.
- DNS TTL and report-refresh windows (up to 24h) can delay post-fix updates.
- Verify exact API routes and auth headers against your Quiescence account docs
  before wiring production alerts.
