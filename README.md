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


## ready to run code: 

download examples/free_tier_try.py and examples/requirements.txt into a folder. <br>
Inside that folder:<br>
(bash code)<br>
```python -m venv .venv```<br>
```source .venv/bin/activate```<br>
```pip install -r requirements.txt```<br>

```export CYBER_RISK_API_KEY="your_key_here"``` (register to quiescence.eu and obtain a free key from the dashboard)<br>
```python cyber_risk_client.py score example.com```<br>
```python cyber_risk_client.py section example.com --section cves```<br>
```python cyber_risk_client.py cve CVE-2024-3094```<br>
