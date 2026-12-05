"""Outside services: VirusTotal, Google Safe Browsing, DNS (SPF/DMARC). Every call fails soft."""
import base64, os
import requests
try:
    import dns.resolver
except ImportError:  # dnspython not installed
    dns = None

TIMEOUT = 6


def virustotal(url=None, domain=None):
    """Returns (malicious_count or None, status text)."""
    key = os.getenv("VT_API_KEY")
    if not key:
        return None, "not configured"
    try:
        if url:
            ident = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            r = requests.get(f"https://www.virustotal.com/api/v3/urls/{ident}",
                             headers={"x-apikey": key}, timeout=TIMEOUT)
        else:
            r = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}",
                             headers={"x-apikey": key}, timeout=TIMEOUT)
        if r.status_code == 404:
            return 0, "no previous report"
        r.raise_for_status()
        s = r.json()["data"]["attributes"]["last_analysis_stats"]
        bad = s.get("malicious", 0) + s.get("suspicious", 0)
        return bad, f"{bad} engine(s) flagged it"
    except Exception as e:
        return None, f"unavailable ({type(e).__name__})"


def safe_browsing(urls):
    key = os.getenv("GSB_API_KEY")
    if not key:
        return None, "not configured"
    body = {"client": {"clientId": "phishing-simulator", "clientVersion": "1.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": u} for u in urls]}}
    try:
        r = requests.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
                          json=body, timeout=TIMEOUT)
        r.raise_for_status()
        n = len(r.json().get("matches", []))
        return n, f"{n} match(es)"
    except Exception as e:
        return None, f"unavailable ({type(e).__name__})"


def _txt(name):
    if dns is None:
        return None
    try:
        ans = dns.resolver.resolve(name, "TXT", lifetime=TIMEOUT)
        return [b"".join(r.strings).decode() for r in ans]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception:
        return None  # lookup failed: unknown


def email_auth(domain):
    """Returns {'spf': True/False/None, 'dmarc': ...}. None means could not be checked."""
    spf = _txt(domain)
    dmarc = _txt("_dmarc." + domain)
    return {
        "spf": None if spf is None else any(t.lower().startswith("v=spf1") for t in spf),
        "dmarc": None if dmarc is None else any(t.lower().startswith("v=dmarc1") for t in dmarc),
    }
