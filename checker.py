"""Phishing checker: parse input, run rule-based + API checks, build a risk score."""
import re
from email import message_from_string
from email.utils import parseaddr
from urllib.parse import urlparse

import external
from explanations import *

URL_RE = re.compile(r'(?:https?://|www\.)[^\s<>"\')\]]+', re.I)
IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "$": "s"})


def parse_input(text, sender=""):
    """Split pasted text into sender, reply-to, auth header, IPs, body."""
    info = {"from": sender.strip(), "reply_to": "", "auth": "", "ips": [], "body": text}
    if re.search(r'^(From|Received|Reply-To|Authentication-Results|Subject):', text, re.I | re.M):
        msg = message_from_string(text)
        info["from"] = info["from"] or parseaddr(msg.get("From", ""))[1]
        info["reply_to"] = parseaddr(msg.get("Reply-To", ""))[1]
        info["auth"] = (msg.get("Authentication-Results") or "").lower()
        for h in msg.get_all("Received") or []:
            info["ips"] += [i for i in IP_RE.findall(h) if not i.startswith(("10.", "192.168.", "127."))]
        body = msg.get_payload() if not msg.is_multipart() else text
        info["body"] = body if isinstance(body, str) else text
    elif " " not in text.strip() and "." in text and "@" not in text:
        info["body"] = text.strip()  # a bare link
    return info


def host_of(url):
    if not url.lower().startswith("http"):
        url = "http://" + url
    return (urlparse(url).hostname or "").lower()


def reg_label(host):
    """Name part of the registered domain: mail.google.co.in -> google."""
    p = host.split(".")
    if len(p) >= 3 and p[-1] and len(p[-1]) == 2 and p[-2] in ("co", "com", "org", "net", "gov", "ac"):
        return p[-3]
    return p[-2] if len(p) >= 2 else host


def edit_distance(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def is_lookalike(host):
    label = reg_label(host)
    norm = label.translate(LEET).replace("rn", "m").replace("vv", "w")
    for b in BRANDS:
        if label == b:
            return None  # the real brand name
        if norm == b or (len(b) >= 5 and edit_distance(norm, b) == 1):
            return b
        if len(b) >= 5 and b in host.translate(LEET).replace("-", ""):
            return b  # brand used as bait, e.g. paypal-secure-login.com
    return None


def analyze(text, sender=""):
    info = parse_input(text, sender)
    body = info["body"].lower()
    raised, details, services = {}, {}, []

    def flag(code, detail=""):
        raised.setdefault(code, detail)

    urls = list(dict.fromkeys(URL_RE.findall(info["body"])))
    if not urls and info["body"] == text.strip() and " " not in text.strip() and "." in text and "@" not in text:
        urls = [text.strip()]
    urls = [u.rstrip(".,;") for u in urls]

    # ---- URL checks
    for u in urls:
        h = host_of(u)
        if not h:
            continue
        if IP_RE.fullmatch(h):
            flag("ip_url", u)
        if h in SHORTENERS:
            flag("shortener", u)
        if u.lower().startswith("http://"):
            flag("no_https", u)
        if "@" in u.split("//", 1)[-1].split("/")[0]:
            flag("at_symbol", u)
        if h.count(".") >= 4:
            flag("many_subdomains", h)
        if h.rsplit(".", 1)[-1] in BAD_TLDS:
            flag("suspicious_tld", h)
        if "xn--" in h:
            flag("punycode", h)
        b = is_lookalike(h)
        if b:
            flag("lookalike", f"{h} imitates '{b}'")

    # ---- sender checks
    sender_dom = info["from"].split("@")[-1].lower() if "@" in info["from"] else ""
    reply_dom = info["reply_to"].split("@")[-1].lower() if "@" in info["reply_to"] else ""
    if sender_dom:
        b = is_lookalike(sender_dom)
        if b:
            flag("lookalike", f"sender {sender_dom} imitates '{b}'")
    if sender_dom and reply_dom and sender_dom != reply_dom:
        flag("from_reply_mismatch", f"{sender_dom} vs {reply_dom}")
    if re.search(r'(spf|dkim|dmarc)=(fail|softfail|none)', info["auth"]):
        flag("auth_fail", info["auth"][:120])
    if sender_dom:
        auth = external.email_auth(sender_dom)
        if auth["spf"] is False:
            flag("spf_missing", sender_dom)
        if auth["dmarc"] is False:
            flag("dmarc_missing", sender_dom)
        services.append(("SPF / DMARC DNS lookup",
                         "checked" if auth["spf"] is not None else "unavailable (offline or dnspython missing)"))
    else:
        services.append(("SPF / DMARC DNS lookup", "skipped (no sender address given)"))

    # ---- content checks
    for w in URGENT_WORDS:
        if w in body:
            flag("urgent_language", f"found '{w}'")
            break
    for w in SENSITIVE_WORDS:
        if re.search(r'\b' + re.escape(w) + r'\b', body):
            flag("sensitive_request", f"found '{w}'")
            break
    if any(g in body for g in GREETINGS):
        flag("generic_greeting")

    # ---- threat-intelligence APIs
    if urls:
        bad, status = external.virustotal(url=urls[0] if urls[0].startswith("http") else "http://" + urls[0])
        services.append(("VirusTotal", status))
        if bad:
            flag("vt_malicious", status)
        n, status = external.safe_browsing([u if u.startswith("http") else "http://" + u for u in urls[:10]])
        services.append(("Google Safe Browsing", status))
        if n:
            flag("gsb_malicious", status)
    else:
        services.append(("VirusTotal / Safe Browsing", "skipped (no link found)"))

    score = min(100, sum(FLAGS[c][1] for c in raised))
    verdict = "Safe" if score < 25 else "Suspicious" if score < 60 else "Phishing"
    return {
        "score": score, "verdict": verdict, "urls": urls, "sender": info["from"],
        "ips": list(dict.fromkeys(info["ips"])), "services": services,
        "flags": [{"code": c, "title": FLAGS[c][0], "points": FLAGS[c][1], "why": FLAGS[c][2],
                   "action": FLAGS[c][3], "detail": d} for c, d in raised.items()],
    }
