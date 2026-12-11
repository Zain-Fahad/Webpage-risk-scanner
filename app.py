from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from flask import Flask, render_template, request
import requests

app = Flask(__name__)

URGENCY_PHRASES = [
    "act now",
    "expires in",
    "hurry",
    "last chance",
    "account suspended",
    "verify immediately",
    "within 24 hours",
]

RISKY_EXTENSIONS = (".exe", ".msi", ".bat", ".cmd", ".scr", ".apk", ".zip", ".rar", ".iso")


def analyze_url(target_url: str):
    findings = []
    score = 0

    parsed = urlparse(target_url)
    if parsed.scheme not in ("http", "https"):
        return {
            "url": target_url,
            "score": 0,
            "level": "Invalid",
            "findings": ["URL must start with http:// or https://."],
        }

    if parsed.scheme == "http":
        score += 20
        findings.append("Uses unencrypted HTTP instead of HTTPS (+20).")

    host = parsed.hostname or ""
    if host.replace(".", "").isdigit():
        score += 25
        findings.append("Uses a raw IP address instead of a domain name (+25).")

    if len(target_url) > 90:
        score += 10
        findings.append("Unusually long URL string (+10).")

    try:
        resp = requests.get(
            target_url,
            timeout=6,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (RiskScannerMVP/1.0)"},
        )
    except requests.RequestException as exc:
        return {
            "url": target_url,
            "score": min(score + 15, 100),
            "level": "Unreachable / Caution",
            "findings": findings + [f"Could not fetch page cleanly: {exc}"],
        }

    if len(resp.history) >= 2:
        score += 15 * len(resp.history)
        chain = " -> ".join([h.url for h in resp.history] + [resp.url])
        findings.append(f"Multiple redirects detected ({len(resp.history)}): {chain}")

    soup = BeautifulSoup(resp.text, "html.parser")
    visible_text = soup.get_text(" ", strip=True).lower()

    matched_urgency = [p for p in URGENCY_PHRASES if p in visible_text]
    if matched_urgency:
        score += 20
        findings.append(f"Urgency/pressure wording found: {', '.join(matched_urgency)} (+20).")

    timer_nodes = soup.find_all(
        lambda tag: tag.name in ("div", "span", "p", "time")
        and any(
            k in " ".join(tag.get("class", []) + [tag.get("id", "")]).lower()
            for k in ("timer", "countdown", "clock", "expire")
        )
    )
    if timer_nodes:
        score += 15
        findings.append(f"Detected {len(timer_nodes)} potential countdown/timer UI element(s) (+15).")

    final_host = urlparse(resp.url).hostname or ""
    for form in soup.find_all("form"):
        action = form.get("action", "").strip()
        resolved_action = urljoin(resp.url, action) if action else resp.url
        action_host = urlparse(resolved_action).hostname or ""
        if action_host and final_host and action_host != final_host:
            score += 25
            findings.append(f"Form submits data to an external domain: {action_host} (+25).")

    risky_links = []
    for link in soup.find_all("a", href=True):
        href_full = urljoin(resp.url, link["href"]).lower()
        path_only = urlparse(href_full).path
        if path_only.endswith(RISKY_EXTENSIONS):
            risky_links.append(href_full)

    if risky_links:
        score += 25
        findings.append(
            f"Found {len(risky_links)} direct download link(s) to executable/archive files (+25)."
        )

    score = min(score, 100)
    if score >= 60:
        level = "High Risk"
    elif score >= 30:
        level = "Medium Risk"
    else:
        level = "Low Risk"

    if not findings:
        findings.append("No major heuristic red flags detected on initial scan.")

    return {
        "url": resp.url,
        "score": score,
        "level": level,
        "findings": findings,
    }


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None

    if request.method == "POST":
        raw_url = request.form.get("url", "").strip()
        if not raw_url:
            error = "Please enter a URL to scan."
        else:
            if not raw_url.startswith(("http://", "https://")):
                raw_url = "https://" + raw_url
            result = analyze_url(raw_url)

    return render_template("index.html", result=result, error=error)


if __name__ == "__main__":
    app.run(debug=True)