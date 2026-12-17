
from flask import Flask, send_file, request, jsonify
from urllib.parse import urlparse
import ipaddress
<<<<<<< HEAD
import requests
import socket
=======

>>>>>>> origin/main
app = Flask(__name__)


@app.route("/")
def home():
    return send_file("index.html")
@app.route("/protection")
def protection():
    return send_file("protection.html")
@app.route("/url-scanner")
def url_scanner():
    return send_file("url_scanner.html") 
@app.route("/message-detector")
def message_detector():
    return send_file("message_detector.html")
@app.route("/threat-intelligence")
def threat_intelligence():
    return send_file("threat_intelligence.html")
@app.route("/cyber-academy")
def cyber_academy():
    return send_file("cyber_academy.html")
@app.route("/reports")
def reports():
    return send_file("reports.html")
@app.route("/about")
def about():
    return send_file("about.html")
import socket

@app.route("/website-audit")
def website_audit():
    return send_file("website_audit.html")



@app.route("/audit-website", methods=["POST"])
def audit_website():
    return jsonify({
        "error": "Website Audit is temporarily unavailable while security improvements are in progress."
    }), 503

    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return jsonify({"error": "Invalid website URL"}), 400

    if parsed.username or parsed.password:
        return jsonify({"error": "Credentials in URLs are not allowed"}), 400

    hostname = parsed.hostname

    try:
        addresses = socket.getaddrinfo(hostname, None)

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return jsonify({"error": "Private or local addresses cannot be audited"}), 400

        response = requests.get(
            url,
            timeout=8,
            verify=True,
            allow_redirects=False,
            headers={"User-Agent": "PHISHX-Security-Audit/1.0"}
        )

        headers = response.headers

        checks = []

        if parsed.scheme == "https":
            checks.append({
                "name": "HTTPS Connection",
                "status": "HTTPS enabled"
            })
        else:
            checks.append({
                "name": "HTTPS Connection",
                "status": "Not enabled"
            })

        if parsed.scheme == "https":
            checks.append({
                "name": "SSL Certificate",
                "status": "Certificate validation passed"
            })
        else:
            checks.append({
                "name": "SSL Certificate",
                "status": "Not checked - HTTPS required"
            })

        security_headers = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Content-Type-Options",
            "X-Frame-Options"
        ]

        for header in security_headers:
            checks.append({
                "name": header,
                "status": "Present" if header in headers else "Not detected"
            })

        policy_found = False

        for path in ["/privacy", "/privacy-policy", "/privacy-policy/"]:
            try:
                policy_url = parsed.scheme + "://" + hostname + path

                policy_response = requests.get(
                    policy_url,
                    timeout=5,
                    verify=True,
                    allow_redirects=False,
                    headers={"User-Agent": "PHISHX-Security-Audit/1.0"}
                )

                if policy_response.status_code == 200:
                    policy_found = True
                    break

            except requests.RequestException:
                continue

        checks.append({
            "name": "Privacy Policy",
            "status": "Possible policy page found" if policy_found else "Not detected at common paths"
        })

        return jsonify({
            "checks": checks,
            "note": "These are basic configuration checks. Missing headers or an undetected privacy policy do not automatically mean a website is malicious. Redirects are not followed."
        })

    except requests.exceptions.SSLError:
        return jsonify({"error": "SSL certificate validation failed"}), 400

    except requests.RequestException:
        return jsonify({"error": "Could not connect to this website"}), 400

    except (socket.gaierror, ValueError):
        return jsonify({"error": "Invalid or unreachable website address"}), 400


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json()
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"error": "Please enter a URL"})

    if "://" not in url:
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    score = 0
    reasons = []

    if parsed.scheme != "https":
        score += 20
        reasons.append("HTTPS is missing")

    is_ip = False

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
        score += 30
        reasons.append("IP address used as domain")
    except ValueError:
        pass

    if not is_ip and hostname.count(".") >= 3:
        score += 10
        reasons.append("Too many subdomains")

    if "-" in hostname:
        score += 5
        reasons.append("Hyphen in domain")

    if "@" in url:
        score += 20
        reasons.append("@ symbol found in URL")

    if len(url) > 75:
        score += 10
        reasons.append("URL is too long")

    score = min(score, 100)

    if score >= 50:
        risk = "POTENTIALLY PHISHING"
    elif score >= 25:
        risk = "SUSPICIOUS"
    else:
        risk = "LOW RISK"

    return jsonify({
        "score": score,
        "risk": risk,
        "reasons": reasons
    })


if __name__ == "__main__":
    app.run(debug=False, port=5001)
