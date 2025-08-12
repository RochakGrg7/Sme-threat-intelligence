import os, re, io, csv, requests
from flask import session
from functools import wraps
import os
import json
from flask import Flask, render_template, request, redirect, url_for, flash, send_file
from dotenv import load_dotenv
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.units import cm
import ipaddress, requests
import smtplib, ssl
from email.message import EmailMessage

SMTP_HOST = os.getenv("SMTP_HOST")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER")
SMTP_PASS = os.getenv("SMTP_PASS")
ALERT_TO  = os.getenv("ALERT_TO")
ALERT_FROM = os.getenv("ALERT_FROM", SMTP_USER)

def send_email_alert(subject: str, body: str) -> bool:
    if not (SMTP_HOST and SMTP_PORT and SMTP_USER and SMTP_PASS and ALERT_TO and ALERT_FROM):
        # Email not configured; just skip quietly
        return False
    try:
        msg = EmailMessage()
        msg["From"] = ALERT_FROM
        msg["To"] = ALERT_TO
        msg["Subject"] = subject
        msg.set_content(body)

        context = ssl.create_default_context()
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as s:
            s.starttls(context=context)
            s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)
        return True
    except Exception as e:
        print("Email send failed:", e)
        return False


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False

def shodan_lookup(ioc: str):
    if not is_ip(ioc):
        return {"ok": False, "skip": True, "reason": "Not an IP"}
    if not SHODAN_API_KEY:
        return {"ok": False, "skip": True, "reason": "No Shodan key"}

    try:
        r = requests.get(
            f"https://api.shodan.io/shodan/host/{ioc}",
            params={"key": SHODAN_API_KEY},
            timeout=6
        )
        if r.status_code == 404:
            return {"ok": True, "summary": {"ip": ioc, "port_count": 0, "open_ports": [], "vuln_count": 0}, "raw": {}}
        r.raise_for_status()
        data = r.json()
        summary = {
            "ip": ioc,
            "org": data.get("org"),
            "country": data.get("country_name"),
            "port_count": len(data.get("ports", [])),
            "open_ports": data.get("ports", []),
            "vuln_count": len(data.get("vulns", {}) if isinstance(data.get("vulns"), dict) else []),
            "last_update": data.get("last_update"),
        }
        return {"ok": True, "summary": summary, "raw": data}
    except requests.Timeout:
        return {"ok": False, "error": "Shodan timeout", "detail": None}
    except Exception as e:
        return {"ok": False, "error": f"Shodan error: {e}", "detail": None}

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET", "fallback_secret")
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

import sqlite3
import os

DB_FILE = "history.db"

# Create table if not exists
def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ioc TEXT NOT NULL,
                    threat_score TEXT,
                    date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )''')
    conn.commit()
    conn.close()

def _label_rank(label: str) -> int:
    """
    Lower number = worse.
    Malicious (0) < Suspicious (1) < Harmless (2)
    """
    order = {"Malicious": 0, "Suspicious": 1, "Harmless": 2}
    return order.get(label, 2)

def evaluate_alert(ioc, label, score):
    con = sqlite3.connect(DB_FILE)
    cur = con.cursor()

    # Check last known state for this IOC
    cur.execute(
        "SELECT new_label, new_score FROM alerts WHERE ioc = ? "
        "ORDER BY created_at DESC LIMIT 1",
        (ioc,),
    )
    row = cur.fetchone()

    # If status changed or score increased significantly
    if not row or row[0] != label or score > row[1]:
        cur.execute(
            "INSERT INTO alerts (ioc, old_label, new_label, old_score, new_score, created_at) "
            "VALUES (?, ?, ?, ?, ?, datetime('now'))",
            (ioc, row[0] if row else None, label, row[1] if row else None, score),
        )
        con.commit()
        con.close()

        # Optional email
        try:
            subj = f"[SME Threat Intel] {ioc} changed: {(row[0] if row else 'None')} → {label}"
            body = (
                f"IOC: {ioc}\n"
                f"Old: {(row[0] if row else 'None')} (score {(row[1] if row else 'None')})\n"
                f"New: {label} (score {score})\n"
                f"Time: now (UTC)\n"
                f"Link: http://127.0.0.1:5000/alerts"
            )
            send_email_alert(subj, body)
        except Exception as e:
            print("Alert email error:", e)

        return True   # <— inside the function

    con.close()
    return False      # <— inside the function


init_db()

app.secret_key = "dev"  # ok for local dev

VT_HEADERS = {"x-apikey": VT_API_KEY}

DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
HASH_RE = re.compile(r"^[A-Fa-f0-9]{32}$|^[A-Fa-f0-9]{40}$|^[A-Fa-f0-9]{64}$")

# ---------------- VirusTotal ----------------
def vt_lookup(ioc: str):
    if DOMAIN_RE.match(ioc):
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    elif IP_RE.match(ioc):
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif HASH_RE.match(ioc):
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    else:
        return {"error": "Unsupported IOC format (use domain, IPv4, or hash)"}

    r = requests.get(url, headers=VT_HEADERS, timeout=30)
    if r.status_code == 200:
        data = r.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        verdict = {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
        }
        return {"ok": True, "verdict": verdict, "raw": data}
    else:
        try:
            j = r.json()
        except Exception:
            j = {"detail": r.text}
        return {"error": f"VT HTTP {r.status_code}", "detail": j}

# ---------------- Shodan (IP only) ----------------
def shodan_lookup(ioc: str):
    if not IP_RE.match(ioc):
        return {"skip": True, "reason": "Shodan is IP-only"}
    if not SHODAN_API_KEY:
        return {"error": "Missing SHODAN_API_KEY in .env"}
    url = f"https://api.shodan.io/shodan/host/{ioc}?key={SHODAN_API_KEY}"
    r = requests.get(url, timeout=30)
    if r.status_code == 200:
        data = r.json()
        summary = {
            "ip": data.get("ip_str"),
            "org": data.get("org"),
            "country": data.get("country_name"),
            "open_ports": sorted(data.get("ports", [])),
            "port_count": len(data.get("ports", [])),
            "last_update": data.get("last_update"),
            "vuln_count": len(data.get("vulns", {})) if isinstance(data.get("vulns"), dict) else 0,
        }
        return {"ok": True, "summary": summary, "raw": data}
    else:
        try:
            j = r.json()
        except Exception:
            j = {"detail": r.text}
        return {"error": f"Shodan HTTP {r.status_code}", "detail": j}

# ---------------- AbuseIPDB (IP only) ----------------
def abuseipdb_lookup(ioc: str):
    if not IP_RE.match(ioc):
        return {"skip": True, "reason": "AbuseIPDB is IP-only"}
    if not ABUSEIPDB_API_KEY:
        return {"error": "Missing ABUSEIPDB_API_KEY in .env"}
    url = "https://api.abuseipdb.com/api/v2/check"
    params = {"ipAddress": ioc, "maxAgeInDays": 90}
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    r = requests.get(url, headers=headers, params=params, timeout=30)
    if r.status_code == 200:
        data = r.json()
        d = data.get("data", {})
        summary = {
            "ip": d.get("ipAddress"),
            "abuseConfidenceScore": d.get("abuseConfidenceScore", 0),  # 0-100
            "totalReports": d.get("totalReports", 0),
            "country": d.get("countryCode"),
            "usageType": d.get("usageType"),
            "isp": d.get("isp"),
        }
        return {"ok": True, "summary": summary, "raw": data}
    else:
        try:
            j = r.json()
        except Exception:
            j = {"detail": r.text}
        return {"error": f"AbuseIPDB HTTP {r.status_code}", "detail": j}

# ---------------- Threat Score ----------------
def combine_threat_score(vt, shodan, abuse):
    """Return score 0-100 and label: Safe / Suspicious / Malicious."""
    score = 0

    # VT weight
    if vt and vt.get("ok"):
        v = vt["verdict"]
        if v.get("malicious", 0) >= 1:
            score += 60
        score += min(30, v.get("suspicious", 0) * 5)

    # AbuseIPDB weight (scale to 40 max)
    if abuse and abuse.get("ok"):
        score += int(0.4 * abuse["summary"].get("abuseConfidenceScore", 0))

    # Shodan weight
    if shodan and shodan.get("ok"):
        port_count = shodan["summary"].get("port_count", 0)
        vuln_count = shodan["summary"].get("vuln_count", 0)
        if port_count > 10:
            score += 10
        elif port_count > 0:
            score += 5
        if vuln_count > 0:
            score += 15

    score = max(0, min(100, score))
    if score >= 60:
        label = "Malicious"
    elif score >= 30:
        label = "Suspicious"
    else:
        label = "Safe"
    return {"score": score, "label": label}

def compute_threat(vt_result, shodan_result, abuseipdb_result):
    """
    Combine VT, Shodan, and AbuseIPDB into a single 0–100 score and label.
    Expects the same structures you already pass to the template:
      - vt_result = {"ok": True, "verdict": {"malicious":..,"suspicious":..,"harmless":..,"undetected":..}, ...}
      - shodan_result = {"ok": True, "summary": {"vuln_count": int, "port_count": int, ...}, ...}
      - abuseipdb_result = {"ok": True, "summary": {"abuseConfidenceScore": int, ...}, ...}
    Returns: {"label": "Harmless|Suspicious|Malicious", "score": int}
    """
    score = 0

    # ---- VirusTotal (weight: up to ~50 points) ----
    if vt_result and vt_result.get("ok") and "verdict" in vt_result:
        v = vt_result["verdict"]
        mal = int(v.get("malicious", 0))
        susp = int(v.get("suspicious", 0))
        # simple mapping: each malicious engine weighs 3, suspicious weighs 1
        vt_score = mal * 3 + susp * 1
        vt_score = min(vt_score, 50)  # cap
        score += vt_score

    # ---- Shodan (weight: up to ~30 points) ----
    if shodan_result and shodan_result.get("ok") and "summary" in shodan_result:
        s = shodan_result["summary"]
        vuln_count = int(s.get("vuln_count", 0))
        port_count = int(s.get("port_count", s.get("open_ports_count", 0)))
        shodan_score = vuln_count * 6 + min(port_count, 10)  # open ports add small risk
        shodan_score = min(shodan_score, 30)
        score += shodan_score

    # ---- AbuseIPDB (weight: up to ~30 points) ----
    if abuseipdb_result and abuseipdb_result.get("ok") and "summary" in abuseipdb_result:
        a = abuseipdb_result["summary"]
        abuse = int(a.get("abuseConfidenceScore", 0))  # 0–100
        abuse_score = int(abuse * 0.3)  # scale to max 30
        score += abuse_score

    # clamp 0..100
    score = max(0, min(int(score), 100))

    # label bands
    if score >= 70:
        label = "Malicious"
    elif score >= 40:
        label = "Suspicious"
    else:
        label = "Harmless"

    return {"label": label, "score": score}


# ---------------- Routes ----------------

import re, sqlite3, requests

IPV4_RE = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')

def cache_geo(ioc):
    if not IPV4_RE.match(ioc):
        return

    conn = sqlite3.connect("history.db")
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS ip_geo (
          ip TEXT PRIMARY KEY,
          lat REAL,
          lon REAL,
          country TEXT,
          last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    if cur.execute("SELECT 1 FROM ip_geo WHERE ip=?", (ioc,)).fetchone():
        conn.close()
        return

    lat = lon = country = None
    try:
        r = requests.get(f"https://ipapi.co/{ioc}/json/", timeout=6)
        if r.ok:
            j = r.json()
            lat = j.get("latitude")
            lon = j.get("longitude")
            country = j.get("country_name")
    except:
        pass

    if lat is None or lon is None:
        try:
            r = requests.get(f"http://ip-api.com/json/{ioc}", timeout=6)
            if r.ok and r.json().get("status") == "success":
                j = r.json()
                lat = j.get("lat")
                lon = j.get("lon")
                country = j.get("country")
        except:
            pass

    if lat is not None and lon is not None:
        cur.execute(
            "INSERT OR REPLACE INTO ip_geo(ip, lat, lon, country) VALUES (?, ?, ?, ?)",
            (ioc, lat, lon, country or "")
        )
        conn.commit()

    conn.close()


@app.route("/geojson")
@login_required
def geojson():
    conn = sqlite3.connect("history.db")
    rows = conn.execute("SELECT ip, lat, lon, country FROM ip_geo").fetchall()
    conn.close()
    features = []
    for ip, lat, lon, country in rows:
        if lat is None or lon is None:
            continue
        features.append({
            "type": "Feature",
            "properties": {"ip": ip, "country": country},
            "geometry": {"type": "Point", "coordinates": [lon, lat]}
        })
    return {"type": "FeatureCollection", "features": features}

@app.route("/regeo")
@login_required
def regeo():
    ip = (request.args.get("ip") or "").strip()
    if not ip:
        return {"ok": False, "error": "missing ip"}, 400
    cache_geo(ip)
    return {"ok": True, "ip": ip}

@app.route("/", methods=["GET", "POST"], endpoint="home")
@login_required
def index():
    vt_result = None
    shodan_result = None
    abuseipdb_result = None
    threat = None
    ioc = ""

    if request.method == "POST":
        ioc = request.form.get("ioc", "").strip()
        if not ioc:
            flash("Please enter an IOC.", "warning")
            return redirect(url_for("index"))

        # Lookups (keep your own helpers / keys as you already had)
        vt_result = vt_lookup(ioc) if VT_API_KEY else {"ok": False, "error": "Missing VT key"}
        # Only run IP services for IPs
        if is_ip(ioc):
            shodan_result   = shodan_lookup(ioc) if SHODAN_API_KEY else {"ok": False, "skip": True, "reason": "No Shodan key"}
            abuseipdb_result = abuseipdb_lookup(ioc) if ABUSEIPDB_API_KEY else {"ok": False, "skip": True, "reason": "No AbuseIPDB key"}
        else:
            shodan_result   = {"ok": False, "skip": True, "reason": "Not an IP"}
            abuseipdb_result = {"ok": False, "skip": True, "reason": "Not an IP"}

        # Combine to a threat dict: {"label": "...", "score": 0..100}
        threat = compute_threat(vt_result, shodan_result, abuseipdb_result)

        # 1) Save to history
        conn = sqlite3.connect(DB_FILE)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO history(ioc, threat_score, date) VALUES (?, ?, CURRENT_TIMESTAMP)",
            (ioc, json.dumps(threat))
        )
        conn.commit()
        conn.close()

        # 2) Create alert if risk increased
        if threat:
            alert_created = evaluate_alert(ioc, threat["label"], threat["score"])
            if alert_created:
                flash(f"⚠️ ALERT: {ioc} escalated to {threat['label']} ({threat['score']}/100)", "warning")

        # 3) Cache geolocation
        cache_geo(ioc)

    # 4) Render page (for GET or POST)
    return render_template(
        "index.html",
        ioc=ioc,
        threat=threat,
        vt_result=vt_result,
        shodan_result=shodan_result,
        abuseipdb_result=abuseipdb_result
    )

@app.route("/export", methods=["POST"])
def export():
    ioc = request.form.get("ioc", "").strip()
    fmt = request.form.get("format", "csv")

    # fresh lookups for export
    vt_result = vt_lookup(ioc)
    shodan_result = shodan_lookup(ioc)
    abuseipdb_result = abuseipdb_lookup(ioc)
    threat = combine_threat_score(vt_result, shodan_result, abuseipdb_result)

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["IOC", "ThreatLabel", "ThreatScore"])
        writer.writerow([ioc, threat["label"], threat["score"]])

        if vt_result and vt_result.get("ok"):
            v = vt_result["verdict"]
            writer.writerow([])
            writer.writerow(["VirusTotal", "malicious", "suspicious", "harmless", "undetected"])
            writer.writerow(["VT", v.get("malicious",0), v.get("suspicious",0),
                             v.get("harmless",0), v.get("undetected",0)])

        if shodan_result and shodan_result.get("ok"):
            s = shodan_result["summary"]
            writer.writerow([])
            writer.writerow(["Shodan", "IP", "Org", "Country", "OpenPorts", "VulnCount", "LastSeen"])
            writer.writerow(["Shodan", s.get("ip"), s.get("org"), s.get("country"),
                             " ".join(map(str, s.get("open_ports",[]))), s.get("vuln_count"), s.get("last_update")])

        if abuseipdb_result and abuseipdb_result.get("ok"):
            a = abuseipdb_result["summary"]
            writer.writerow([])
            writer.writerow(["AbuseIPDB", "Score%", "TotalReports", "ISP", "UsageType", "Country"])
            writer.writerow(["AbuseIPDB", a.get("abuseConfidenceScore",0), a.get("totalReports",0),
                             a.get("isp"), a.get("usageType"), a.get("country")])

        mem = io.BytesIO(output.getvalue().encode("utf-8"))
        mem.seek(0)
        return send_file(mem, mimetype="text/csv", as_attachment=True,
                         download_name=f"{ioc.replace('/','_')}_report.csv")

    # PDF
    mem = io.BytesIO()
    c = canvas.Canvas(mem, pagesize=A4)
    width, height = A4
    x, y = 2*cm, height - 2*cm

    def line(text, step=0.7*cm, font="Helvetica", size=11):
        nonlocal y
        c.setFont(font, size)
        c.drawString(x, y, str(text))
        y -= step

    line("SME Threat Intelligence Report", size=14, font="Helvetica-Bold")
    line(f"IOC: {ioc}")
    line(f"Threat: {threat['label']} ({threat['score']}/100)")
    line("")

    line("VirusTotal", font="Helvetica-Bold")
    if vt_result and vt_result.get("ok"):
        v = vt_result["verdict"]
        line(f"  Malicious: {v.get('malicious',0)}  Suspicious: {v.get('suspicious',0)}  "
             f"Harmless: {v.get('harmless',0)}  Undetected: {v.get('undetected',0)}")
    else:
        line("  (No data)")

    line("")
    line("Shodan", font="Helvetica-Bold")
    if shodan_result and shodan_result.get("ok"):
        s = shodan_result["summary"]
        line(f"  Org: {s.get('org')}  Country: {s.get('country')}")
        line(f"  Open ports: {', '.join(map(str, s.get('open_ports', [])))}")
        line(f"  Vulnerabilities: {s.get('vuln_count')}  Last seen: {s.get('last_update')}")
    else:
        line("  (No data)")

    line("")
    line("AbuseIPDB", font="Helvetica-Bold")
    if abuseipdb_result and abuseipdb_result.get("ok"):
        a = abuseipdb_result["summary"]
        line(f"  Abuse Confidence: {a.get('abuseConfidenceScore',0)}%  Reports: {a.get('totalReports',0)}")
        line(f"  ISP: {a.get('isp')}  Usage: {a.get('usageType')}  Country: {a.get('country')}")
    else:
        line("  (No data)")

    c.showPage()
    c.save()
    mem.seek(0)
    return send_file(mem, mimetype="application/pdf", as_attachment=True,
                     download_name=f"{ioc.replace('/','_')}_report.pdf")
@app.get("/alerts/test-email")
@login_required
def test_email():
    ok = send_email_alert("[SME Threat Intel] Test email", "If you see this, email is configured.")
    flash("Test email sent." if ok else "Email not configured or failed.", "info")
    return redirect(url_for("alerts"))

@app.route("/dashboard")
@login_required
def dashboard():
    conn = sqlite3.connect("history.db")
    c = conn.cursor()

    # counts for pie chart
    c.execute("""
        SELECT
          SUM(CASE WHEN threat_score LIKE 'Malicious%' THEN 1 ELSE 0 END),
          SUM(CASE WHEN threat_score LIKE 'Suspicious%' THEN 1 ELSE 0 END),
          SUM(CASE WHEN threat_score LIKE 'Harmless%'   THEN 1 ELSE 0 END)
        FROM history
    """)
    row = c.fetchone() or (0, 0, 0)
    malicious_count = row[0] or 0
    suspicious_count = row[1] or 0
    harmless_count  = row[2] or 0

    # top 10 iocs list (for the right-hand panel)
    c.execute("""
        SELECT ioc, COUNT(*) AS cnt
        FROM history
        GROUP BY ioc
        ORDER BY cnt DESC
        LIMIT 10
    """)
    top_iocs = c.fetchall()

    # markers for the map
    c.execute("""
        SELECT ip, lat, lon
        FROM ip_geo
        WHERE lat IS NOT NULL AND lon IS NOT NULL
    """)
    ip_locations = [{"ip": ip, "lat": lat, "lon": lon} for ip, lat, lon in c.fetchall()]

    conn.close()

    return render_template(
        "dashboard.html",
        malicious_count=malicious_count,
        suspicious_count=suspicious_count,
        harmless_count=harmless_count,
        top_iocs=top_iocs,
        ip_locations=ip_locations,  # used by the map JS
    )
  

if __name__ == "__main__":
    app.run()
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        if (
            username == os.getenv("ADMIN_USER", "admin")
            and password == os.getenv("ADMIN_PASS", "password")
        ):
            session["logged_in"] = True
            return redirect(url_for("home"))
        else:
            flash("Invalid username or password", "danger")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("you have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/history")
@login_required
def history():
        conn = sqlite3.connect(DB_FILE)
        conn.row_factory = sqlite3.Row
        cursor  = conn.cursor()
        cursor.execute("SELECT id, ioc, threat_score, date FROM history ORDER BY date DESC")
        rows = cursor.fetchall()
        conn.close()
        return render_template("history.html", history=rows)

@app.route("/alerts")
def alerts():
    con = sqlite3.connect(DB_FILE)
    cur = con.cursor()
    cur.execute("SELECT id, ioc, old_label, new_label, old_score, new_score, created_at FROM alerts ORDER BY created_at DESC")
    alerts = cur.fetchall()
    con.close()
    return render_template("alerts.html", alerts=alerts)

@app.route('/trigger_alert', methods=['POST'])
def trigger_alert():
    ioc = request.form['ioc']
    # Call your alert function here
    send_email_alert("Manual Alert Triggered", f"IOC: {ioc} was manually triggered for alert")
    flash(f"Alert sent for {ioc}")
    return redirect('/')


@app.route("/delete_history/<int:history_id>", methods=["POST"])
@login_required
def delete_history(history_id):
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("DELETE FROM history WHERE id = ?", (history_id,))
    conn.commit()
    conn.close()
    flash("History entry deleted.", "success")
    return redirect(url_for("history"))


import csv, io
from flask import Response

def _parse_iocs(text: str) -> list[str]:
    lines = (text or "").splitlines()
    return [ln.strip() for ln in lines if ln.strip()]

@app.route("/bulk", methods=["GET", "POST"])
@login_required
def bulk():
    results = []
    error = None

    if request.method == "POST":
        # 1) collect IOCs from textarea
        txt_iocs = _parse_iocs(request.form.get("ioc_list", ""))

        # 2) collect IOCs from uploaded CSV (any column; we take first column by default)
        file = request.files.get("csv_file")
        file_iocs = []
        if file and file.filename:
            try:
                data = file.read().decode("utf-8", errors="ignore")
                reader = csv.reader(io.StringIO(data))
                for row in reader:
                    if not row:
                        continue
                    val = (row[0] or "").strip()
                    if val:
                        file_iocs.append(val)
            except Exception as e:
                error = f"Could not read CSV: {e}"

        iocs = txt_iocs + file_iocs
        iocs = [i for i in iocs if i]  # de-dup lightly but keep order
        seen = set()
        iocs = [x for x in iocs if not (x in seen or seen.add(x))]

        if not iocs and not error:
            error = "Please paste IOCs or upload a CSV."

        # 3) process each IOC with your existing lookups
        for ioc in iocs:
            try:
                vt = vt_lookup(ioc)
                sh = shodan_lookup(ioc)
                ab = abuseipdb_lookup(ioc)
                threat = combine_threat_score(vt, sh, ab)

                # save into history like the single-lookup flow
                conn = sqlite3.connect("history.db")
                conn.execute(
                    "INSERT INTO history (ioc, threat_score) VALUES (?, ?)",
                    (ioc, f"{threat['label']} ({threat['score']}/100)")
                )
                conn.commit()
                conn.close()

                # try to cache geo for IPs
                cache_geo(ioc)

                results.append({
                    "ioc": ioc,
                    "label": threat["label"],
                    "score": threat["score"],
                    "vt_mal": (vt.get("verdict", {}) or {}).get("malicious", 0) if vt.get("ok") else None,
                    "vt_susp": (vt.get("verdict", {}) or {}).get("suspicious", 0) if vt.get("ok") else None,
                    "vt_harm": (vt.get("verdict", {}) or {}).get("harmless", 0) if vt.get("ok") else None,
                    "abuse_score": (ab.get("summary", {}) or {}).get("abuseConfidenceScore") if ab.get("ok") else None,
                    "shodan_ports": (sh.get("summary", {}) or {}).get("open_ports") if sh.get("ok") else None,
                })
            except Exception as e:
                results.append({
                    "ioc": ioc, "label": "Error", "score": 0,
                    "error": str(e)
                })

        # store results so we can export CSV
        session["bulk_results"] = results

    return render_template("bulk.html", results=results, error=error)

@app.route("/bulk/csv")
@login_required
def bulk_csv():
    rows = session.get("bulk_results", [])
    if not rows:
        return redirect(url_for("bulk"))

    # make a CSV in-memory
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["IOC", "Label", "Score", "VT Malicious", "VT Suspicious", "VT Harmless", "AbuseIPDB score", "Shodan open_ports"])
    for r in rows:
        writer.writerow([
            r.get("ioc"),
            r.get("label"),
            r.get("score"),
            r.get("vt_mal"),
            r.get("vt_susp"),
            r.get("vt_harm"),
            r.get("abuse_score"),
            r.get("shodan_ports"),
        ])
    buf.seek(0)
    return Response(
        buf.read(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=bulk_results.csv"}
    )


