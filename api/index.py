
import os
import re
import ssl
import time
import secrets
import smtplib
import logging
from datetime import timedelta
from email.message import EmailMessage
from email.utils import formataddr, make_msgid, formatdate
from html.parser import HTMLParser

from flask import (
    Flask, request, redirect, url_for, session,
    jsonify, render_template, render_template_string
)

# --------------------------------------------------
# PATHS: PROJECT ROOT AND TEMPLATES
# --------------------------------------------------

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

# Explicit template folder fixes Vercel's incorrect default lookup.
app = Flask(__name__, template_folder=TEMPLATE_DIR)

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_BODY_LENGTH = 50000
MAX_SUBJECT_LENGTH = 200

try:
    SEND_DELAY_SECONDS = float(os.getenv("SEND_DELAY_SECONDS", "2.0"))
except (ValueError, TypeError):
    SEND_DELAY_SECONDS = 2.0

SEND_DELAY_SECONDS = max(0.0, min(SEND_DELAY_SECONDS, 10.0))

SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.getenv("LOGIN_PASSWORD", "")

CONFIG_ERRORS = []

if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append("SESSION_SECRET must be at least 32 characters")

if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append("LOGIN_PASSWORD is missing")

# Fallback prevents startup crash. Set a persistent SESSION_SECRET
# in Vercel so sessions remain valid between serverless invocations.
app.secret_key = (
    SESSION_SECRET
    if len(SESSION_SECRET) >= 32
    else secrets.token_hex(32)
)

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

SUPPRESSED_EMAILS = {
    x.strip().lower()
    for x in re.split(
        r"[,;\s]+",
        os.getenv("SUPPRESSED_EMAILS", "")
    )
    if x.strip()
}

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
)

# --------------------------------------------------
# BUILT-IN DASHBOARD FALLBACK
# This works even if Vercel does not package templates/.
# --------------------------------------------------

DASHBOARD_FALLBACK = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gmail Email Sender</title>
<style>
*{box-sizing:border-box}
body{margin:0;padding:24px 14px;background:#f3f5f9;
font-family:Arial,sans-serif;color:#202938}
.container{max-width:850px;margin:auto;background:#fff;padding:26px;
border-radius:14px;box-shadow:0 5px 25px #0000000d}
h1{margin-top:0}
.subtitle,.small{color:#667085;line-height:1.6;font-size:13px}
label{display:block;margin:17px 0 7px;font-weight:600;font-size:14px}
input,textarea{width:100%;padding:12px;border:1px solid #d0d5dd;
border-radius:8px;font-size:14px}
textarea{min-height:130px;resize:vertical}
.check{display:flex;gap:9px;align-items:flex-start;margin-top:16px;
font-size:13px;line-height:1.5}
.check input{width:auto;margin-top:3px}
.check label{margin:0;font-weight:normal}
button{padding:13px 20px;border:0;border-radius:8px;
background:#245fe5;color:#fff;font-weight:bold;cursor:pointer}
button:disabled{opacity:.5}
.logout{background:#e9edf3;color:#333;margin-top:18px}
.notice{background:#fff8e8;border:1px solid #f2d79a;color:#795b17;
padding:13px;border-radius:8px;font-size:13px;line-height:1.5}
.result{display:none;white-space:pre-wrap;overflow-wrap:anywhere;
margin-top:20px;padding:14px;background:#f3f5f9;border-radius:8px;
font-size:13px;line-height:1.6}
.error{border-left:4px solid #d04444}
.success{border-left:4px solid #24945a}
@media(max-width:600px){.container{padding:19px 15px}}
</style>
</head>
<body>
<div class="container">
<h1>Gmail Email Sender</h1>
<p class="subtitle">Permission-based email sending dashboard.</p>

<div class="notice">
<strong>Delivery notice:</strong>
SMTP acceptance does not confirm Inbox placement.
Gmail may deliver messages to Spam, defer, or reject them.
</div>

<form id="emailForm" method="POST" action="/send">
<input type="hidden" name="csrf_token" value="{{ csrf_token }}">

<label>Sender Name</label>
<input name="sender_name" placeholder="Your Name" maxlength="100" required>

<label>Gmail Address</label>
<input type="email" name="sender_email"
placeholder="yourname@gmail.com" required>

<label>Gmail App Password</label>
<input type="password" name="app_password"
placeholder="Gmail App Password" autocomplete="off" required>
<p class="small">Use an App Password, not your normal Gmail password.</p>

<label>Email Subject</label>
<input name="subject" maxlength="200"
placeholder="Email subject" required>

<label>Recipient Emails</label>
<textarea name="recipients"
placeholder="client1@example.com&#10;client2@example.com"
required></textarea>
<p class="small">Maximum {{ max_recipients }} recipients per batch.</p>

<label>Email Message</label>
<textarea name="body"
placeholder="Hello {{ '{{name}}' }},&#10;&#10;Your message here.&#10;&#10;Thank you."
required></textarea>
<p class="small">
Placeholders: {{ '{{name}}' }}, {{ '{{email}}' }},
{{ '{{hi}}' }}, {{ '{{hello}}' }}, {{ '{{thanks}}' }},
{{ '{{ref_code}}' }}
</p>

<div class="check">
<input type="checkbox" name="is_html" id="is_html">
<label for="is_html">Message body contains HTML.</label>
</div>

<div class="check">
<input type="checkbox" name="commercial" id="commercial">
<label for="commercial">
This is a promotional email. Include opt-out information.
</label>
</div>

<div class="check">
<input type="checkbox" name="consent" id="consent" required>
<label for="consent">
I confirm that recipients agreed to receive these emails
and that I will honor unsubscribe requests.
</label>
</div>

<p style="margin-top:22px">
<button type="submit" id="sendBtn">Send Emails</button>
</p>
</form>

<div class="result" id="result"></div>

<form method="POST" action="/logout">
<input type="hidden" name="csrf_token" value="{{ csrf_token }}">
<button class="logout" type="submit">Logout</button>
</form>
</div>

<script>
const form=document.getElementById("emailForm");
const btn=document.getElementById("sendBtn");
const result=document.getElementById("result");

form.addEventListener("submit",async function(e){
    e.preventDefault();

    if(!form.reportValidity()) return;

    if(!confirm("Confirm that all recipients agreed to receive these emails.")) return;

    btn.disabled=true;
    btn.textContent="Sending...";
    result.style.display="block";
    result.className="result";
    result.textContent="Connecting to Gmail...";

    try{
        const response=await fetch("/send",{
            method:"POST",
            body:new FormData(form),
            credentials:"same-origin"
        });

        const data=await response.json();

        if(!response.ok || !data.ok){
            result.className="result error";
            result.textContent=data.error || "Sending failed.";
            return;
        }

        let report="SMTP SENDING REPORT\\n";
        report+="Accepted: "+data.sent_count+"\\n";
        report+="Failed: "+data.failed_count+"\\n";
        report+="Suppressed: "+data.suppressed_count+"\\n\\n";
        report+="Accepted recipients:\\n";
        report+=data.sent.join("\\n") || "None";

        if(data.failed.length){
            report+="\\n\\nFailed recipients:\\n";
            data.failed.forEach(x=>{
                report+=x.email+" - "+x.error+"\\n";
            });
        }

        if(data.stop_reason){
            report+="\\n\\n"+data.stop_reason;
        }

        report+="\\n\\n"+data.message;
        result.className="result success";
        result.textContent=report;

    }catch(err){
        result.className="result error";
        result.textContent="Request failed: "+err.message;
    }finally{
        btn.disabled=false;
        btn.textContent="Send Emails";
    }
});
</script>
</body>
</html>
"""


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def logged_in():
    return session.get("authenticated") is True


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def verify_csrf():
    submitted = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    return bool(
        submitted and expected
        and secrets.compare_digest(submitted, expected)
    )


def valid_email(value):
    value = (value or "").strip()
    return len(value) <= 254 and bool(EMAIL_RE.fullmatch(value))


def parse_recipients(raw):
    found = []
    seen = set()

    for item in re.split(r"[,;\s]+", raw or ""):
        address = item.strip().lower()
        if address and address not in seen:
            seen.add(address)
            found.append(address)

    return found


def personalize(value, recipient):
    local = recipient.split("@", 1)[0]
    name = re.sub(r"[^A-Za-z0-9._ -]", "", local)
    name = name.replace(".", " ").replace("_", " ").strip() or "there"

    replacements = {
        "{{hi}}": "Hi",
        "{{hello}}": "Hello",
        "{{thanks}}": "Thank you",
        "{{name}}": name,
        "{{email}}": recipient,
        "{{ref_code}}": secrets.token_hex(4).upper(),
    }

    for key, replacement in replacements.items():
        value = value.replace(key, replacement)

    return value


class TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        if data.strip():
            self.parts.append(data.strip())


def html_to_text(value):
    parser = TextExtractor()
    parser.feed(value)
    return "\n".join(parser.parts)


def build_message(sender, sender_name, recipient,
                  subject, body, is_html, commercial):

    msg = EmailMessage()
    msg["From"] = formataddr((sender_name, sender))
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid()

    plain_body = html_to_text(body) if is_html else body
    html_body = body

    if commercial:
        footer = (
            "\n\n---\n"
            "To stop receiving these emails, reply with UNSUBSCRIBE."
        )
        plain_body = (plain_body or "") + footer

        if is_html:
            html_body += (
                "<hr><p>To stop receiving these emails, "
                "reply with <strong>UNSUBSCRIBE</strong>.</p>"
            )

        msg["List-Unsubscribe"] = (
            f"<mailto:{sender}?subject=unsubscribe>"
        )

    msg.set_content(plain_body or "Please view this email in an email client.")

    if is_html:
        msg.add_alternative(html_body, subtype="html")

    return msg


def smtp_error(exc):
    text = str(exc)
    match = re.search(r"\b([245]\.\d+\.\d+)\b", text)
    code = match.group(1) if match else "SMTP_ERROR"
    return f"{code}: {text[:300]}"


def config_error_response():
    return jsonify({
        "ok": False,
        "error": "Vercel configuration missing: " + "; ".join(CONFIG_ERRORS)
    }), 503


# --------------------------------------------------
# HEALTH
# --------------------------------------------------

@app.route("/health")
def health():
    return jsonify({
        "ok": True,
        "template_directory": TEMPLATE_DIR,
        "template_directory_exists": os.path.isdir(TEMPLATE_DIR),
        "index_template_exists": os.path.isfile(
            os.path.join(TEMPLATE_DIR, "index.html")
        ),
        "configuration_ready": not CONFIG_ERRORS,
        "configuration_errors": CONFIG_ERRORS,
    })


# --------------------------------------------------
# LOGIN
# --------------------------------------------------

LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in</title>
<style>
body{font-family:Arial;background:#f3f5f9;display:flex;align-items:center;
justify-content:center;min-height:100vh;margin:0;padding:20px}
.card{background:white;padding:30px;border-radius:12px;width:100%;
max-width:380px;box-shadow:0 5px 25px #0001}
input,button{width:100%;padding:13px;margin-top:12px;
border-radius:8px;box-sizing:border-box}
input{border:1px solid #ccc}
button{border:0;background:#245fe5;color:white;font-weight:bold;cursor:pointer}
.error{color:#b42318;background:#fff0f0;padding:10px;border-radius:7px}
</style>
</head>
<body>
<div class="card">
<h2>Sign in</h2>
{% for message in messages %}
<p class="error">{{ message }}</p>
{% endfor %}
<form method="POST" action="/login">
<input type="hidden" name="csrf_token" value="{{ csrf }}">
<input type="password" name="password"
placeholder="Dashboard password" required>
<button type="submit">Login</button>
</form>
</div>
</body>
</html>
"""


@app.route("/login", methods=["GET", "POST"])
def login():
    if logged_in():
        return redirect(url_for("home"))

    messages = []

    if request.method == "POST":
        if not verify_csrf():
            messages.append("Security token expired. Refresh and try again.")

        elif CONFIG_ERRORS:
            messages.append(
                "Server setup incomplete. Check Vercel environment variables."
            )

        elif secrets.compare_digest(
            request.form.get("password", ""),
            LOGIN_PASSWORD
        ):
            session.clear()
            session.permanent = True
            session["authenticated"] = True
            csrf_token()
            return redirect(url_for("home"))

        else:
            messages.append("Incorrect password.")

    return render_template_string(
        LOGIN_HTML,
        csrf=csrf_token(),
        messages=messages
    )


@app.route("/logout", methods=["POST"])
def logout():
    if not verify_csrf():
        return "Invalid security token", 403

    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/", methods=["GET"])
def home():
    if not logged_in():
        return redirect(url_for("login"))

    if CONFIG_ERRORS:
        return config_error_response()

    template_data = {
        "csrf_token": csrf_token(),
        "max_recipients": MAX_RECIPIENTS,
        "default_delay": SEND_DELAY_SECONDS,
    }

    try:
        # Try the actual templates/index.html first.
        return render_template("index.html", **template_data)

    except Exception:
        logger.exception("Dashboard template unavailable; using fallback.")

        # Built-in dashboard ensures the page can still open.
        return render_template_string(
            DASHBOARD_FALLBACK,
            **template_data
        )


# --------------------------------------------------
# SEND
# --------------------------------------------------

@app.route("/send", methods=["POST"])
def send_emails():
    if not logged_in():
        return jsonify({"ok": False, "error": "Please login again."}), 401

    if CONFIG_ERRORS:
        return config_error_response()

    if not verify_csrf():
        return jsonify({
            "ok": False,
            "error": "Security token expired. Refresh the page."
        }), 403

    sender = request.form.get("sender_email", "").strip().lower()
    sender_name = request.form.get("sender_name", "Sender").strip()
    app_password = request.form.get("app_password", "").replace(" ", "")
    subject_template = request.form.get("subject", "").strip()
    body_template = request.form.get("body", "")

    recipients_raw = request.form.get("recipients", "")
    is_html = request.form.get("is_html") == "on"
    commercial = request.form.get("commercial") == "on"
    consent = request.form.get("consent") == "on"

    if not valid_email(sender) or not sender.endswith("@gmail.com"):
        return jsonify({"ok": False, "error": "Enter a valid Gmail address."}), 400

    if not sender_name or len(sender_name) > 100:
        return jsonify({"ok": False, "error": "Invalid sender name."}), 400

    if not app_password:
        return jsonify({"ok": False, "error": "Gmail App Password is required."}), 400

    if not subject_template or len(subject_template) > MAX_SUBJECT_LENGTH:
        return jsonify({"ok": False, "error": "Subject is empty or too long."}), 400

    if not body_template.strip() or len(body_template) > MAX_BODY_LENGTH:
        return jsonify({"ok": False, "error": "Message is empty or too long."}), 400

    if not consent:
        return jsonify({
            "ok": False,
            "error": "Confirm recipients agreed to receive these emails."
        }), 400

    recipients = parse_recipients(recipients_raw)

    if not recipients:
        return jsonify({"ok": False, "error": "Enter recipient addresses."}), 400

    if len(recipients) > MAX_RECIPIENTS:
        return jsonify({
            "ok": False,
            "error": f"Maximum {MAX_RECIPIENTS} recipients per batch."
        }), 400

    invalid = [x for x in recipients if not valid_email(x)]
    if invalid:
        return jsonify({
            "ok": False,
            "error": "Invalid addresses: " + ", ".join(invalid[:10])
        }), 400

    if sender in recipients:
        return jsonify({
            "ok": False,
            "error": "Remove sender address from recipient list."
        }), 400

    suppressed = [x for x in recipients if x in SUPPRESSED_EMAILS]
    recipients = [x for x in recipients if x not in SUPPRESSED_EMAILS]

    if not recipients:
        return jsonify({
            "ok": False,
            "error": "All recipients are suppressed."
        }), 400

    sent = []
    failed = []
    stopped = False
    stop_reason = None

    try:
        context = ssl.create_default_context()

        with smtplib.SMTP_SSL(
            SMTP_HOST,
            SMTP_PORT,
            context=context,
            timeout=SMTP_TIMEOUT
        ) as server:

            server.login(sender, app_password)

            for index, recipient in enumerate(recipients):
                message = build_message(
                    sender=sender,
                    sender_name=sender_name,
                    recipient=recipient,
                    subject=personalize(subject_template, recipient),
                    body=personalize(body_template, recipient),
                    is_html=is_html,
                    commercial=commercial
                )

                try:
                    server.send_message(
                        message,
                        from_addr=sender,
                        to_addrs=[recipient]
                    )
                    sent.append(recipient)

                except smtplib.SMTPResponseException as exc:
                    failed.append({
                        "email": recipient,
                        "error": smtp_error(exc)
                    })

                    error_text = str(exc)

                    if "4.7.28" in error_text:
                        stopped = True
                        stop_reason = (
                            "Gmail rate limit detected. Sending stopped. "
                            "Wait before trying again."
                        )
                        break

                    if 400 <= int(exc.smtp_code) < 500:
                        stopped = True
                        stop_reason = (
                            "Temporary SMTP rejection. Sending stopped."
                        )
                        break

                except Exception as exc:
                    failed.append({
                        "email": recipient,
                        "error": smtp_error(exc)
                    })

                if index < len(recipients) - 1 and not stopped:
                    time.sleep(SEND_DELAY_SECONDS)

    except smtplib.SMTPAuthenticationError:
        return jsonify({
            "ok": False,
            "error": "Gmail authentication failed. Check Gmail App Password."
        }), 401

    except smtplib.SMTPResponseException as exc:
        return jsonify({"ok": False, "error": smtp_error(exc)}), 502

    except (smtplib.SMTPException, OSError) as exc:
        logger.exception("SMTP error")
        return jsonify({"ok": False, "error": smtp_error(exc)}), 502

    except Exception:
        logger.exception("Unexpected sending error")
        return jsonify({
            "ok": False,
            "error": "Unexpected server error. Check Vercel Runtime Logs."
        }), 500

    return jsonify({
        "ok": len(sent) > 0,
        "sent_count": len(sent),
        "failed_count": len(failed),
        "suppressed_count": len(suppressed),
        "sent": sent,
        "failed": failed,
        "suppressed": suppressed,
        "stopped": stopped,
        "stop_reason": stop_reason,
        "message": (
            "Gmail SMTP accepted these messages. "
            "This does not confirm Inbox placement."
        )
    })


# Vercel Python function entry point
handler = app
