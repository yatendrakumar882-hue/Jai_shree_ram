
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
    Flask,
    request,
    redirect,
    url_for,
    session,
    jsonify,
    flash,
    render_template,
    render_template_string,
)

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
except (TypeError, ValueError):
    SEND_DELAY_SECONDS = 2.0

SEND_DELAY_SECONDS = max(0.0, min(SEND_DELAY_SECONDS, 10.0))

SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.getenv("LOGIN_PASSWORD", "")

CONFIG_ERRORS = []

if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append(
        "SESSION_SECRET missing or shorter than 32 characters"
    )

if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append("LOGIN_PASSWORD is missing")

# Temporary fallback prevents application import from crashing.
# Set SESSION_SECRET in Vercel for persistent sessions.
app_secret = SESSION_SECRET if len(SESSION_SECRET) >= 32 else secrets.token_hex(32)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = app_secret

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

SUPPRESSED_EMAILS = {
    item.strip().lower()
    for item in re.split(
        r"[,;\s]+",
        os.getenv("SUPPRESSED_EMAILS", "")
    )
    if item.strip()
}

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
)


# --------------------------------------------------
# LOGIN PAGE FALLBACK
# Does not depend on templates/login.html
# --------------------------------------------------

LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in - Gmail Email Sender</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f3f5f9;font-family:Arial,sans-serif;
display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px}
.card{background:#fff;padding:30px;border-radius:14px;width:100%;
max-width:400px;box-shadow:0 5px 25px rgba(0,0,0,.08)}
h2{margin-top:0}
p{font-size:14px;color:#667085;line-height:1.5}
input{width:100%;padding:13px;border:1px solid #d0d5dd;
border-radius:8px;margin:12px 0;font-size:15px}
button{width:100%;padding:13px;border:0;border-radius:8px;
background:#245fe5;color:white;font-size:15px;font-weight:bold;cursor:pointer}
.error{background:#fff0f0;color:#b42318;padding:11px;border-radius:7px;
font-size:13px;margin:12px 0}
</style>
</head>
<body>
<div class="card">
<h2>Sign in</h2>
<p>Enter your dashboard password to continue.</p>
{% for message in messages %}
<div class="error">{{ message }}</div>
{% endfor %}
<form method="POST" action="/login">
<input type="hidden" name="csrf_token" value="{{ csrf }}">
<input type="password" name="password" placeholder="Dashboard password"
autocomplete="current-password" required>
<button type="submit">Login</button>
</form>
</div>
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

    if not submitted or not expected:
        return False

    return secrets.compare_digest(submitted, expected)


def valid_email(value):
    value = (value or "").strip()

    if len(value) > 254:
        return False

    return bool(EMAIL_RE.fullmatch(value))


def parse_recipients(raw):
    result = []
    seen = set()

    for item in re.split(r"[,;\s]+", raw or ""):
        address = item.strip().lower()

        if address and address not in seen:
            seen.add(address)
            result.append(address)

    return result


def personalize(value, recipient):
    local = recipient.split("@", 1)[0]
    name = re.sub(r"[^A-Za-z0-9._ -]", "", local)
    name = name.replace(".", " ").replace("_", " ").strip()

    if not name:
        name = "there"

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

    def get_text(self):
        return "\n".join(self.parts)


def html_to_text(value):
    parser = TextExtractor()
    parser.feed(value)
    return parser.get_text()


def build_message(
    sender_email,
    sender_name,
    recipient,
    subject,
    body,
    is_html,
    commercial,
):
    msg = EmailMessage()

    msg["From"] = formataddr((sender_name, sender_email))
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid()

    plain_body = html_to_text(body) if is_html else body
    html_body = body

    if commercial:
        footer_text = (
            "\n\n---\n"
            "If you no longer want these emails, reply with "
            "UNSUBSCRIBE."
        )

        plain_body = (plain_body or "") + footer_text

        if is_html:
            html_body += (
                "<hr><p>If you no longer want these emails, "
                "reply with <strong>UNSUBSCRIBE</strong>.</p>"
            )

        msg["List-Unsubscribe"] = (
            f"<mailto:{sender_email}?subject=unsubscribe>"
        )

    msg.set_content(
        plain_body or "Please view this message in an email client."
    )

    if is_html:
        msg.add_alternative(html_body, subtype="html")

    return msg


def smtp_error(exc):
    message = str(exc)
    match = re.search(r"\b([245]\.\d+\.\d+)\b", message)
    code = match.group(1) if match else "SMTP_ERROR"
    return f"{code}: {message[:300]}"


def config_error_response():
    return jsonify({
        "ok": False,
        "error": (
            "Vercel environment configuration is incomplete: "
            + "; ".join(CONFIG_ERRORS)
            + ". Open Vercel Settings > Environment Variables, "
              "add the missing variables, then redeploy."
        )
    }), 503


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "service": "Gmail SMTP Sender",
        "configuration_ready": len(CONFIG_ERRORS) == 0,
        "configuration_errors": CONFIG_ERRORS,
        "smtp_host": SMTP_HOST,
        "smtp_port": SMTP_PORT,
    })


# --------------------------------------------------
# LOGIN
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if logged_in():
        return redirect(url_for("home"))

    messages = []

    if request.method == "POST":
        if not verify_csrf():
            messages.append("Security token expired. Refresh the page.")

        elif CONFIG_ERRORS:
            messages.append(
                "Server configuration is incomplete. "
                "Please contact the administrator."
            )

        else:
            password = request.form.get("password", "")

            if secrets.compare_digest(password, LOGIN_PASSWORD):
                session.clear()
                session.permanent = True
                session["authenticated"] = True
                csrf_token()
                return redirect(url_for("home"))

            messages.append("Incorrect password.")

    return render_template_string(
        LOGIN_HTML,
        csrf=csrf_token(),
        messages=messages,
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

    try:
        return render_template(
            "index.html",
            csrf_token=csrf_token(),
            max_recipients=MAX_RECIPIENTS,
            default_delay=SEND_DELAY_SECONDS,
        )
    except Exception:
        logger.exception("Could not render index.html")
        return (
            "Dashboard template error. Check that "
            "templates/index.html exists in your project.",
            500,
        )


# --------------------------------------------------
# SEND EMAILS
# --------------------------------------------------

@app.route("/send", methods=["POST"])
def send_emails():
    if not logged_in():
        return jsonify({
            "ok": False,
            "error": "Please login again."
        }), 401

    if CONFIG_ERRORS:
        return config_error_response()

    if not verify_csrf():
        return jsonify({
            "ok": False,
            "error": "Security token expired. Refresh the page."
        }), 403

    sender_email = request.form.get("sender_email", "").strip().lower()
    sender_name = request.form.get("sender_name", "Sender").strip()
    app_password = request.form.get("app_password", "").replace(" ", "")
    subject_template = request.form.get("subject", "").strip()
    body_template = request.form.get("body", "")

    recipients_raw = request.form.get("recipients", "")
    is_html = request.form.get("is_html") == "on"
    commercial = request.form.get("commercial") == "on"
    consent = request.form.get("consent") == "on"

    if not valid_email(sender_email) or not sender_email.endswith("@gmail.com"):
        return jsonify({
            "ok": False,
            "error": "Enter a valid personal Gmail address."
        }), 400

    if not sender_name or len(sender_name) > 100:
        return jsonify({
            "ok": False,
            "error": "Enter a valid sender name."
        }), 400

    if not app_password:
        return jsonify({
            "ok": False,
            "error": "Gmail App Password is required."
        }), 400

    if not subject_template or len(subject_template) > MAX_SUBJECT_LENGTH:
        return jsonify({
            "ok": False,
            "error": "Subject is empty or too long."
        }), 400

    if not body_template.strip() or len(body_template) > MAX_BODY_LENGTH:
        return jsonify({
            "ok": False,
            "error": "Message body is empty or too long."
        }), 400

    if not consent:
        return jsonify({
            "ok": False,
            "error": "Confirm recipients agreed to receive these emails."
        }), 400

    recipients = parse_recipients(recipients_raw)

    if not recipients:
        return jsonify({
            "ok": False,
            "error": "Enter at least one recipient."
        }), 400

    if len(recipients) > MAX_RECIPIENTS:
        return jsonify({
            "ok": False,
            "error": f"Maximum {MAX_RECIPIENTS} recipients per batch."
        }), 400

    invalid = [x for x in recipients if not valid_email(x)]

    if invalid:
        return jsonify({
            "ok": False,
            "error": "Invalid email address: " + ", ".join(invalid[:10])
        }), 400

    if sender_email in recipients:
        return jsonify({
            "ok": False,
            "error": "Remove the sender address from recipients."
        }), 400

    suppressed = [x for x in recipients if x in SUPPRESSED_EMAILS]
    recipients = [x for x in recipients if x not in SUPPRESSED_EMAILS]

    if not recipients:
        return jsonify({
            "ok": False,
            "error": "All recipients are on the suppression list."
        }), 400

    sent = []
    failed = []
    stopped = False
    stop_reason = None

    context = ssl.create_default_context()

    try:
        with smtplib.SMTP_SSL(
            SMTP_HOST,
            SMTP_PORT,
            context=context,
            timeout=SMTP_TIMEOUT,
        ) as server:

            server.login(sender_email, app_password)

            for index, recipient in enumerate(recipients):
                subject = personalize(subject_template, recipient)
                body = personalize(body_template, recipient)

                message = build_message(
                    sender_email=sender_email,
                    sender_name=sender_name,
                    recipient=recipient,
                    subject=subject,
                    body=body,
                    is_html=is_html,
                    commercial=commercial,
                )

                try:
                    server.send_message(
                        message,
                        from_addr=sender_email,
                        to_addrs=[recipient],
                    )
                    sent.append(recipient)

                except smtplib.SMTPResponseException as exc:
                    failed.append({
                        "email": recipient,
                        "error": smtp_error(exc),
                    })

                    error_text = str(exc)

                    if "4.7.28" in error_text:
                        stopped = True
                        stop_reason = (
                            "Gmail rate limit detected. Sending stopped. "
                            "Wait at least 10 minutes before trying again."
                        )
                        break

                    if 400 <= int(exc.smtp_code) < 500:
                        stopped = True
                        stop_reason = (
                            "Temporary Gmail rejection. Sending stopped "
                            "to avoid repeated retries."
                        )
                        break

                except Exception as exc:
                    failed.append({
                        "email": recipient,
                        "error": smtp_error(exc),
                    })

                if index < len(recipients) - 1 and not stopped:
                    time.sleep(SEND_DELAY_SECONDS)

    except smtplib.SMTPAuthenticationError:
        return jsonify({
            "ok": False,
            "error": (
                "Gmail authentication failed. Check your Gmail address "
                "and App Password."
            )
        }), 401

    except smtplib.SMTPResponseException as exc:
        return jsonify({
            "ok": False,
            "error": smtp_error(exc)
        }), 502

    except (smtplib.SMTPException, OSError) as exc:
        logger.exception("SMTP connection error")
        return jsonify({
            "ok": False,
            "error": smtp_error(exc)
        }), 502

    except Exception:
        logger.exception("Unexpected email sending error")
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
            "Gmail SMTP accepted the listed messages. "
            "This does not confirm Inbox placement."
        ),
    })


# --------------------------------------------------
# VERCEL ENTRY POINT
# --------------------------------------------------

handler = app
