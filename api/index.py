
import os
import re
import ssl
import json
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
    Response,
    render_template,
    render_template_string,
    stream_with_context,
)

# ==================================================
# PROJECT PATHS
# ==================================================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

app = Flask(__name__, template_folder=TEMPLATE_DIR)

# ==================================================
# CONFIGURATION
# ==================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_BODY_LENGTH = 50000
MAX_SUBJECT_LENGTH = 200

try:
    SEND_DELAY_SECONDS = float(
        os.getenv("SEND_DELAY_SECONDS", "2.0")
    )
except (TypeError, ValueError):
    SEND_DELAY_SECONDS = 2.0

SEND_DELAY_SECONDS = max(
    0.0,
    min(SEND_DELAY_SECONDS, 10.0)
)

SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.getenv("LOGIN_PASSWORD", "")

CONFIG_ERRORS = []

if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append(
        "SESSION_SECRET must be at least 32 characters"
    )

if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append(
        "LOGIN_PASSWORD is missing"
    )

app.secret_key = (
    SESSION_SECRET
    if len(SESSION_SECRET) >= 32
    else "invalid-config-set-session-secret"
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


# ==================================================
# JSON STREAM HELPER
# ==================================================

def stream_event(event_type, **data):
    payload = {
        "type": event_type,
        **data
    }

    return json.dumps(payload, ensure_ascii=False) + "\n"


# ==================================================
# AUTHENTICATION HELPERS
# ==================================================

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
        submitted
        and expected
        and secrets.compare_digest(submitted, expected)
    )


def config_error_response():
    return jsonify({
        "ok": False,
        "error": "Server configuration incomplete: "
                 + "; ".join(CONFIG_ERRORS)
    }), 503


# ==================================================
# EMAIL HELPERS
# ==================================================

def valid_email(value):
    value = (value or "").strip()

    return (
        len(value) <= 254
        and bool(EMAIL_RE.fullmatch(value))
    )


def parse_recipients(raw):
    output = []
    seen = set()

    for item in re.split(r"[,;\s]+", raw or ""):
        address = item.strip().lower()

        if address and address not in seen:
            seen.add(address)
            output.append(address)

    return output


def personalize(value, recipient):
    local_part = recipient.split("@", 1)[0]

    name = re.sub(
        r"[^A-Za-z0-9._ -]",
        "",
        local_part
    )

    name = (
        name.replace(".", " ")
        .replace("_", " ")
        .strip()
        or "there"
    )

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


class PlainTextExtractor(HTMLParser):

    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        if data.strip():
            self.parts.append(data.strip())


def html_to_text(value):
    parser = PlainTextExtractor()
    parser.feed(value)
    return "\n".join(parser.parts)


def build_message(
    sender,
    sender_name,
    recipient,
    subject,
    body,
    is_html,
    commercial,
):

    message = EmailMessage()

    message["From"] = formataddr(
        (sender_name, sender)
    )

    message["To"] = recipient
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()

    plain_body = (
        html_to_text(body)
        if is_html
        else body
    )

    html_body = body

    if commercial:

        footer = (
            "\n\n---\n"
            "To stop receiving these emails, "
            "reply with UNSUBSCRIBE."
        )

        plain_body = (plain_body or "") + footer

        if is_html:
            html_body += (
                "<hr><p>To stop receiving these emails, "
                "reply with <strong>UNSUBSCRIBE</strong>.</p>"
            )

        message["List-Unsubscribe"] = (
            f"<mailto:{sender}?subject=unsubscribe>"
        )

    message.set_content(
        plain_body or "Please view this message in an email client."
    )

    if is_html:
        message.add_alternative(
            html_body,
            subtype="html"
        )

    return message


def smtp_error(exc):
    message = str(exc)

    match = re.search(
        r"\b([245]\.\d+\.\d+)\b",
        message
    )

    code = match.group(1) if match else "SMTP_ERROR"

    return f"{code}: {message[:300]}"


# ==================================================
# LOGIN PAGE
# ==================================================

LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Secure Mail Console Login</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f1f4fb;font-family:Arial;
display:flex;align-items:center;justify-content:center;
min-height:100vh;padding:20px}
.card{background:white;padding:30px;border-radius:14px;
width:100%;max-width:380px;box-shadow:0 8px 25px #0001}
h2{color:#102044}
input,button{width:100%;padding:13px;margin-top:14px;
border-radius:8px;box-sizing:border-box}
input{border:1px solid #dce4f2}
button{border:0;background:#3457e5;color:white;
font-weight:bold;cursor:pointer}
.error{background:#fff0f0;color:#b42318;padding:10px;
border-radius:8px;font-size:12px}
</style>
</head>
<body>
<div class="card">
<h2>Secure Mail Console</h2>
<p>Sign in to continue.</p>
{% for message in messages %}
<div class="error">{{ message }}</div>
{% endfor %}
<form method="POST" action="/login">
<input type="hidden" name="csrf_token" value="{{ csrf }}">
<input type="password" name="password"
placeholder="Dashboard password" required>
<button type="submit">Log in</button>
</form>
</div>
</body>
</html>
"""


# ==================================================
# HEALTH CHECK
# ==================================================

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "service": "Secure Mail Console",
        "template_exists": os.path.isfile(
            os.path.join(TEMPLATE_DIR, "index.html")
        ),
        "configuration_ready": not CONFIG_ERRORS,
        "configuration_errors": CONFIG_ERRORS,
        "smtp_host": SMTP_HOST,
        "smtp_port": SMTP_PORT,
        "max_recipients": MAX_RECIPIENTS,
        "send_delay_seconds": SEND_DELAY_SECONDS,
        "live_streaming": True,
    })


# ==================================================
# LOGIN
# ==================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if logged_in():
        return redirect(url_for("home"))

    messages = []

    if request.method == "POST":

        if not verify_csrf():
            messages.append(
                "Security token expired. Refresh and try again."
            )

        elif CONFIG_ERRORS:
            messages.append(
                "Server setup incomplete. Check Vercel environment variables."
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
        messages=messages
    )


# ==================================================
# LOGOUT
# ==================================================

@app.route("/logout", methods=["POST"])
def logout():

    if not verify_csrf():
        return "Invalid security token", 403

    session.clear()

    return redirect(url_for("login"))


# ==================================================
# DASHBOARD
# ==================================================

@app.route("/", methods=["GET"])
def home():

    if not logged_in():
        return redirect(url_for("login"))

    if CONFIG_ERRORS:
        return config_error_response()

    values = {
        "csrf_token": csrf_token(),
        "max_recipients": MAX_RECIPIENTS,
        "default_delay": SEND_DELAY_SECONDS,
    }

    try:
        return render_template(
            "index.html",
            **values
        )

    except Exception:
        logger.exception("Dashboard template loading failed")

        return (
            "Dashboard template error. "
            "Check that templates/index.html exists in your project.",
            500
        )


# ==================================================
# LIVE STREAMING EMAIL SENDER
# ==================================================

@app.route("/send", methods=["POST"])
def send_emails():

    # ----------------------------------------------
    # AUTHENTICATION
    # ----------------------------------------------

    if not logged_in():
        return jsonify({
            "ok": False,
            "error": "Please log in again."
        }), 401

    if CONFIG_ERRORS:
        return config_error_response()

    if not verify_csrf():
        return jsonify({
            "ok": False,
            "error": "Security token expired. Refresh the page."
        }), 403

    # ----------------------------------------------
    # READ FORM DATA BEFORE STREAMING
    # ----------------------------------------------

    sender = request.form.get(
        "sender_email", ""
    ).strip().lower()

    sender_name = request.form.get(
        "sender_name", "Sender"
    ).strip()

    app_password = request.form.get(
        "app_password", ""
    ).replace(" ", "")

    subject_template = request.form.get(
        "subject", ""
    ).strip()

    body_template = request.form.get(
        "body", ""
    )

    recipients_raw = request.form.get(
        "recipients", ""
    )

    is_html = request.form.get("is_html") == "on"
    commercial = request.form.get("commercial") == "on"
    consent = request.form.get("consent") == "on"

    # ----------------------------------------------
    # VALIDATION
    # ----------------------------------------------

    if not valid_email(sender) or not sender.endswith("@gmail.com"):
        return jsonify({
            "ok": False,
            "error": "Enter a valid personal Gmail address."
        }), 400

    if not sender_name or len(sender_name) > 100:
        return jsonify({
            "ok": False,
            "error": "Invalid sender name."
        }), 400

    if not app_password:
        return jsonify({
            "ok": False,
            "error": "Gmail App Password is required."
        }), 400

    if not subject_template or len(subject_template) > MAX_SUBJECT_LENGTH:
        return jsonify({
            "ok": False,
            "error": "Invalid email subject."
        }), 400

    if not body_template.strip() or len(body_template) > MAX_BODY_LENGTH:
        return jsonify({
            "ok": False,
            "error": "Invalid email body."
        }), 400

    if not consent:
        return jsonify({
            "ok": False,
            "error": "Confirm recipient permission before sending."
        }), 400

    all_recipients = parse_recipients(recipients_raw)

    if not all_recipients:
        return jsonify({
            "ok": False,
            "error": "Enter recipient email addresses."
        }), 400

    if len(all_recipients) > MAX_RECIPIENTS:
        return jsonify({
            "ok": False,
            "error": f"Maximum {MAX_RECIPIENTS} recipients per batch."
        }), 400

    invalid = [
        address for address in all_recipients
        if not valid_email(address)
    ]

    if invalid:
        return jsonify({
            "ok": False,
            "error": "Invalid addresses: " + ", ".join(invalid[:8])
        }), 400

    if sender in all_recipients:
        return jsonify({
            "ok": False,
            "error": "Remove sender address from recipients."
        }), 400

    # ----------------------------------------------
    # SPLIT SUPPRESSED AND SENDABLE ADDRESSES
    # ----------------------------------------------

    suppressed = [
        address for address in all_recipients
        if address in SUPPRESSED_EMAILS
    ]

    recipients = [
        address for address in all_recipients
        if address not in SUPPRESSED_EMAILS
    ]

    # ----------------------------------------------
    # STREAM GENERATOR
    # ----------------------------------------------

    @stream_with_context
    def generate():

        sent_count = 0
        failed_count = 0
        suppressed_count = 0

        total_count = len(all_recipients)

        yield stream_event(
            "start",
            total=total_count,
            message="Starting Gmail SMTP connection."
        )

        # Send suppression results to the browser immediately.
        for address in suppressed:

            suppressed_count += 1

            yield stream_event(
                "suppressed",
                email=address,
                accepted=sent_count,
                failed=failed_count,
                suppressed=suppressed_count,
                remaining=(
                    total_count
                    - sent_count
                    - failed_count
                    - suppressed_count
                )
            )

        if not recipients:

            yield stream_event(
                "complete",
                ok=False,
                accepted=0,
                failed=0,
                suppressed=suppressed_count,
                total=total_count,
                message="All addresses are suppressed."
            )
            return

        try:

            context = ssl.create_default_context()

            with smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                context=context,
                timeout=SMTP_TIMEOUT
            ) as server:

                yield stream_event(
                    "status",
                    message="Connected to Gmail SMTP. Authenticating..."
                )

                server.login(
                    sender,
                    app_password
                )

                yield stream_event(
                    "status",
                    message="Gmail authentication successful. Sending..."
                )

                for index, recipient in enumerate(recipients):

                    subject = personalize(
                        subject_template,
                        recipient
                    )

                    body = personalize(
                        body_template,
                        recipient
                    )

                    message = build_message(
                        sender=sender,
                        sender_name=sender_name,
                        recipient=recipient,
                        subject=subject,
                        body=body,
                        is_html=is_html,
                        commercial=commercial
                    )

                    try:

                        # Counter increases only after SMTP accepts
                        # the message without raising an exception.
                        server.send_message(
                            message,
                            from_addr=sender,
                            to_addrs=[recipient]
                        )

                        sent_count += 1

                        yield stream_event(
                            "accepted",
                            email=recipient,
                            accepted=sent_count,
                            failed=failed_count,
                            suppressed=suppressed_count,
                            remaining=(
                                total_count
                                - sent_count
                                - failed_count
                                - suppressed_count
                            ),
                            total=total_count
                        )

                    except smtplib.SMTPResponseException as exc:

                        failed_count += 1

                        yield stream_event(
                            "failed",
                            email=recipient,
                            error=smtp_error(exc),
                            accepted=sent_count,
                            failed=failed_count,
                            suppressed=suppressed_count,
                            remaining=(
                                total_count
                                - sent_count
                                - failed_count
                                - suppressed_count
                            ),
                            total=total_count
                        )

                        error_text = str(exc)

                        if "4.7.28" in error_text:

                            yield stream_event(
                                "stopped",
                                reason=(
                                    "Gmail rate limit detected. "
                                    "Sending stopped. Wait before retrying."
                                ),
                                accepted=sent_count,
                                failed=failed_count,
                                suppressed=suppressed_count
                            )

                            break

                        if 400 <= int(exc.smtp_code) < 500:

                            yield stream_event(
                                "stopped",
                                reason=(
                                    "Temporary SMTP rejection. "
                                    "Sending stopped."
                                ),
                                accepted=sent_count,
                                failed=failed_count,
                                suppressed=suppressed_count
                            )

                            break

                    except Exception as exc:

                        failed_count += 1

                        yield stream_event(
                            "failed",
                            email=recipient,
                            error=smtp_error(exc),
                            accepted=sent_count,
                            failed=failed_count,
                            suppressed=suppressed_count,
                            remaining=(
                                total_count
                                - sent_count
                                - failed_count
                                - suppressed_count
                            ),
                            total=total_count
                        )

                    if index < len(recipients) - 1:
                        time.sleep(SEND_DELAY_SECONDS)

            yield stream_event(
                "complete",
                ok=(sent_count > 0),
                accepted=sent_count,
                failed=failed_count,
                suppressed=suppressed_count,
                total=total_count,
                message=(
                    "Gmail SMTP accepted the listed messages. "
                    "Inbox placement is not confirmed."
                )
            )

        except smtplib.SMTPAuthenticationError:

            yield stream_event(
                "fatal",
                error=(
                    "Gmail authentication failed. "
                    "Check the Gmail App Password."
                ),
                accepted=sent_count,
                failed=failed_count,
                suppressed=suppressed_count
            )

        except smtplib.SMTPResponseException as exc:

            yield stream_event(
                "fatal",
                error=smtp_error(exc),
                accepted=sent_count,
                failed=failed_count,
                suppressed=suppressed_count
            )

        except (smtplib.SMTPException, OSError) as exc:

            logger.exception("SMTP connection error")

            yield stream_event(
                "fatal",
                error=smtp_error(exc),
                accepted=sent_count,
                failed=failed_count,
                suppressed=suppressed_count
            )

        except Exception:

            logger.exception("Unexpected streaming send error")

            yield stream_event(
                "fatal",
                error="Unexpected server error. Check Vercel Runtime Logs.",
                accepted=sent_count,
                failed=failed_count,
                suppressed=suppressed_count
            )

    # ----------------------------------------------
    # RETURN STREAMING RESPONSE
    # ----------------------------------------------

    return Response(
        generate(),
        mimetype="application/x-ndjson",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
        }
    )


# ==================================================
# VERCEL ENTRY POINT
# ==================================================

handler = app
