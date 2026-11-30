import os
import re
import ssl
import time
import json
import secrets
import smtplib
import logging
from datetime import timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
from email.message import EmailMessage
from email.utils import formataddr, make_msgid, formatdate

from flask import (
    Flask, request, redirect, url_for, session, jsonify,
    render_template, render_template_string, Response,
    stream_with_context
)

# ==================================================
# APP CONFIGURATION
# ==================================================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

app = Flask(__name__, template_folder=TEMPLATE_DIR)

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_PARALLEL_SENDS = 2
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
    CONFIG_ERRORS.append("SESSION_SECRET must be at least 32 characters")

if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append("LOGIN_PASSWORD is missing")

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

# ==================================================
# SUPPRESSION LIST
# ==================================================

SUPPRESSED_EMAILS = {
    item.strip().lower()
    for item in re.split(
        r"[,;\s]+",
        os.getenv("SUPPRESSED_EMAILS", "")
    )
    if item.strip()
}

# ==================================================
# EMAIL VALIDATION
# ==================================================

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
)

URL_RE = re.compile(
    r"(?i)(?:https?://|www\.)\S+|<\s*a\b|href\s*=|mailto:"
)


def valid_email(value):
    value = (value or "").strip()
    return len(value) <= 254 and bool(EMAIL_RE.fullmatch(value))


def parse_recipients(raw):
    recipients = []
    seen = set()

    for item in re.split(r"[,;\s]+", raw or ""):
        address = item.strip().lower()

        if address and address not in seen:
            seen.add(address)
            recipients.append(address)

    return recipients


# ==================================================
# AUTHENTICATION AND CSRF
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
        "error": "Server configuration incomplete: " + "; ".join(CONFIG_ERRORS)
    }), 503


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
* { box-sizing: border-box; }
body {
    margin: 0;
    background: #f1f4fb;
    font-family: Arial, sans-serif;
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
    padding: 20px;
}
.card {
    background: white;
    padding: 30px;
    border-radius: 14px;
    width: 100%;
    max-width: 380px;
    box-shadow: 0 8px 25px rgba(0,0,0,.08);
}
h2 { margin-top: 0; color: #102044; }
p { color: #7483a1; font-size: 13px; }
input {
    width: 100%;
    padding: 13px;
    margin-top: 14px;
    border: 1px solid #dce4f2;
    border-radius: 8px;
    font-size: 14px;
}
button {
    width: 100%;
    padding: 13px;
    margin-top: 14px;
    border: 0;
    border-radius: 8px;
    background: #3457e5;
    color: white;
    font-weight: bold;
    cursor: pointer;
}
.error {
    background: #fff0f0;
    color: #b42318;
    padding: 10px;
    border-radius: 8px;
    font-size: 12px;
}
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
        <input
            type="password"
            name="password"
            placeholder="Dashboard password"
            autocomplete="current-password"
            required
        >
        <button type="submit">Log in</button>
    </form>
</div>
</body>
</html>
"""


# ==================================================
# PERSONALIZATION
# ==================================================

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


# ==================================================
# PLAIN TEXT MESSAGE BUILDER
# ==================================================

def build_message(sender, sender_name, recipient, subject, body):
    message = EmailMessage()

    message["From"] = formataddr((sender_name, sender))
    message["To"] = recipient
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()

    # Plain text only. No HTML, tracking pixel, or automatic footer.
    message.set_content(
        body,
        subtype="plain",
        charset="utf-8"
    )

    return message


# ==================================================
# SMTP ERROR HANDLING
# ==================================================

def smtp_error(exc):
    message = str(exc)

    match = re.search(
        r"\b([245]\.\d+\.\d+)\b",
        message
    )

    code = match.group(1) if match else "SMTP_ERROR"

    return f"{code}: {message[:300]}"


# ==================================================
# HEALTH CHECK
# ==================================================

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "service": "Secure Mail Console - Plain Text",
        "message_mode": "plain_text_only",
        "automatic_links": False,
        "template_exists": os.path.isfile(
            os.path.join(TEMPLATE_DIR, "index.html")
        ),
        "configuration_ready": not CONFIG_ERRORS,
        "configuration_errors": CONFIG_ERRORS,
        "smtp_host": SMTP_HOST,
        "smtp_port": SMTP_PORT,
        "max_recipients": MAX_RECIPIENTS,
        "send_delay_seconds": SEND_DELAY_SECONDS,
        "max_parallel_sends": MAX_PARALLEL_SENDS,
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
                "Server configuration incomplete. "
                "Check Vercel environment variables."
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

    try:
        return render_template(
            "index.html",
            csrf_token=csrf_token(),
            max_recipients=MAX_RECIPIENTS,
            default_delay=SEND_DELAY_SECONDS
        )

    except Exception:
        logger.exception("Could not load templates/index.html")

        return (
            "Dashboard template could not be loaded. "
            "Check that templates/index.html exists in the project.",
            500
        )


# ==================================================
# SEND ONE EMAIL
# ==================================================

def send_one_email(sender, sender_name, app_password,
                   recipient, subject_template, body_template):

    try:
        subject = personalize(subject_template, recipient)
        body = personalize(body_template, recipient)

        if URL_RE.search(subject) or URL_RE.search(body):
            return {
                "email": recipient,
                "ok": False,
                "error": "Personalized message contains a URL or link."
            }

        message = build_message(
            sender=sender,
            sender_name=sender_name,
            recipient=recipient,
            subject=subject,
            body=body
        )

        context = ssl.create_default_context()

        # Each worker owns its own SMTP connection.
        with smtplib.SMTP_SSL(
            SMTP_HOST,
            SMTP_PORT,
            context=context,
            timeout=SMTP_TIMEOUT
        ) as smtp:

            smtp.login(sender, app_password)

            smtp.send_message(
                message,
                from_addr=sender,
                to_addrs=[recipient]
            )

        return {
            "email": recipient,
            "ok": True
        }

    except smtplib.SMTPAuthenticationError:
        return {
            "email": recipient,
            "ok": False,
            "fatal": True,
            "error": "Gmail authentication failed. Check the Gmail App Password."
        }

    except smtplib.SMTPResponseException as exc:
        code = int(getattr(exc, "smtp_code", 0))

        return {
            "email": recipient,
            "ok": False,
            "temporary": 400 <= code < 500,
            "error": smtp_error(exc)
        }

    except Exception as exc:
        logger.exception("SMTP send failed for a recipient")

        return {
            "email": recipient,
            "ok": False,
            "error": smtp_error(exc)
        }


# ==================================================
# SEND ROUTE
# ==================================================

@app.route("/send", methods=["POST"])
def send_emails():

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

    consent = request.form.get("consent") == "on"

    # Validate sender.
    if not valid_email(sender) or not sender.endswith("@gmail.com"):
        return jsonify({
            "ok": False,
            "error": "Enter a valid personal Gmail address."
        }), 400

    if (
        not sender_name
        or len(sender_name) > 100
        or any(c in sender_name for c in "\r\n")
    ):
        return jsonify({
            "ok": False,
            "error": "Invalid sender name."
        }), 400

    if not app_password:
        return jsonify({
            "ok": False,
            "error": "Gmail App Password is required."
        }), 400

    if (
        not subject_template
        or len(subject_template) > MAX_SUBJECT_LENGTH
        or any(c in subject_template for c in "\r\n")
    ):
        return jsonify({
            "ok": False,
            "error": "Subject is empty, too long, or contains an invalid line break."
        }), 400

    if not body_template.strip() or len(body_template) > MAX_BODY_LENGTH:
        return jsonify({
            "ok": False,
            "error": "Message body is empty or too long."
        }), 400

    if URL_RE.search(subject_template) or URL_RE.search(body_template):
        return jsonify({
            "ok": False,
            "error": "Links and URLs are not allowed in this plain-text sender."
        }), 400

    if not consent:
        return jsonify({
            "ok": False,
            "error": "Confirm that recipients agreed to receive these emails."
        }), 400

    recipients = parse_recipients(recipients_raw)

    if not recipients:
        return jsonify({
            "ok": False,
            "error": "Enter recipient email addresses."
        }), 400

    if len(recipients) > MAX_RECIPIENTS:
        return jsonify({
            "ok": False,
            "error": f"Maximum {MAX_RECIPIENTS} recipients per batch."
        }), 400

    invalid = [
        address for address in recipients
        if not valid_email(address)
    ]

    if invalid:
        return jsonify({
            "ok": False,
            "error": "Invalid addresses: " + ", ".join(invalid[:8])
        }), 400

    if sender in recipients:
        return jsonify({
            "ok": False,
            "error": "Remove the sender address from recipients."
        }), 400

    suppressed = [
        address for address in recipients
        if address in SUPPRESSED_EMAILS
    ]

    recipients = [
        address for address in recipients
        if address not in SUPPRESSED_EMAILS
    ]

    if not recipients:
        return jsonify({
            "ok": False,
            "error": "All recipients are on the suppression list."
        }), 400

    total_count = len(recipients) + len(suppressed)

    # --------------------------------------------------
    # STREAMING PROGRESS
    # --------------------------------------------------

    def generate():

        accepted_count = 0
        failed_count = 0
        sent = []
        failed = []
        stopped = False

        def emit(payload):
            return json.dumps(
                payload,
                ensure_ascii=False
            ) + "\n"

        yield emit({
            "type": "start",
            "total": total_count,
            "accepted": 0,
            "failed": 0,
            "suppressed": len(suppressed),
            "parallel": MAX_PARALLEL_SENDS,
            "message": "Starting email sending."
        })

        for address in suppressed:
            yield emit({
                "type": "suppressed",
                "email": address,
                "accepted": 0,
                "failed": 0,
                "suppressed": len(suppressed),
                "total": total_count
            })

        yield emit({
            "type": "status",
            "message": "Sending up to two emails together in each batch."
        })

        # Two independent SMTP connections per batch.
        for batch_start in range(
            0,
            len(recipients),
            MAX_PARALLEL_SENDS
        ):

            batch = recipients[
                batch_start:batch_start + MAX_PARALLEL_SENDS
            ]

            batch_results = []

            try:
                with ThreadPoolExecutor(
                    max_workers=MAX_PARALLEL_SENDS
                ) as pool:

                    futures = [
                        pool.submit(
                            send_one_email,
                            sender,
                            sender_name,
                            app_password,
                            address,
                            subject_template,
                            body_template
                        )
                        for address in batch
                    ]

                    for future in as_completed(futures):
                        result = future.result()
                        batch_results.append(result)

                        if result["ok"]:
                            sent.append(result["email"])
                            accepted_count += 1

                            yield emit({
                                "type": "accepted",
                                "email": result["email"],
                                "accepted": accepted_count,
                                "failed": failed_count,
                                "suppressed": len(suppressed),
                                "total": total_count,
                                "batch": (
                                    batch_start // MAX_PARALLEL_SENDS
                                ) + 1
                            })

                        else:
                            failed.append({
                                "email": result["email"],
                                "error": result["error"]
                            })

                            failed_count += 1

                            yield emit({
                                "type": "failed",
                                "email": result["email"],
                                "error": result["error"],
                                "accepted": accepted_count,
                                "failed": failed_count,
                                "suppressed": len(suppressed),
                                "total": total_count
                            })

                            if (
                                result.get("temporary")
                                or result.get("fatal")
                            ):
                                stopped = True

                # Wait for both emails in the current batch to finish.
                # Stop before launching another batch after a temporary
                # Gmail rejection or authentication failure.
                if stopped:
                    authentication_failed = any(
                        result.get("fatal")
                        for result in batch_results
                    )

                    reason = (
                        "Gmail authentication failed. Check the App Password."
                        if authentication_failed
                        else
                        "Gmail temporarily rejected a message or applied a rate limit. Sending stopped. Check account limits before retrying."
                    )

                    yield emit({
                        "type": "stopped",
                        "reason": reason,
                        "accepted": accepted_count,
                        "failed": failed_count,
                        "suppressed": len(suppressed)
                    })

                    break

            except Exception:
                logger.exception("Unexpected batch processing error")

                yield emit({
                    "type": "fatal",
                    "error": "Unexpected server error. Check Vercel Runtime Logs.",
                    "accepted": accepted_count,
                    "failed": failed_count,
                    "suppressed": len(suppressed)
                })

                return

            # Keep the existing delay between batches.
            if (
                batch_start + MAX_PARALLEL_SENDS < len(recipients)
                and SEND_DELAY_SECONDS > 0
            ):
                time.sleep(SEND_DELAY_SECONDS)

        yield emit({
            "type": "complete",
            "ok": True,
            "accepted": accepted_count,
            "failed": failed_count,
            "suppressed": len(suppressed),
            "sent": sent,
            "failed_recipients": failed,
            "stopped": stopped,
            "parallel": MAX_PARALLEL_SENDS,
            "message": (
                "SMTP accepted messages are listed. "
                "Inbox placement is not confirmed."
            )
        })

    response = Response(
        stream_with_context(generate()),
        mimetype="application/x-ndjson"
    )

    response.headers["Cache-Control"] = "no-cache, no-transform"
    response.headers["X-Accel-Buffering"] = "no"

    return response


# ==================================================
# VERCEL ENTRY POINT
# ==================================================

handler = app
