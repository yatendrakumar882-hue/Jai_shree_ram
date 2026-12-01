
import os
import re
import ssl
import time
import secrets
import smtplib
import logging
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed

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
    render_template,
    render_template_string,
    Response,
    stream_with_context,
)

# ==================================================
# PROJECT PATHS
# ==================================================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

app = Flask(
    __name__,
    template_folder=TEMPLATE_DIR,
)

# ==================================================
# CONFIGURATION
# ==================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_PARALLEL_SENDS = 6  # Exactly two independent SMTP sessions per batch
MAX_BODY_LENGTH = 50000
MAX_SUBJECT_LENGTH = 200

try:
    SEND_DELAY_SECONDS = float(
        os.getenv("SEND_DELAY_SECONDS", "2.0")
    )
except (ValueError, TypeError):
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

# Do not generate a random secret on every request.
# Set SESSION_SECRET in Vercel environment variables.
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

# Best-effort cancellation registry. On Vercel serverless, separate requests
# may run on different instances; see the cancellation limitation in the UI.
ACTIVE_JOBS = {}
ACTIVE_JOBS_LOCK = threading.Lock()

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


def valid_email(value):
    value = (value or "").strip()

    if len(value) > 254:
        return False

    return bool(EMAIL_RE.fullmatch(value))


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

    if not submitted or not expected:
        return False

    return secrets.compare_digest(
        submitted,
        expected
    )


def config_error_response():
    return jsonify({
        "ok": False,
        "error": (
            "Server configuration incomplete: "
            + "; ".join(CONFIG_ERRORS)
        )
    }), 503


# ==================================================
# LOGIN HTML
# ==================================================

LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Secure Mail Console Login</title>

<style>
* {
    box-sizing: border-box;
}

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

h2 {
    margin-top: 0;
    color: #102044;
}

p {
    color: #7483a1;
    font-size: 13px;
}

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

        <input
            type="hidden"
            name="csrf_token"
            value="{{ csrf }}"
        >

        <input
            type="password"
            name="password"
            placeholder="Dashboard password"
            autocomplete="current-password"
            required
        >

        <button type="submit">
            Log in
        </button>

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
# PLAIN-TEXT EMAIL MESSAGE BUILDER
# ==================================================

URL_RE = re.compile(
    r"(?i)(?:https?://|www\.)\S+|<\s*a\b|href\s*=|mailto:"
)

def build_message(sender, sender_name, recipient, subject, body):
    """Build a plain-text email. No HTML, tracking pixel, URL, or auto footer is added."""
    message = EmailMessage()
    message["From"] = formataddr((sender_name, sender))
    message["To"] = recipient
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()
    message.set_content(body, subtype="plain", charset="utf-8")
    return message


# ==================================================
# SMTP ERROR HANDLER
# ==================================================

def smtp_error(exc):

    message = str(exc)

    match = re.search(
        r"\b([245]\.\d+\.\d+)\b",
        message
    )

    code = (
        match.group(1)
        if match
        else "SMTP_ERROR"
    )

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
        "auto_links_added": False,
        "template_directory": TEMPLATE_DIR,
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
# LOGIN ROUTE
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

            password = request.form.get(
                "password",
                ""
            )

            if secrets.compare_digest(
                password,
                LOGIN_PASSWORD
            ):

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
# LOGOUT ROUTE
# ==================================================

@app.route("/logout", methods=["POST"])
def logout():

    if not verify_csrf():
        return "Invalid security token", 403

    session.clear()

    return redirect(url_for("login"))


# ==================================================
# DASHBOARD ROUTE
# ==================================================

@app.route("/", methods=["GET"])
def home():

    if not logged_in():
        return redirect(url_for("login"))

    if CONFIG_ERRORS:
        return config_error_response()

    template_values = {
        "csrf_token": csrf_token(),
        "max_recipients": MAX_RECIPIENTS,
        "default_delay": SEND_DELAY_SECONDS,
    }

    try:

        return render_template(
            "index.html",
            **template_values
        )

    except Exception:

        logger.exception(
            "Could not load templates/index.html"
        )

        return (
            "Dashboard template could not be loaded. "
            "Check that templates/index.html exists in the "
            "project root and is included in the Vercel deployment.",
            500
        )


# ==================================================
# SEND EMAILS ROUTE
# ==================================================

@app.route("/send", methods=["POST"])
def send_emails():
    if not logged_in():
        return jsonify({"ok": False, "error": "Please log in again."}), 401
    if CONFIG_ERRORS:
        return config_error_response()
    if not verify_csrf():
        return jsonify({"ok": False, "error": "Security token expired. Refresh the page."}), 403

    sender = request.form.get("sender_email", "").strip().lower()
    sender_name = request.form.get("sender_name", "Sender").strip()
    app_password = request.form.get("app_password", "").replace(" ", "")
    subject_template = request.form.get("subject", "").strip()
    body_template = request.form.get("body", "")
    recipients_raw = request.form.get("recipients", "")
    consent = request.form.get("consent") == "on"

    # Validate before streaming starts so HTTP errors retain their status codes.
    if not valid_email(sender) or not sender.endswith("@gmail.com"):
        return jsonify({"ok": False, "error": "Enter a valid personal Gmail address."}), 400
    if not sender_name or len(sender_name) > 100 or any(c in sender_name for c in "\r\n"):
        return jsonify({"ok": False, "error": "Invalid sender name."}), 400
    if not app_password:
        return jsonify({"ok": False, "error": "Gmail App Password is required."}), 400
    if not subject_template or len(subject_template) > MAX_SUBJECT_LENGTH or any(c in subject_template for c in "\r\n"):
        return jsonify({"ok": False, "error": "Subject is empty, too long, or contains an invalid line break."}), 400
    if not body_template.strip() or len(body_template) > MAX_BODY_LENGTH:
        return jsonify({"ok": False, "error": "Message body is empty or too long."}), 400
    if URL_RE.search(body_template):
        return jsonify({"ok": False, "error": "This clean-text sender does not allow URLs, HTML links, or mailto links in the message body."}), 400
    if not consent:
        return jsonify({"ok": False, "error": "Confirm that recipients agreed to receive these emails."}), 400

    recipients = parse_recipients(recipients_raw)
    if not recipients:
        return jsonify({"ok": False, "error": "Enter recipient email addresses."}), 400
    if len(recipients) > MAX_RECIPIENTS:
        return jsonify({"ok": False, "error": f"Maximum {MAX_RECIPIENTS} recipients per batch."}), 400
    invalid = [address for address in recipients if not valid_email(address)]
    if invalid:
        return jsonify({"ok": False, "error": "Invalid addresses: " + ", ".join(invalid[:8])}), 400
    if sender in recipients:
        return jsonify({"ok": False, "error": "Remove the sender address from recipients."}), 400

    suppressed = [address for address in recipients if address in SUPPRESSED_EMAILS]
    recipients = [address for address in recipients if address not in SUPPRESSED_EMAILS]
    if not recipients:
        return jsonify({"ok": False, "error": "All recipients are on the suppression list."}), 400

    total_count = len(recipients)
    suppressed_count = len(suppressed)
    job_id = request.form.get("job_id", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,80}", job_id):
        return jsonify({"ok": False, "error": "Invalid sending job ID. Refresh and try again."}), 400
    cancel_event = threading.Event()
    with ACTIVE_JOBS_LOCK:
        ACTIVE_JOBS[job_id] = cancel_event

    def send_one_email(recipient):
        """Send one message using its own SMTP connection (SMTP objects are not thread-safe)."""
        try:
            message = build_message(
                sender=sender,
                sender_name=sender_name,
                recipient=recipient,
                subject=personalize(subject_template, recipient),
                body=personalize(body_template, recipient),
            )
            if URL_RE.search(message.get_content()):
                return {"email": recipient, "ok": False, "error": "Personalized message contains a URL or link."}
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(
                SMTP_HOST, SMTP_PORT, context=context, timeout=SMTP_TIMEOUT
            ) as smtp:
                smtp.login(sender, app_password)
                smtp.send_message(message, from_addr=sender, to_addrs=[recipient])
            return {"email": recipient, "ok": True}
        except smtplib.SMTPAuthenticationError:
            return {
                "email": recipient,
                "ok": False,
                "error": "Gmail authentication failed. Check the Gmail App Password.",
                "fatal": True,
            }
        except smtplib.SMTPResponseException as exc:
            return {
                "email": recipient,
                "ok": False,
                "error": smtp_error(exc),
                "temporary": 400 <= int(getattr(exc, "smtp_code", 0)) < 500,
            }
        except Exception as exc:
            logger.exception("SMTP send failed for a recipient")
            return {"email": recipient, "ok": False, "error": smtp_error(exc)}

    def generate():
        import json
        sent, failed = [], []
        accepted_count = failed_count = 0
        stopped = False
        user_cancelled = False

        def emit(payload):
            return json.dumps(payload, ensure_ascii=False) + "\n"

        full_total = total_count + suppressed_count
        yield emit({
            "type": "start", "total": full_total, "accepted": 0,
            "failed": 0, "suppressed": suppressed_count,
            "parallel": MAX_PARALLEL_SENDS,
            "message": "Starting up to two parallel plain-text Gmail SMTP sends per batch...",
        })
        for address in suppressed:
            yield emit({
                "type": "suppressed", "email": address,
                "accepted": 0, "failed": 0, "suppressed": suppressed_count,
            })

        yield emit({
            "type": "status",
            "message": "Each batch sends up to 2 emails at the same time. Waiting for both before the next batch.",
        })

        # Each batch has two separate SMTP connections. A single smtplib
        # connection is deliberately never shared between threads.
        for batch_start in range(0, len(recipients), MAX_PARALLEL_SENDS):
            if cancel_event.is_set():
                stopped = True
                user_cancelled = True
                break
            batch = recipients[batch_start:batch_start + MAX_PARALLEL_SENDS]
            batch_results = []
            try:
                with ThreadPoolExecutor(max_workers=MAX_PARALLEL_SENDS) as pool:
                    futures = [pool.submit(send_one_email, address) for address in batch]
                    for future in as_completed(futures):
                        result = future.result()
                        batch_results.append(result)
                        if result["ok"]:
                            sent.append(result["email"])
                            accepted_count += 1
                            yield emit({
                                "type": "accepted", "email": result["email"],
                                "accepted": accepted_count, "failed": failed_count,
                                "suppressed": suppressed_count, "total": full_total,
                                "batch": (batch_start // MAX_PARALLEL_SENDS) + 1,
                            })
                        else:
                            failed.append({"email": result["email"], "error": result["error"]})
                            failed_count += 1
                            yield emit({
                                "type": "failed", "email": result["email"],
                                "error": result["error"], "accepted": accepted_count,
                                "failed": failed_count, "suppressed": suppressed_count,
                                "total": full_total,
                            })
                            if result.get("temporary") or result.get("fatal"):
                                stopped = True

                # An in-flight pair is allowed to finish. Cancellation takes
                # effect before another pair starts, avoiding partial SMTP writes.
                if cancel_event.is_set():
                    stopped = True
                    user_cancelled = True
                if stopped:
                    reason = (
                        "Stop requested. The current pair finished; no further batch was started."
                        if user_cancelled
                        else (
                            "Gmail authentication failed. Check the App Password."
                            if any(r.get("fatal") for r in batch_results)
                            else "Gmail temporarily rejected a message or applied a rate limit. Sending stopped; wait and check account limits before retrying."
                        )
                    )
                    yield emit({
                        "type": "stopped", "reason": reason,
                        "accepted": accepted_count, "failed": failed_count,
                        "suppressed": suppressed_count,
                    })
                    break

            except Exception:
                logger.exception("Unexpected batch processing error")
                yield emit({
                    "type": "fatal", "error": "Unexpected server error while processing a batch. Check Vercel Runtime Logs.",
                    "accepted": accepted_count, "failed": failed_count,
                    "suppressed": suppressed_count,
                })
                return

            if batch_start + MAX_PARALLEL_SENDS < len(recipients) and SEND_DELAY_SECONDS:
                if cancel_event.wait(SEND_DELAY_SECONDS):
                    stopped = True
                    user_cancelled = True
                    break

        yield emit({
            "type": "complete", "ok": True, "accepted": accepted_count,
            "failed": failed_count, "suppressed": suppressed_count,
            "sent": sent, "failed_recipients": failed, "stopped": stopped,
            "user_cancelled": user_cancelled,
            "parallel": MAX_PARALLEL_SENDS,
            "message": "Gmail SMTP accepted the listed messages. Inbox placement is not confirmed.",
        })
        with ACTIVE_JOBS_LOCK:
            ACTIVE_JOBS.pop(job_id, None)

    response = Response(stream_with_context(generate()), mimetype="application/x-ndjson")
    response.headers["Cache-Control"] = "no-cache, no-transform"
    response.headers["X-Accel-Buffering"] = "no"
    return response


# ==================================================
# STOP SENDING REQUEST
# ==================================================

@app.route("/stop", methods=["POST"])
def stop_sending():
    if not logged_in():
        return jsonify({"ok": False, "error": "Please log in again."}), 401
    if not verify_csrf():
        return jsonify({"ok": False, "error": "Security token expired. Refresh the page."}), 403

    job_id = request.form.get("job_id", "").strip()
    with ACTIVE_JOBS_LOCK:
        cancel_event = ACTIVE_JOBS.get(job_id)
        if cancel_event is None:
            return jsonify({
                "ok": False,
                "error": "Active job was not found on this server instance. Keep waiting for the sending result; do not start a duplicate batch yet."
            }), 409
        cancel_event.set()

    return jsonify({
        "ok": True,
        "message": "Stop requested. The current pair may finish; no next pair will start on this instance."
    })


# ==================================================
# VERCEL ENTRY POINT
# ==================================================

handler = app
