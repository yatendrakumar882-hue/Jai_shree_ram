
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
    render_template,
    render_template_string,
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
# HTML TO PLAIN TEXT
# ==================================================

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


# ==================================================
# EMAIL MESSAGE BUILDER
# ==================================================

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
        plain_body
        or "Please view this message in an email client."
    )

    if is_html:
        message.add_alternative(
            html_body,
            subtype="html"
        )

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
        "service": "Secure Mail Console",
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
    # FORM DATA
    # ----------------------------------------------

    sender = request.form.get(
        "sender_email",
        ""
    ).strip().lower()

    sender_name = request.form.get(
        "sender_name",
        "Sender"
    ).strip()

    app_password = request.form.get(
        "app_password",
        ""
    ).replace(" ", "")

    subject_template = request.form.get(
        "subject",
        ""
    ).strip()

    body_template = request.form.get(
        "body",
        ""
    )

    recipients_raw = request.form.get(
        "recipients",
        ""
    )

    is_html = (
        request.form.get("is_html") == "on"
    )

    commercial = (
        request.form.get("commercial") == "on"
    )

    consent = (
        request.form.get("consent") == "on"
    )

    # ----------------------------------------------
    # VALIDATION
    # ----------------------------------------------

    if (
        not valid_email(sender)
        or not sender.endswith("@gmail.com")
    ):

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

    if (
        not subject_template
        or len(subject_template) > MAX_SUBJECT_LENGTH
    ):

        return jsonify({
            "ok": False,
            "error": "Subject is empty or too long."
        }), 400

    if (
        not body_template.strip()
        or len(body_template) > MAX_BODY_LENGTH
    ):

        return jsonify({
            "ok": False,
            "error": "Message body is empty or too long."
        }), 400

    if not consent:

        return jsonify({
            "ok": False,
            "error": (
                "Confirm that recipients agreed to receive these emails."
            )
        }), 400

    recipients = parse_recipients(
        recipients_raw
    )

    if not recipients:

        return jsonify({
            "ok": False,
            "error": "Enter recipient email addresses."
        }), 400

    if len(recipients) > MAX_RECIPIENTS:

        return jsonify({
            "ok": False,
            "error": (
                f"Maximum {MAX_RECIPIENTS} recipients per batch."
            )
        }), 400

    invalid = [
        address
        for address in recipients
        if not valid_email(address)
    ]

    if invalid:

        return jsonify({
            "ok": False,
            "error": (
                "Invalid addresses: "
                + ", ".join(invalid[:8])
            )
        }), 400

    if sender in recipients:

        return jsonify({
            "ok": False,
            "error": (
                "Remove the sender address from recipients."
            )
        }), 400

    # ----------------------------------------------
    # SUPPRESSION
    # ----------------------------------------------

    suppressed = [
        address
        for address in recipients
        if address in SUPPRESSED_EMAILS
    ]

    recipients = [
        address
        for address in recipients
        if address not in SUPPRESSED_EMAILS
    ]

    if not recipients:

        return jsonify({
            "ok": False,
            "error": "All recipients are on the suppression list."
        }), 400

    # ----------------------------------------------
    # SEND THROUGH ONE SMTP CONNECTION
    # ----------------------------------------------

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
            timeout=SMTP_TIMEOUT,
        ) as server:

            server.login(
                sender,
                app_password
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
                    commercial=commercial,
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
                            "Gmail rate limit detected. "
                            "Sending stopped. Wait before trying again."
                        )

                        break

                    if 400 <= int(exc.smtp_code) < 500:

                        stopped = True

                        stop_reason = (
                            "Temporary Gmail SMTP rejection. "
                            "Sending stopped."
                        )

                        break

                except Exception as exc:

                    failed.append({
                        "email": recipient,
                        "error": smtp_error(exc)
                    })

                if (
                    index < len(recipients) - 1
                    and not stopped
                ):

                    time.sleep(
                        SEND_DELAY_SECONDS
                    )

    # ----------------------------------------------
    # AUTHENTICATION ERRORS
    # ----------------------------------------------

    except smtplib.SMTPAuthenticationError:

        return jsonify({
            "ok": False,
            "error": (
                "Gmail authentication failed. "
                "Check your Gmail App Password."
            )
        }), 401

    # ----------------------------------------------
    # SMTP ERRORS
    # ----------------------------------------------

    except smtplib.SMTPResponseException as exc:

        return jsonify({
            "ok": False,
            "error": smtp_error(exc)
        }), 502

    except (
        smtplib.SMTPException,
        OSError
    ) as exc:

        logger.exception(
            "SMTP connection error"
        )

        return jsonify({
            "ok": False,
            "error": smtp_error(exc)
        }), 502

    except Exception:

        logger.exception(
            "Unexpected email sending error"
        )

        return jsonify({
            "ok": False,
            "error": (
                "Unexpected server error. "
                "Check Vercel Runtime Logs."
            )
        }), 500

    # ----------------------------------------------
    # RESULT
    # ----------------------------------------------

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
        )

    })


# ==================================================
# VERCEL ENTRY POINT
# ==================================================

handler = app
