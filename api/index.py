
import os
import re
import ssl
import time
import secrets
import smtplib
import logging
import html
from datetime import timedelta
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from html.parser import HTMLParser
from concurrent.futures import ThreadPoolExecutor

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    jsonify,
    flash,
)

# ---------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25

# Gmail personal account: start with one connection.
# Do not increase this to bypass Gmail rate limits.
SEND_DELAY_SECONDS = float(os.getenv("SEND_DELAY_SECONDS", "2.0"))

MAX_BODY_LENGTH = 50000
MAX_SUBJECT_LENGTH = 200

SESSION_SECRET = os.getenv("SESSION_SECRET", "")
LOGIN_PASSWORD = os.getenv("LOGIN_PASSWORD", "")

if len(SESSION_SECRET) < 32:
    raise RuntimeError("SESSION_SECRET must be at least 32 characters.")

if not LOGIN_PASSWORD:
    raise RuntimeError("LOGIN_PASSWORD environment variable is required.")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = SESSION_SECRET

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

# Optional comma-separated suppression list in Vercel env.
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


# ---------------------------------------------------------
# HELPERS
# ---------------------------------------------------------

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
    found = []
    seen = set()

    for line in re.split(r"[,;\s]+", raw or ""):
        address = line.strip().lower()

        if not address:
            continue

        if address in seen:
            continue

        seen.add(address)
        found.append(address)

    return found


def personalize(value, recipient):
    local_part = recipient.split("@", 1)[0]
    clean_name = re.sub(r"[^A-Za-z0-9._ -]", "", local_part)
    name = clean_name.replace(".", " ").replace("_", " ").strip()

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

    result = value

    for key, replacement in replacements.items():
        result = result.replace(key, replacement)

    return result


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
    msg["Date"] = __import__("email.utils", fromlist=["formatdate"]).formatdate(
        localtime=True
    )
    msg["Message-ID"] = make_msgid()

    if commercial:
        # Mailto opt-out header. This is not a substitute for
        # a real one-click unsubscribe endpoint when one is required.
        unsubscribe_subject = "unsubscribe"
        msg["List-Unsubscribe"] = (
            f"<mailto:{sender_email}?subject={unsubscribe_subject}>"
        )

    if is_html:
        plain = html_to_text(body) or "Please view this message in an HTML-capable email client."
        msg.set_content(plain)
        msg.add_alternative(body, subtype="html")
    else:
        msg.set_content(body)

    if commercial:
        footer = (
            "\n\n---\n"
            "If you no longer want these emails, reply to this message "
            "with the word UNSUBSCRIBE."
        )
        msg.set_content(
            msg.get_body(preferencelist=("plain",)).get_content() + footer
        )

    return msg


def safe_smtp_error(exc):
    message = str(exc)

    # Keep the useful SMTP status code, but avoid exposing credentials.
    match = re.search(r"\b([245]\.\d+\.\d+)\b", message)
    code = match.group(1) if match else "SMTP_ERROR"

    return f"{code}: {message[:350]}"


# ---------------------------------------------------------
# AUTHENTICATION
# ---------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if logged_in():
        return redirect(url_for("home"))

    if request.method == "POST":
        if not verify_csrf():
            flash("Security token expired. Please try again.", "error")
            return redirect(url_for("login"))

        password = request.form.get("password", "")

        if secrets.compare_digest(password, LOGIN_PASSWORD):
            session.clear()
            session.permanent = True
            session["authenticated"] = True
            csrf_token()
            return redirect(url_for("home"))

        flash("Incorrect password.", "error")

    return render_template(
        "login.html",
        csrf_token=csrf_token(),
    )


@app.route("/logout", methods=["POST"])
def logout():
    if not verify_csrf():
        return "Invalid security token", 403

    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------
# MAIN DASHBOARD
# ---------------------------------------------------------

@app.route("/", methods=["GET"])
def home():
    if not logged_in():
        return redirect(url_for("login"))

    return render_template(
        "index.html",
        csrf_token=csrf_token(),
        max_recipients=MAX_RECIPIENTS,
        default_delay=SEND_DELAY_SECONDS,
    )


# ---------------------------------------------------------
# EMAIL SENDING
# ---------------------------------------------------------

@app.route("/send", methods=["POST"])
def send_emails():
    if not logged_in():
        return jsonify({
            "ok": False,
            "error": "Please login again."
        }), 401

    if not verify_csrf():
        return jsonify({
            "ok": False,
            "error": "Security token expired. Refresh the page."
        }), 403

    data = request.form

    sender_email = data.get("sender_email", "").strip().lower()
    sender_name = data.get("sender_name", "Sender").strip()
    app_password = data.get("app_password", "").replace(" ", "")
    subject_template = data.get("subject", "").strip()
    body_template = data.get("body", "")
    recipients_raw = data.get("recipients", "")

    is_html = data.get("is_html") == "on"
    consent = data.get("consent") == "on"
    commercial = data.get("commercial") == "on"

    # -----------------------------------------------------
    # INPUT VALIDATION
    # -----------------------------------------------------

    if not valid_email(sender_email):
        return jsonify({
            "ok": False,
            "error": "Enter a valid Gmail sender address."
        }), 400

    if not sender_email.endswith("@gmail.com"):
        return jsonify({
            "ok": False,
            "error": "This configuration is intended for a personal Gmail address."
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

    if len(subject_template) > MAX_SUBJECT_LENGTH:
        return jsonify({
            "ok": False,
            "error": "Subject is too long."
        }), 400

    if not subject_template:
        return jsonify({
            "ok": False,
            "error": "Subject is required."
        }), 400

    if not body_template.strip() or len(body_template) > MAX_BODY_LENGTH:
        return jsonify({
            "ok": False,
            "error": "Message body is empty or too long."
        }), 400

    if not consent:
        return jsonify({
            "ok": False,
            "error": "Confirm that recipients have agreed to receive these emails."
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
            "error": "Invalid email address(es): " + ", ".join(invalid[:10])
        }), 400

    if sender_email in recipients:
        return jsonify({
            "ok": False,
            "error": "Remove the sender address from the recipient list."
        }), 400

    suppressed = [x for x in recipients if x in SUPPRESSED_EMAILS]

    recipients = [
        x for x in recipients
        if x not in SUPPRESSED_EMAILS
    ]

    if not recipients:
        return jsonify({
            "ok": False,
            "error": "All recipients are on the suppression list."
        }), 400

    # -----------------------------------------------------
    # SEND THROUGH ONE SMTP CONNECTION
    # -----------------------------------------------------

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

                msg = build_message(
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
                        msg,
                        from_addr=sender_email,
                        to_addrs=[recipient],
                    )

                    sent.append(recipient)

                    logger.info(
                        "SMTP accepted message for recipient %s",
                        recipient
                    )

                except smtplib.SMTPResponseException as exc:
                    error_text = safe_smtp_error(exc)

                    failed.append({
                        "email": recipient,
                        "error": error_text,
                    })

                    # Gmail 4.7.28 is a rate/quota warning.
                    # Stop the batch; do not keep retrying.
                    if "4.7.28" in str(exc):
                        stopped = True
                        stop_reason = (
                            "Gmail rate limit detected. Sending stopped. "
                            "Wait at least 10 minutes before testing again."
                        )
                        break

                    # Stop on temporary server-side errors.
                    if 400 <= int(exc.smtp_code) < 500:
                        stopped = True
                        stop_reason = (
                            "Temporary SMTP rejection. Sending stopped "
                            "to avoid repeated retries."
                        )
                        break

                except Exception as exc:
                    failed.append({
                        "email": recipient,
                        "error": safe_smtp_error(exc),
                    })

                if index < len(recipients) - 1 and not stopped:
                    time.sleep(max(0.0, min(SEND_DELAY_SECONDS, 10.0)))

    except smtplib.SMTPAuthenticationError:
        return jsonify({
            "ok": False,
            "error": (
                "Gmail authentication failed. Check the Gmail address "
                "and App Password. Do not use your normal Gmail password."
            )
        }), 401

    except smtplib.SMTPResponseException as exc:
        return jsonify({
            "ok": False,
            "error": safe_smtp_error(exc)
        }), 502

    except (smtplib.SMTPException, OSError) as exc:
        logger.exception("SMTP connection failed")
        return jsonify({
            "ok": False,
            "error": safe_smtp_error(exc)
        }), 502

    except Exception:
        logger.exception("Unexpected send error")
        return jsonify({
            "ok": False,
            "error": "Unexpected server error. Check Vercel function logs."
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


# ---------------------------------------------------------
# HEALTH CHECK
# ---------------------------------------------------------

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "service": "Gmail SMTP sender",
        "smtp_host": SMTP_HOST,
        "smtp_port": SMTP_PORT,
        "max_recipients": MAX_RECIPIENTS,
        "send_delay_seconds": SEND_DELAY_SECONDS,
    })


# Vercel Python runtime entry point
handler = app
