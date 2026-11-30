import os
import re
import ssl
import json
import time
import html
import secrets
import smtplib
import logging
from pathlib import Path
from html.parser import HTMLParser
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import formataddr, formatdate, make_msgid
from urllib.parse import quote

import bleach
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, jsonify, Response, stream_with_context
)

# =========================================================
# APP / LOGGING
# =========================================================
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("secure_mail_console")

BASE_DIR = Path(__file__).resolve().parent.parent
app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
    static_url_path="/static",
)
handler = app  # Vercel Python entry point

SESSION_SECRET = os.environ.get("SESSION_SECRET", "")
LOGIN_PASSWORD = os.environ.get("LOGIN_PASSWORD", "")

CONFIG_ERRORS = []
if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append("SESSION_SECRET must contain at least 32 characters.")
if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append("LOGIN_PASSWORD is not configured.")

# If SESSION_SECRET is missing, routes are blocked by CONFIG_ERRORS.
# The temporary value only prevents an import-time Flask crash.
app.secret_key = SESSION_SECRET if len(SESSION_SECRET) >= 32 else secrets.token_urlsafe(48)
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=1_500_000,
)

# =========================================================
# SMTP / SENDING POLICY
# =========================================================
SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 20
MAX_RECIPIENTS = 25

# Conservative low-volume pacing for explicitly opted-in recipients.
# This is a short pause, not a guarantee of delivery speed or Inbox placement.
# Do not remove pacing or add parallel SMTP workers to a consumer Gmail account.
try:
    SEND_DELAY_SECONDS = float(os.environ.get("SEND_DELAY_SECONDS", "0.3"))
except (TypeError, ValueError):
    SEND_DELAY_SECONDS = 0.3

# Keep a small pause between individual messages and reject unsafe values.
if not 0.3 <= SEND_DELAY_SECONDS <= 4.0:
    SEND_DELAY_SECONDS = 0.3

# Maintain this comma/newline-separated list in Vercel whenever someone opts out.
# Vercel's local filesystem is ephemeral, so this must not be stored in a local file.
SUPPRESSED_EMAILS = {
    address.strip().lower()
    for address in re.split(r"[,;\s]+", os.environ.get("SUPPRESSED_EMAILS", ""))
    if address.strip()
}

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)

ALLOWED_HTML_TAGS = {
    "a", "b", "strong", "i", "em", "u", "p", "br", "div", "span",
    "ul", "ol", "li", "blockquote", "h1", "h2", "h3", "h4",
    "table", "thead", "tbody", "tr", "td", "th", "hr"
}
ALLOWED_HTML_ATTRIBUTES = {
    "a": ["href", "title"],
    "td": ["colspan", "rowspan"],
    "th": ["colspan", "rowspan"],
}

# =========================================================
# VALIDATION / SESSION HELPERS
# =========================================================
def valid_email(value):
    if not isinstance(value, str):
        return False
    value = value.strip()
    return len(value) <= 254 and bool(EMAIL_RE.fullmatch(value))


def clean_header(value, limit=998):
    value = str(value or "").replace("\r", " ").replace("\n", " ")
    return value.strip()[:limit]


def is_logged_in():
    return session.get("authenticated") is True


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def csrf_valid(supplied):
    expected = session.get("csrf_token", "")
    return bool(expected and supplied and secrets.compare_digest(str(expected), str(supplied)))


def configuration_error():
    if CONFIG_ERRORS:
        return "Server configuration is incomplete: " + " ".join(CONFIG_ERRORS)
    return None


def json_error(message, status=400):
    return jsonify({"success": False, "message": message}), status


def ndjson(event):
    return json.dumps(event, ensure_ascii=False) + "\n"


# =========================================================
# RECIPIENT NORMALIZATION / PERSONALIZATION
# =========================================================
def normalize_recipient(item):
    if isinstance(item, str):
        return {
            "email": item.strip().lower(),
            "name": "",
            "hi": "",
            "hello": "",
            "thanks": "",
            "ref_code": "",
        }

    if not isinstance(item, dict):
        return None

    def safe_value(value, limit=200):
        return str(value or "").replace("\r", " ").replace("\n", " ").strip()[:limit]

    return {
        "email": safe_value(item.get("email"), 254).lower(),
        "name": safe_value(item.get("name")),
        "hi": safe_value(item.get("hi"), 100),
        "hello": safe_value(item.get("hello"), 100),
        "thanks": safe_value(item.get("thanks"), 100),
        "ref_code": safe_value(item.get("ref_code")),
    }


def clean_recipients(items):
    recipients = []
    seen = set()

    for item in items:
        recipient = normalize_recipient(item)
        if not recipient:
            continue

        address = recipient["email"]
        if not valid_email(address) or address in seen:
            continue

        seen.add(address)
        recipients.append(recipient)

    return recipients


def personalize(value, recipient, html_mode=False):
    replacements = {
        "{{hi}}": recipient.get("hi", ""),
        "{{hello}}": recipient.get("hello", ""),
        "{{thanks}}": recipient.get("thanks", ""),
        "{{name}}": recipient.get("name", ""),
        "{{email}}": recipient.get("email", ""),
        "{{ref_code}}": recipient.get("ref_code", ""),
    }

    result = str(value or "")
    for marker, replacement in replacements.items():
        replacement = str(replacement or "")
        if html_mode:
            replacement = html.escape(replacement)
        result = result.replace(marker, replacement)

    return result


# =========================================================
# HTML -> PLAIN TEXT
# =========================================================
class PlainTextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_data(self, data):
        if data:
            self.parts.append(data)

    def handle_starttag(self, tag, attrs):
        if tag in {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in {"p", "div", "li", "tr", "h1", "h2", "h3", "h4"}:
            self.parts.append("\n")


def html_to_text(value):
    parser = PlainTextExtractor()
    try:
        parser.feed(value or "")
        return re.sub(r"\n{3,}", "\n\n", "".join(parser.parts)).strip()
    except Exception:
        return re.sub(r"<[^>]*>", "", value or "").strip()


# =========================================================
# MESSAGE BUILDER
# =========================================================
def add_opt_out_footer(body, is_html, sender_email):
    """Do not append a visible STOP paragraph to the message body.

    A List-Unsubscribe mailto header is added by build_message. This is not
    one-click unsubscribe: monitor the sender mailbox for unsubscribe requests
    and add those addresses to SUPPRESSED_EMAILS before sending again.
    """
    return body


def build_message(gmail, sender_name, recipient, subject, body, is_html):
    body_with_footer = add_opt_out_footer(body, is_html, gmail)

    if is_html:
        safe_html = bleach.clean(
            body_with_footer,
            tags=ALLOWED_HTML_TAGS,
            attributes=ALLOWED_HTML_ATTRIBUTES,
            protocols={"http", "https", "mailto"},
            strip=True,
        )
        message = MIMEMultipart("alternative")
        message.attach(MIMEText(html_to_text(safe_html), "plain", "utf-8"))
        message.attach(MIMEText(safe_html, "html", "utf-8"))
    else:
        message = MIMEText(body_with_footer, "plain", "utf-8")

    message["Subject"] = clean_header(subject, 250)
    message["From"] = formataddr((clean_header(sender_name, 120), gmail))
    message["To"] = recipient
    message["Reply-To"] = gmail
    # Mail clients may expose this as an unsubscribe action.
    # The sender mailbox must be monitored and opt-outs suppressed manually.
    unsubscribe_subject = quote("unsubscribe")
    message["List-Unsubscribe"] = f"<mailto:{gmail}?subject={unsubscribe_subject}>"
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()
    return message


# =========================================================
# LOGIN / LOGOUT
# =========================================================
@app.route("/login", methods=["GET", "POST"])
def login():
    config_message = configuration_error()

    if request.method == "GET":
        if is_logged_in() and not config_message:
            return redirect(url_for("home"))
        return render_template(
            "login.html",
            error=config_message,
            csrf_token=csrf_token(),
        ), (503 if config_message else 200)

    if config_message:
        return render_template(
            "login.html",
            error=config_message,
            csrf_token=csrf_token(),
        ), 503

    if not csrf_valid(request.form.get("csrf_token", "")):
        return render_template(
            "login.html",
            error="Session expired. Refresh the page and try again.",
            csrf_token=csrf_token(),
        ), 400

    password = request.form.get("password", "")
    if not secrets.compare_digest(str(password), str(LOGIN_PASSWORD)):
        return render_template(
            "login.html",
            error="Incorrect workspace password.",
            csrf_token=csrf_token(),
        ), 401

    session.clear()
    session.permanent = True
    session["authenticated"] = True
    csrf_token()
    return redirect(url_for("home"))


@app.route("/logout", methods=["POST"])
def logout():
    if not csrf_valid(request.form.get("csrf_token", "")):
        return "Invalid security token. Refresh and try again.", 403

    session.clear()
    return redirect(url_for("login"))


# =========================================================
# DASHBOARD
# =========================================================
@app.route("/")
def home():
    if not is_logged_in():
        return redirect(url_for("login"))

    message = configuration_error()
    if message:
        return message, 503

    return render_template(
        "index.html",
        csrf_token=csrf_token(),
        max_recipients=MAX_RECIPIENTS,
    )


# =========================================================
# BATCH SENDING
# =========================================================
@app.route("/send-batch", methods=["POST"])
def send_batch():
    if not is_logged_in():
        return json_error("Your login session expired. Please sign in again.", 401)

    config_message = configuration_error()
    if config_message:
        return json_error(config_message, 503)

    if not csrf_valid(request.headers.get("X-CSRF-Token", "")):
        return json_error("Security token expired. Refresh the page and try again.", 403)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return json_error("Invalid request data.")

    sender_name = clean_header(data.get("sender_name", ""), 120)
    gmail = clean_header(data.get("gmail", ""), 254).lower()
    app_password = re.sub(r"\s+", "", str(data.get("app_password", "")))
    subject = clean_header(data.get("subject", ""), 250)
    body = str(data.get("body", ""))
    is_html = data.get("is_html") is True
    consent_confirmed = data.get("consent_confirmed") is True
    recipient_input = data.get("recipients", [])

    if not sender_name:
        return json_error("Enter Sender Name.")
    if not valid_email(gmail) or not gmail.endswith("@gmail.com"):
        return json_error("Enter a valid @gmail.com sender address.")
    if not app_password:
        return json_error("Enter your Gmail App Password.")
    if not subject:
        return json_error("Enter Email Subject.")
    if not body.strip():
        return json_error("Enter Message Body.")
    if len(body) > 100_000:
        return json_error("Message body is too large.")
    if not consent_confirmed:
        return json_error("Confirm that every recipient has explicitly agreed to receive this email.")
    if not isinstance(recipient_input, list):
        return json_error("Recipient list is invalid.")

    recipients = clean_recipients(recipient_input)
    if not recipients:
        return json_error("No valid recipient email addresses found.")
    if len(recipients) > MAX_RECIPIENTS:
        return json_error(f"Maximum {MAX_RECIPIENTS} recipients per batch.")

    blocked = sorted({
        item["email"] for item in recipients
        if item["email"] in SUPPRESSED_EMAILS
    })
    if blocked:
        return json_error(
            "This batch contains opted-out addresses. Remove them before sending: "
            + ", ".join(blocked),
            400,
        )

    @stream_with_context
    def generate():
        total = len(recipients)
        sent = 0
        failed = 0

        yield ndjson({
            "type": "start",
            "total": total,
            "sent": 0,
            "failed": 0,
            "remaining": total,
        })

        server = None
        try:
            context = ssl.create_default_context()
            server = smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                context=context,
                timeout=SMTP_TIMEOUT,
            )
            server.ehlo()
            server.login(gmail, app_password)

        except smtplib.SMTPAuthenticationError:
            logger.warning("Gmail SMTP authentication failed.")
            for item in recipients:
                failed += 1
                yield ndjson({
                    "type": "progress",
                    "email": item["email"],
                    "result": "failed",
                    "error": "Gmail authentication failed. Check 2-Step Verification and the App Password.",
                    "total": total,
                    "sent": sent,
                    "failed": failed,
                    "remaining": total - sent - failed,
                })
            yield ndjson({
                "type": "complete",
                "total": total,
                "sent": sent,
                "failed": failed,
                "remaining": 0,
            })
            return

        except (smtplib.SMTPException, OSError, TimeoutError):
            logger.exception("Could not establish Gmail SMTP connection.")
            for item in recipients:
                failed += 1
                yield ndjson({
                    "type": "progress",
                    "email": item["email"],
                    "result": "failed",
                    "error": "Could not connect to Gmail SMTP. Check network access and try later.",
                    "total": total,
                    "sent": sent,
                    "failed": failed,
                    "remaining": total - sent - failed,
                })
            yield ndjson({
                "type": "complete",
                "total": total,
                "sent": sent,
                "failed": failed,
                "remaining": 0,
            })
            return

        try:
            for index, item in enumerate(recipients):
                address = item["email"]
                yield ndjson({"type": "recipient", "email": address})

                try:
                    personalized_subject = personalize(subject, item)
                    personalized_body = personalize(body, item, html_mode=is_html)
                    message = build_message(
                        gmail=gmail,
                        sender_name=sender_name,
                        recipient=address,
                        subject=personalized_subject,
                        body=personalized_body,
                        is_html=is_html,
                    )

                    refused = server.sendmail(
                        gmail,
                        [address],
                        message.as_string(),
                    )

                    if refused:
                        raise smtplib.SMTPRecipientsRefused(refused)

                    sent += 1
                    result = "sent"
                    error_message = None

                except smtplib.SMTPRecipientsRefused:
                    failed += 1
                    result = "failed"
                    error_message = "Gmail refused this recipient address."

                except smtplib.SMTPDataError as exc:
                    failed += 1
                    result = "failed"
                    error_message = f"Gmail rejected the message (SMTP {exc.smtp_code})."

                except (
                    smtplib.SMTPServerDisconnected,
                    smtplib.SMTPConnectError,
                    OSError,
                    TimeoutError,
                ):
                    failed += 1
                    result = "failed"
                    error_message = (
                        "SMTP connection was interrupted. Remaining messages "
                        "were not attempted; check Gmail Sent before retrying."
                    )

                    yield ndjson({
                        "type": "progress",
                        "email": address,
                        "result": result,
                        "error": error_message,
                        "total": total,
                        "sent": sent,
                        "failed": failed,
                        "remaining": total - sent - failed,
                    })

                    for remaining_item in recipients[index + 1:]:
                        failed += 1
                        yield ndjson({
                            "type": "progress",
                            "email": remaining_item["email"],
                            "result": "failed",
                            "error": "Not attempted because the SMTP connection was interrupted.",
                            "total": total,
                            "sent": sent,
                            "failed": failed,
                            "remaining": total - sent - failed,
                        })
                    break

                except smtplib.SMTPException:
                    failed += 1
                    result = "failed"
                    error_message = "Gmail SMTP returned an error. Check the account and recipient."

                except Exception:
                    failed += 1
                    logger.exception("Unexpected error while sending to %s", address)
                    result = "failed"
                    error_message = "Unexpected sending error."

                yield ndjson({
                    "type": "progress",
                    "email": address,
                    "result": result,
                    "error": error_message,
                    "total": total,
                    "sent": sent,
                    "failed": failed,
                    "remaining": total - sent - failed,
                })

                if index < total - 1 and SEND_DELAY_SECONDS:
                    time.sleep(SEND_DELAY_SECONDS)

        finally:
            if server is not None:
                try:
                    server.quit()
                except Exception:
                    try:
                        server.close()
                    except Exception:
                        pass

        yield ndjson({
            "type": "complete",
            "success": failed == 0,
            "total": total,
            "sent": sent,
            "failed": failed,
            "remaining": total - sent - failed,
            "delivery_note": (
                "SMTP accepted means Gmail accepted the message for processing. "
                "It does not confirm Inbox placement."
            ),
        })

    response = Response(
        generate(),
        content_type="application/x-ndjson; charset=utf-8",
    )
    response.headers["Cache-Control"] = "no-cache, no-store, no-transform"
    response.headers["X-Accel-Buffering"] = "no"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    return response


# =========================================================
# HEALTH / ERRORS
# =========================================================
@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "service": "Secure Mail Console",
        "smtp_host": SMTP_HOST,
        "max_recipients": MAX_RECIPIENTS,
        "send_delay_seconds": SEND_DELAY_SECONDS,
        "suppression_list_count": len(SUPPRESSED_EMAILS),
        "configuration_ok": not CONFIG_ERRORS,
    })


@app.errorhandler(413)
def request_too_large(_error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_server_error(error):
    logger.exception("Internal server error: %s", error)
    return jsonify({
        "success": False,
        "message": "Internal server error. Check Vercel Runtime Logs.",
    }), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
