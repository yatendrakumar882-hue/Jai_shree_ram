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

import bleach
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, jsonify, Response, stream_with_context
)

# ---------------------------------------------------------
# App / logging
# ---------------------------------------------------------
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
    CONFIG_ERRORS.append("SESSION_SECRET must be at least 32 characters.")
if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append("LOGIN_PASSWORD is not configured.")

# Do not use a random fallback as a production session key: sessions would
# become invalid between serverless invocations.
app.secret_key = SESSION_SECRET if len(SESSION_SECRET) >= 32 else secrets.token_urlsafe(48)
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=1_500_000,
)

# ---------------------------------------------------------
# SMTP policy / limits
# ---------------------------------------------------------
SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 20
MAX_RECIPIENTS = 25
SEND_DELAY_SECONDS = max(0.0, min(float(os.environ.get("SEND_DELAY_SECONDS", "1.2")), 10.0))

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

# ---------------------------------------------------------
# Helpers
# ---------------------------------------------------------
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


def json_error(message, status=400):
    return jsonify({"success": False, "message": message}), status


def ndjson(event):
    return json.dumps(event, ensure_ascii=False) + "\n"


def normalize_recipient(item):
    if isinstance(item, str):
        return {"email": item.strip().lower(), "name": "", "hi": "", "hello": "", "thanks": "", "ref_code": ""}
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
    result, seen = [], set()
    for item in items:
        recipient = normalize_recipient(item)
        if not recipient:
            continue
        address = recipient["email"]
        if valid_email(address) and address not in seen:
            seen.add(address)
            result.append(recipient)
    return result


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


def build_message(gmail, sender_name, recipient, subject, body, is_html):
    if is_html:
        safe_html = bleach.clean(
            body,
            tags=ALLOWED_HTML_TAGS,
            attributes=ALLOWED_HTML_ATTRIBUTES,
            protocols={"http", "https", "mailto"},
            strip=True,
        )
        message = MIMEMultipart("alternative")
        message.attach(MIMEText(html_to_text(safe_html), "plain", "utf-8"))
        message.attach(MIMEText(safe_html, "html", "utf-8"))
    else:
        message = MIMEText(body, "plain", "utf-8")

    message["Subject"] = clean_header(subject)
    message["From"] = formataddr((clean_header(sender_name, 120), gmail))
    message["To"] = recipient
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()
    return message


def configuration_error():
    if CONFIG_ERRORS:
        return "Server configuration is incomplete: " + " ".join(CONFIG_ERRORS)
    return None


# ---------------------------------------------------------
# Login / logout
# ---------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    config_message = configuration_error()
    if request.method == "GET":
        if is_logged_in() and not config_message:
            return redirect(url_for("home"))
        return render_template("login.html", error=config_message, csrf_token=csrf_token()), (503 if config_message else 200)

    if config_message:
        return render_template("login.html", error=config_message, csrf_token=csrf_token()), 503

    if not csrf_valid(request.form.get("csrf_token", "")):
        return render_template("login.html", error="Session expired. Refresh the page and try again.", csrf_token=csrf_token()), 400

    password = request.form.get("password", "")
    if not secrets.compare_digest(str(password), str(LOGIN_PASSWORD)):
        return render_template("login.html", error="Incorrect workspace password.", csrf_token=csrf_token()), 401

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


# ---------------------------------------------------------
# Dashboard
# ---------------------------------------------------------
@app.route("/")
def home():
    if not is_logged_in():
        return redirect(url_for("login"))
    message = configuration_error()
    if message:
        return message, 503
    return render_template("index.html", csrf_token=csrf_token(), max_recipients=MAX_RECIPIENTS)


# ---------------------------------------------------------
# Send batch (one authenticated SMTP connection, sequential sends)
# ---------------------------------------------------------
@app.route("/send-batch", methods=["POST"])
def send_batch():
    if not is_logged_in():
        return json_error("Your session has expired. Please sign in again.", 401)
    if configuration_error():
        return json_error(configuration_error(), 503)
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
    consent = data.get("consent_confirmed") is True
    recipient_input = data.get("recipients", [])

    if not sender_name:
        return json_error("Enter a sender name.")
    if not valid_email(gmail) or not gmail.endswith("@gmail.com"):
        return json_error("Enter a valid @gmail.com sender address.")
    if not app_password:
        return json_error("Enter your Gmail App Password.")
    if not subject:
        return json_error("Enter an email subject.")
    if not body.strip():
        return json_error("Enter the message body.")
    if len(body) > 100_000:
        return json_error("Message body is too large.")
    if not consent:
        return json_error("Confirm that every recipient has agreed to receive this email.")
    if not isinstance(recipient_input, list):
        return json_error("Recipient list is invalid.")

    recipients = clean_recipients(recipient_input)
    if not recipients:
        return json_error("No valid recipient addresses were found.")
    if len(recipients) > MAX_RECIPIENTS:
        return json_error(f"Maximum {MAX_RECIPIENTS} unique recipients per batch.")

    @stream_with_context
    def generate():
        total = len(recipients)
        sent = failed = 0
        yield ndjson({"type": "start", "total": total, "sent": 0, "failed": 0, "remaining": total})

        server = None
        try:
            context = ssl.create_default_context()
            server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=context, timeout=SMTP_TIMEOUT)
            server.ehlo()
            server.login(gmail, app_password)
        except smtplib.SMTPAuthenticationError:
            logger.warning("Gmail SMTP authentication failed for configured sender")
            for item in recipients:
                failed += 1
                yield ndjson({
                    "type": "progress", "email": item["email"], "result": "failed",
                    "error": "Gmail authentication failed. Check that 2-Step Verification and the App Password are configured correctly.",
                    "total": total, "sent": sent, "failed": failed, "remaining": total - sent - failed
                })
            yield ndjson({"type": "complete", "total": total, "sent": sent, "failed": failed, "remaining": 0})
            return
        except (smtplib.SMTPException, OSError, TimeoutError):
            logger.exception("Could not establish Gmail SMTP connection")
            for item in recipients:
                failed += 1
                yield ndjson({
                    "type": "progress", "email": item["email"], "result": "failed",
                    "error": "Could not connect to Gmail SMTP. Check network access and try again later.",
                    "total": total, "sent": sent, "failed": failed, "remaining": total - sent - failed
                })
            yield ndjson({"type": "complete", "total": total, "sent": sent, "failed": failed, "remaining": 0})
            return

        try:
            for index, item in enumerate(recipients):
                address = item["email"]
                yield ndjson({"type": "recipient", "email": address})
                try:
                    personalized_subject = personalize(subject, item)
                    personalized_body = personalize(body, item, html_mode=is_html)
                    message = build_message(
                        gmail, sender_name, address,
                        personalized_subject, personalized_body, is_html
                    )
                    refused = server.sendmail(gmail, [address], message.as_string())
                    if refused:
                        raise smtplib.SMTPRecipientsRefused(refused)
                    sent += 1
                    result, error = "sent", None
                except smtplib.SMTPRecipientsRefused:
                    failed += 1
                    result, error = "failed", "Gmail refused this recipient address."
                except smtplib.SMTPDataError as exc:
                    failed += 1
                    result, error = "failed", f"Gmail rejected the message (SMTP {exc.smtp_code})."
                except (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError, OSError, TimeoutError):
                    failed += 1
                    result, error = "failed", "SMTP connection was interrupted. Remaining messages were not attempted."
                    yield ndjson({
                        "type": "progress", "email": address, "result": result, "error": error,
                        "total": total, "sent": sent, "failed": failed, "remaining": total - sent - failed
                    })
                    # Do not blindly retry: the SMTP outcome can be uncertain.
                    for remaining_item in recipients[index + 1:]:
                        failed += 1
                        yield ndjson({
                            "type": "progress", "email": remaining_item["email"], "result": "failed",
                            "error": "Not attempted because the SMTP connection was interrupted.",
                            "total": total, "sent": sent, "failed": failed, "remaining": total - sent - failed
                        })
                    break
                except smtplib.SMTPException:
                    failed += 1
                    result, error = "failed", "Gmail SMTP returned an error. Check the account and recipient before retrying."
                except Exception:
                    failed += 1
                    logger.exception("Unexpected error while preparing/sending one message")
                    result, error = "failed", "Unexpected sending error."

                yield ndjson({
                    "type": "progress", "email": address, "result": result, "error": error,
                    "total": total, "sent": sent, "failed": failed, "remaining": total - sent - failed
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
            "type": "complete", "success": failed == 0, "total": total,
            "sent": sent, "failed": failed, "remaining": total - sent - failed,
            "delivery_note": "SMTP accepted means Gmail accepted the message for processing; it does not confirm Inbox placement."
        })

    response = Response(generate(), content_type="application/x-ndjson; charset=utf-8")
    response.headers["Cache-Control"] = "no-cache, no-store, no-transform"
    response.headers["X-Accel-Buffering"] = "no"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    return response


@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "service": "Secure Mail Console",
        "smtp_host": SMTP_HOST,
        "max_recipients": MAX_RECIPIENTS,
        "send_delay_seconds": SEND_DELAY_SECONDS,
        "configuration_ok": not CONFIG_ERRORS,
    })


@app.errorhandler(413)
def request_too_large(_error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_server_error(error):
    logger.exception("Internal server error: %s", error)
    return jsonify({"success": False, "message": "Internal server error. Check Vercel Runtime Logs."}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
