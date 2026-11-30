import os
import re
import ssl
import json
import html
import time
import secrets
import smtplib
import logging
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import formataddr, formatdate, make_msgid

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, jsonify, Response, stream_with_context
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("secure_mail_console")

BASE_DIR = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
    static_url_path="/static"
)

handler = app

SESSION_SECRET = os.environ.get("SESSION_SECRET", "")
LOGIN_PASSWORD = os.environ.get("LOGIN_PASSWORD", "")

CONFIG_ERRORS = []

if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append("SESSION_SECRET must be at least 32 characters.")

if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append("LOGIN_PASSWORD is missing.")

app.secret_key = (
    SESSION_SECRET
    if len(SESSION_SECRET) >= 32
    else secrets.token_urlsafe(48)
)

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=1500000
)

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_PARALLEL_SENDS = 4

try:
    SEND_DELAY_SECONDS = float(
        os.environ.get("SEND_DELAY_SECONDS", "1.0")
    )
except (TypeError, ValueError):
    SEND_DELAY_SECONDS = 1.0

SEND_DELAY_SECONDS = max(0.0, min(SEND_DELAY_SECONDS, 10.0))

SUPPRESSED_EMAILS = {
    address.strip().lower()
    for address in re.split(
        r"[,;\s]+",
        os.environ.get("SUPPRESSED_EMAILS", "")
    )
    if address.strip()
}

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


def valid_email(value):
    return (
        isinstance(value, str)
        and len(value.strip()) <= 254
        and bool(EMAIL_RE.fullmatch(value.strip()))
    )


def clean_header(value, limit=998):
    return (
        str(value or "")
        .replace("\r", " ")
        .replace("\n", " ")
        .strip()[:limit]
    )


def is_logged_in():
    return session.get("authenticated") is True


def config_error_response():
    if not CONFIG_ERRORS:
        return None

    return jsonify({
        "success": False,
        "message": "Configuration error: " + " ".join(CONFIG_ERRORS)
    }), 503


def json_error(message, status=400):
    return jsonify({
        "success": False,
        "message": message
    }), status


def ndjson(data):
    return json.dumps(data, ensure_ascii=False) + "\n"


def normalize_recipient(item):
    if isinstance(item, str):
        item = {"email": item}

    if not isinstance(item, dict):
        return None

    def safe(value, limit=200):
        return (
            str(value or "")
            .replace("\r", " ")
            .replace("\n", " ")
            .strip()[:limit]
        )

    return {
        "email": safe(item.get("email"), 254).lower(),
        "name": safe(item.get("name")),
        "hi": safe(item.get("hi"), 100),
        "hello": safe(item.get("hello"), 100),
        "thanks": safe(item.get("thanks"), 100),
        "ref_code": safe(item.get("ref_code"))
    }


def clean_recipients(items):
    recipients = []
    seen = set()

    for item in items:
        recipient = normalize_recipient(item)

        if not recipient:
            continue

        email = recipient["email"]

        if not valid_email(email):
            continue

        if email in seen:
            continue

        seen.add(email)
        recipients.append(recipient)

    return recipients


def personalize(value, recipient, html_mode=False):
    replacements = {
        "{{hi}}": recipient.get("hi", ""),
        "{{hello}}": recipient.get("hello", ""),
        "{{thanks}}": recipient.get("thanks", ""),
        "{{name}}": recipient.get("name", ""),
        "{{email}}": recipient.get("email", ""),
        "{{ref_code}}": recipient.get("ref_code", "")
    }

    result = str(value or "")

    for marker, replacement in replacements.items():
        replacement = str(replacement or "")

        if html_mode:
            replacement = html.escape(replacement)

        result = result.replace(marker, replacement)

    return result


def html_to_text(value):
    text = str(value or "")

    text = re.sub(
        r"<\s*br\s*/?\s*>",
        "\n",
        text,
        flags=re.I
    )

    text = re.sub(
        r"</\s*(p|div|tr|h[1-6]|li)\s*>",
        "\n\n",
        text,
        flags=re.I
    )

    text = re.sub(r"<[^>]+>", "", text)

    return html.unescape(text).strip()


def build_message(
    gmail,
    sender_name,
    recipient,
    subject,
    body,
    is_html
):
    if is_html:
        message = MIMEMultipart("alternative")

        message.attach(
            MIMEText(
                html_to_text(body),
                "plain",
                "utf-8"
            )
        )

        message.attach(
            MIMEText(
                body,
                "html",
                "utf-8"
            )
        )
    else:
        message = MIMEText(
            body,
            "plain",
            "utf-8"
        )

    message["Subject"] = clean_header(subject, 250)

    message["From"] = formataddr(
        (clean_header(sender_name, 120), gmail)
    )

    message["To"] = recipient
    message["Reply-To"] = gmail

    # No visible unsubscribe footer is added to the email body.
    # Keep an unsubscribe mechanism in the message headers.
    message["List-Unsubscribe"] = (
        f"<mailto:{gmail}?subject=unsubscribe>"
    )

    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()

    return message


def send_one_email(
    gmail,
    app_password,
    sender_name,
    recipient,
    subject,
    body,
    is_html
):
    address = recipient["email"]

    try:
        personalized_subject = personalize(subject, recipient)

        personalized_body = personalize(
            body,
            recipient,
            html_mode=is_html
        )

        message = build_message(
            gmail,
            sender_name,
            address,
            personalized_subject,
            personalized_body,
            is_html
        )

        context = ssl.create_default_context()

        with smtplib.SMTP_SSL(
            SMTP_HOST,
            SMTP_PORT,
            context=context,
            timeout=SMTP_TIMEOUT
        ) as server:

            server.ehlo()
            server.login(gmail, app_password)

            refused = server.sendmail(
                gmail,
                [address],
                message.as_string()
            )

            if refused:
                return {
                    "email": address,
                    "result": "failed",
                    "error": "Gmail refused this recipient."
                }

        return {
            "email": address,
            "result": "sent",
            "error": None
        }

    except smtplib.SMTPAuthenticationError:
        return {
            "email": address,
            "result": "failed",
            "error": "Gmail authentication failed. Check App Password."
        }

    except smtplib.SMTPRecipientsRefused:
        return {
            "email": address,
            "result": "failed",
            "error": "Gmail refused this recipient address."
        }

    except smtplib.SMTPDataError as exc:
        return {
            "email": address,
            "result": "failed",
            "error": f"Gmail rejected the message (SMTP {exc.smtp_code})."
        }

    except (smtplib.SMTPException, OSError, TimeoutError):
        logger.exception("SMTP failure for recipient %s", address)

        return {
            "email": address,
            "result": "failed",
            "error": "SMTP connection or sending error."
        }

    except Exception:
        logger.exception("Unexpected sending error for %s", address)

        return {
            "email": address,
            "result": "failed",
            "error": "Unexpected sending error."
        }


@app.route("/login", methods=["GET", "POST"])
def login():
    error_response = config_error_response()

    if error_response:
        return error_response

    if is_logged_in():
        return redirect(url_for("home"))

    if request.method == "GET":
        return render_template("login.html", error=None)

    password = request.form.get("password", "")

    if not secrets.compare_digest(
        str(password),
        str(LOGIN_PASSWORD)
    ):
        return render_template(
            "login.html",
            error="Incorrect password."
        ), 401

    session.clear()
    session.permanent = True
    session["authenticated"] = True

    return redirect(url_for("home"))


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def home():
    error_response = config_error_response()

    if error_response:
        return error_response

    if not is_logged_in():
        return redirect(url_for("login"))

    return render_template("index.html")


@app.route("/send-batch", methods=["POST"])
def send_batch():
    error_response = config_error_response()

    if error_response:
        return error_response

    if not is_logged_in():
        return json_error(
            "Your login session expired. Sign in again.",
            401
        )

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error("Invalid request.")

    sender_name = clean_header(
        data.get("sender_name", ""),
        120
    )

    gmail = clean_header(
        data.get("gmail", ""),
        254
    ).lower()

    app_password = re.sub(
        r"\s+",
        "",
        str(data.get("app_password", ""))
    )

    subject = clean_header(
        data.get("subject", ""),
        250
    )

    body = str(data.get("body", ""))

    is_html = data.get("is_html") is True

    recipient_input = data.get("recipients", [])

    consent_confirmed = (
        data.get("consent_confirmed") is True
    )

    if not sender_name:
        return json_error("Enter Sender Name.")

    if not valid_email(gmail) or not gmail.endswith("@gmail.com"):
        return json_error("Enter a valid Gmail address.")

    if not app_password:
        return json_error("Enter Gmail App Password.")

    if not subject:
        return json_error("Enter Email Subject.")

    if not body.strip():
        return json_error("Enter Message Body.")

    if len(body) > 100000:
        return json_error("Message body is too large.")

    if not consent_confirmed:
        return json_error(
            "Confirm that all recipients agreed to receive these emails."
        )

    if not isinstance(recipient_input, list):
        return json_error("Invalid recipient list.")

    recipients = clean_recipients(recipient_input)

    if not recipients:
        return json_error("No valid recipients found.")

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients per batch."
        )

    blocked = [
        item["email"]
        for item in recipients
        if item["email"] in SUPPRESSED_EMAILS
    ]

    if blocked:
        return json_error(
            "Remove opted-out addresses: " + ", ".join(blocked)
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
            "parallel": MAX_PARALLEL_SENDS
        })

        # Four concurrent SMTP jobs.
        # Results are streamed as each job completes.
        with ThreadPoolExecutor(
            max_workers=MAX_PARALLEL_SENDS
        ) as executor:

            future_map = {}

            for recipient in recipients:
                future = executor.submit(
                    send_one_email,
                    gmail,
                    app_password,
                    sender_name,
                    recipient,
                    subject,
                    body,
                    is_html
                )

                future_map[future] = recipient["email"]

            for future in as_completed(future_map):
                try:
                    result = future.result()

                except Exception:
                    logger.exception("Worker failed")

                    result = {
                        "email": future_map[future],
                        "result": "failed",
                        "error": "Worker execution failed."
                    }

                if result["result"] == "sent":
                    sent += 1
                else:
                    failed += 1

                yield ndjson({
                    "type": "progress",
                    "email": result["email"],
                    "result": result["result"],
                    "error": result["error"],
                    "total": total,
                    "sent": sent,
                    "failed": failed,
                    "remaining": total - sent - failed
                })

                if (
                    SEND_DELAY_SECONDS > 0
                    and sent + failed < total
                    and (sent + failed) % MAX_PARALLEL_SENDS == 0
                ):
                    time.sleep(SEND_DELAY_SECONDS)

        yield ndjson({
            "type": "complete",
            "success": failed == 0,
            "total": total,
            "sent": sent,
            "failed": failed,
            "remaining": 0,
            "message": "Sending process completed.",
            "delivery_note": (
                "SMTP accepted does not confirm Inbox placement."
            )
        })

    response = Response(
        generate(),
        content_type="application/x-ndjson; charset=utf-8"
    )

    response.headers["Cache-Control"] = (
        "no-cache, no-store, no-transform"
    )

    response.headers["X-Accel-Buffering"] = "no"
    response.headers["X-Content-Type-Options"] = "nosniff"

    return response


@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "service": "Secure Mail Console",
        "smtp_host": SMTP_HOST,
        "max_recipients": MAX_RECIPIENTS,
        "parallel_sends": MAX_PARALLEL_SENDS,
        "send_delay_seconds": SEND_DELAY_SECONDS,
        "suppression_list_count": len(SUPPRESSED_EMAILS),
        "configuration_ok": not CONFIG_ERRORS
    })


@app.errorhandler(413)
def request_too_large(_error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_server_error(error):
    logger.exception("Internal server error: %s", error)

    return jsonify({
        "success": False,
        "message": "Internal server error. Check Vercel Runtime Logs."
    }), 500


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )
