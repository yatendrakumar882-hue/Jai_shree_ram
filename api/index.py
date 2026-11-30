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
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import formataddr, formatdate, make_msgid

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, jsonify, Response, stream_with_context,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("secure_mail_console")

BASE_DIR = Path(__file__).resolve().parent.parent
app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
    static_url_path="/static",
)
handler = app

SESSION_SECRET = os.environ.get("SESSION_SECRET", "")
LOGIN_PASSWORD = os.environ.get("LOGIN_PASSWORD", "")
CONFIG_ERRORS = []

if len(SESSION_SECRET) < 32:
    CONFIG_ERRORS.append("SESSION_SECRET must contain at least 32 characters.")
if not LOGIN_PASSWORD:
    CONFIG_ERRORS.append("LOGIN_PASSWORD is not configured.")

app.secret_key = SESSION_SECRET if len(SESSION_SECRET) >= 32 else secrets.token_urlsafe(48)
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=1_500_000,
)

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25
MAX_RECIPIENTS = 25

try:
    SEND_DELAY_SECONDS = float(os.environ.get("SEND_DELAY_SECONDS", "1.5"))
except (TypeError, ValueError):
    SEND_DELAY_SECONDS = 1.5

if not 1.0 <= SEND_DELAY_SECONDS <= 10.0:
    SEND_DELAY_SECONDS = 1.5

SUPPRESSED_EMAILS = {
    value.strip().lower()
    for value in re.split(
        r"[,;\s]+",
        os.environ.get("SUPPRESSED_EMAILS", "")
    )
    if value.strip()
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
    return str(value or "").replace("\r", " ").replace("\n", " ").strip()[:limit]


def is_logged_in():
    return session.get("authenticated") is True


def configuration_response():
    if not CONFIG_ERRORS:
        return None

    return jsonify({
        "success": False,
        "message": "Vercel configuration is incomplete: " + " ".join(CONFIG_ERRORS)
    }), 503


def json_error(message, status=400):
    return jsonify({
        "success": False,
        "message": message
    }), status


def ndjson(event):
    return json.dumps(event, ensure_ascii=False) + "\n"


def normalize_recipient(item):
    if isinstance(item, str):
        raw = {"email": item}
    elif isinstance(item, dict):
        raw = item
    else:
        return None

    def safe(value, limit=200):
        return str(value or "").replace("\r", " ").replace("\n", " ").strip()[:limit]

    return {
        "email": safe(raw.get("email"), 254).lower(),
        "name": safe(raw.get("name")),
        "hi": safe(raw.get("hi"), 100),
        "hello": safe(raw.get("hello"), 100),
        "thanks": safe(raw.get("thanks"), 100),
        "ref_code": safe(raw.get("ref_code")),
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


def html_to_text(value):
    text = str(value or "")
    text = re.sub(r"<\s*br\s*/?\s*>", "\n", text, flags=re.I)
    text = re.sub(
        r"</\s*(p|div|tr|h[1-6]|li)\s*>",
        "\n\n",
        text,
        flags=re.I
    )
    text = re.sub(r"<[^>]+>", "", text)
    return html.unescape(text).strip()


def build_message(gmail, sender_name, recipient, subject, body, is_html):
    if is_html:
        message = MIMEMultipart("alternative")
        message.attach(MIMEText(html_to_text(body), "plain", "utf-8"))
        message.attach(MIMEText(body, "html", "utf-8"))
    else:
        message = MIMEText(body, "plain", "utf-8")

    message["Subject"] = clean_header(subject, 250)
    message["From"] = formataddr((clean_header(sender_name, 120), gmail))
    message["To"] = recipient
    message["Reply-To"] = gmail
    message["List-Unsubscribe"] = f"<mailto:{gmail}?subject=unsubscribe>"
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()

    return message


@app.route("/login", methods=["GET", "POST"])
def login():
    config_error = configuration_response()

    if config_error:
        return config_error

    if is_logged_in():
        return redirect(url_for("home"))

    if request.method == "GET":
        return render_template("login.html", error=None)

    password = request.form.get("password", "")

    if not secrets.compare_digest(str(password), str(LOGIN_PASSWORD)):
        return render_template(
            "login.html",
            error="Incorrect password. Please check your Vercel LOGIN_PASSWORD."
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
    config_error = configuration_response()

    if config_error:
        return config_error

    if not is_logged_in():
        return redirect(url_for("login"))

    return render_template("index.html")


@app.route("/send-batch", methods=["POST"])
def send_batch():
    config_error = configuration_response()

    if config_error:
        return config_error

    if not is_logged_in():
        return json_error("Your login session expired. Please sign in again.", 401)

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error("Invalid request data.")

    sender_name = clean_header(data.get("sender_name", ""), 120)
    gmail = clean_header(data.get("gmail", ""), 254).lower()
    app_password = re.sub(r"\s+", "", str(data.get("app_password", "")))
    subject = clean_header(data.get("subject", ""), 250)
    body = str(data.get("body", ""))
    is_html = data.get("is_html") is True
    recipient_input = data.get("recipients", [])
    consent_confirmed = data.get("consent_confirmed") is True

    if not sender_name:
        return json_error("Enter Sender Name.")

    if not valid_email(gmail) or not gmail.endswith("@gmail.com"):
        return json_error("Enter a valid @gmail.com sender address.")

    if not app_password:
        return json_error("Enter Gmail App Password.")

    if not subject:
        return json_error("Enter Email Subject.")

    if not body.strip():
        return json_error("Enter Message Body.")

    if len(body) > 100_000:
        return json_error("Message body is too large.")

    if not consent_confirmed:
        return json_error(
            "Confirm that every recipient has explicitly agreed to receive this email."
        )

    if not isinstance(recipient_input, list):
        return json_error("Recipient list is invalid.")

    recipients = clean_recipients(recipient_input)

    if not recipients:
        return json_error("No valid recipient email addresses found.")

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(f"Maximum {MAX_RECIPIENTS} recipients per batch.")

    blocked = sorted({
        r["email"] for r in recipients
        if r["email"] in SUPPRESSED_EMAILS
    })

    if blocked:
        return json_error(
            "This batch contains opted-out addresses. Remove them before sending: "
            + ", ".join(blocked),
            400
        )

    @stream_with_context
    def generate():
        total = len(recipients)
        sent = 0
        failed = 0
        server = None

        yield ndjson({
            "type": "start",
            "total": total,
            "sent": sent,
            "failed": failed,
            "remaining": total
        })

        try:
            context = ssl.create_default_context()

            server = smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                context=context,
                timeout=SMTP_TIMEOUT
            )

            server.ehlo()
            server.login(gmail, app_password)

        except smtplib.SMTPAuthenticationError:
            logger.warning("Gmail SMTP authentication failed")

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
                    "remaining": total - sent - failed
                })

            yield ndjson({
                "type": "complete",
                "success": False,
                "total": total,
                "sent": sent,
                "failed": failed,
                "remaining": 0,
                "delivery_note": "SMTP acceptance is not Inbox confirmation."
            })

            return

        except (smtplib.SMTPException, OSError, TimeoutError):
            logger.exception("Could not establish Gmail SMTP connection")

            for item in recipients:
                failed += 1

                yield ndjson({
                    "type": "progress",
                    "email": item["email"],
                    "result": "failed",
                    "error": "Could not connect to Gmail SMTP. Check the account and try later.",
                    "total": total,
                    "sent": sent,
                    "failed": failed,
                    "remaining": total - sent - failed
                })

            yield ndjson({
                "type": "complete",
                "success": False,
                "total": total,
                "sent": sent,
                "failed": failed,
                "remaining": 0,
                "delivery_note": "SMTP acceptance is not Inbox confirmation."
            })

            return

        try:
            for index, item in enumerate(recipients):
                address = item["email"]

                yield ndjson({
                    "type": "recipient",
                    "email": address
                })

                try:
                    personalized_subject = personalize(subject, item)
                    personalized_body = personalize(
                        body,
                        item,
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

                    refused = server.sendmail(
                        gmail,
                        [address],
                        message.as_string()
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
                    TimeoutError
                ):
                    failed += 1
                    result = "failed"

                    error_message = (
                        "SMTP connection interrupted. Remaining messages were not attempted; "
                        "check Gmail Sent before retrying."
                    )

                    yield ndjson({
                        "type": "progress",
                        "email": address,
                        "result": result,
                        "error": error_message,
                        "total": total,
                        "sent": sent,
                        "failed": failed,
                        "remaining": total - sent - failed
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
                            "remaining": total - sent - failed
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
                    "remaining": total - sent - failed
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
            "message": "Sending process completed.",
            "delivery_note": (
                "Gmail SMTP accepted means Gmail accepted the message for processing; "
                "it does not confirm Inbox placement."
            )
        })

    response = Response(
        generate(),
        content_type="application/x-ndjson; charset=utf-8"
    )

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
        "parallel_sends": 1,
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
    app.run(host="0.0.0.0", port=5000, debug=False)
