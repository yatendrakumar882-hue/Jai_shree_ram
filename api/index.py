import os
import re
import ssl
import json
import time
import hmac
import html
import secrets
import smtplib
import logging

from datetime import datetime, timezone, timedelta
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from html.parser import HTMLParser

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    jsonify,
    Response,
    stream_with_context,
)

from werkzeug.middleware.proxy_fix import ProxyFix


# ============================================================
# PROJECT PATHS
# ============================================================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")


# ============================================================
# ENVIRONMENT / APP CONFIGURATION
# ============================================================

SESSION_SECRET = os.environ.get("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.environ.get("LOGIN_PASSWORD", "")

CONFIG_READY = len(SESSION_SECRET) >= 32 and bool(LOGIN_PASSWORD)

app = Flask(
    __name__,
    template_folder=TEMPLATE_DIR,
    static_folder=STATIC_DIR,
    static_url_path="/static",
)

app.wsgi_app = ProxyFix(
    app.wsgi_app,
    x_for=1,
    x_proto=1,
    x_host=1,
)

# A stable SESSION_SECRET must be configured in Vercel.
# The fallback only allows the module to initialize so /health can explain the problem.
app.secret_key = (
    SESSION_SECRET if len(SESSION_SECRET) >= 32 else secrets.token_hex(32)
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=512 * 1024,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# ============================================================
# GMAIL SMTP SETTINGS
# ============================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25
MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 30000

# Conservative pacing for predictable SMTP operation.
# Pacing does not control Gmail's spam classification or guarantee Inbox placement.
MIN_SEND_INTERVAL = 0.1


# ============================================================
# EMAIL VALIDATION / HELPERS
# ============================================================

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


def valid_email(address):
    if not isinstance(address, str):
        return False
    address = address.strip()
    return len(address) <= 254 and bool(EMAIL_RE.fullmatch(address))


def clean_header(value, limit=180):
    """Remove header line breaks to prevent header injection."""
    value = str(value or "").replace("\r", " ").replace("\n", " ")
    return value.strip()[:limit]


def configuration_error():
    if len(SESSION_SECRET) < 32:
        return (
            "SESSION_SECRET is missing or too short. "
            "Set a random secret of at least 32 characters in Vercel."
        )
    if not LOGIN_PASSWORD:
        return "LOGIN_PASSWORD is missing. Set it in Vercel Environment Variables."
    return None


def parse_recipients(items):
    """Validate, normalize and deduplicate recipient addresses."""
    if not isinstance(items, list):
        raise ValueError("Recipients must be supplied as a list.")
    if len(items) > MAX_RECIPIENTS:
        raise ValueError(f"Maximum {MAX_RECIPIENTS} recipients per batch.")

    recipients = []
    seen = set()

    for item in items:
        if not isinstance(item, str):
            raise ValueError("Invalid recipient entry.")
        address = item.strip().lower()
        if not valid_email(address):
            raise ValueError(f"Invalid email address: {address[:100]}")
        if address not in seen:
            seen.add(address)
            recipients.append(address)

    if not recipients:
        raise ValueError("Add at least one valid recipient email address.")

    return recipients


# ============================================================
# AUTHENTICATION / CSRF
# ============================================================

def logged_in():
    return session.get("authenticated") is True


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def csrf_ok():
    supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    if not supplied and request.is_json:
        data = request.get_json(silent=True) or {}
        supplied = data.get("csrf_token", "")

    expected = session.get("csrf_token", "")
    return bool(
        supplied
        and expected
        and hmac.compare_digest(str(supplied), str(expected))
    )


# ============================================================
# PERSONALIZATION
# ============================================================

def personalize(value, recipient, sender_name):
    value = str(value or "")
    local_part = recipient.split("@", 1)[0]
    first_part = re.split(r"[._+-]+", local_part, maxsplit=1)[0]
    name = re.sub(r"[^A-Za-z0-9' -]", "", first_part).strip() or "there"

    replacements = {
        "{{hi}}": "Hi",
        "{{hello}}": "Hello",
        "{{thanks}}": "Thank you",
        "{{name}}": name,
        "{{email}}": recipient,
        "{{ref_code}}": secrets.token_hex(4).upper(),
        "{{sender_name}}": sender_name,
    }

    for key, replacement in replacements.items():
        value = value.replace(key, replacement)

    return value


# ============================================================
# HTML TO PLAIN TEXT
# ============================================================

class TextExtractor(HTMLParser):
    BLOCK_TAGS = {
        "address", "article", "aside", "blockquote", "br", "div",
        "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header",
        "hr", "li", "main", "ol", "p", "section", "table", "tr", "ul",
    }

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self.skip_depth += 1
        elif not self.skip_depth and tag in self.BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head") and self.skip_depth:
            self.skip_depth -= 1
        elif not self.skip_depth and tag in self.BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip_depth and data:
            self.parts.append(data)


def html_to_plain_text(value):
    parser = TextExtractor()
    try:
        parser.feed(value)
        parser.close()
        text = "".join(parser.parts)
    except Exception:
        text = html.unescape(re.sub(r"<[^>]*>", " ", value))

    lines = [re.sub(r"[ \t\xa0]+", " ", line).strip() for line in text.splitlines()]
    output = []
    previous_blank = True
    for line in lines:
        if line:
            output.append(line)
            previous_blank = False
        elif not previous_blank:
            output.append("")
            previous_blank = True
    return "\n".join(output).strip()


# ============================================================
# BUILD A WELL-FORMED EMAIL
# ============================================================

def build_message(recipient, gmail, sender_name, subject, body, is_html):
    personalized_subject = clean_header(
        personalize(subject, recipient, sender_name),
        MAX_SUBJECT_LENGTH,
    )
    personalized_body = personalize(body, recipient, sender_name)

    message = EmailMessage()
    message["Subject"] = personalized_subject
    message["From"] = formataddr((clean_header(sender_name, 80), gmail)) if sender_name else gmail
    message["To"] = recipient
    # Replies and opt-out requests go to the authenticated sender.
    message["Reply-To"] = gmail
    message["List-Unsubscribe"] = f"<mailto:{gmail}?subject=Unsubscribe>"
    message["Date"] = datetime.now(timezone.utc).strftime(
        "%a, %d %b %Y %H:%M:%S +0000"
    )
    message["Message-ID"] = make_msgid()

    # Keep the opt-out mechanism in the List-Unsubscribe header, but do not
    # append a visible footer or link to the user's message content.
    if is_html:
        plain_text = html_to_plain_text(personalized_body)
        if not plain_text:
            raise ValueError("HTML message must contain readable text.")
        message.set_content(plain_text, subtype="plain", charset="utf-8")
        message.add_alternative(
            personalized_body,
            subtype="html",
            charset="utf-8",
        )
    else:
        message.set_content(personalized_body, subtype="plain", charset="utf-8")

    return message


# ============================================================
# SMTP RESULT CLASSIFICATION
# ============================================================

def smtp_result_for_exception(exc):
    code = getattr(exc, "smtp_code", None)
    try:
        code = int(code) if code is not None else None
    except (TypeError, ValueError):
        code = None

    detail = getattr(exc, "smtp_error", b"")
    if isinstance(detail, bytes):
        detail = detail.decode("utf-8", errors="replace")
    detail = str(detail or exc)[:220]

    # Gmail 4.7.28 is a rate-limit/quota response. Do not keep sending.
    if "4.7.28" in detail:
        return "temporary", "Gmail rate limit (4.7.28). Sending stopped; wait at least 10 minutes before checking and retrying."

    if code is not None and 400 <= code < 500:
        return "temporary", f"Temporary SMTP rejection ({code}): {detail}"

    if code is not None and code >= 500:
        return "failed", f"Permanent SMTP rejection ({code}): {detail}"

    return "failed", f"SMTP error: {detail}"


# ============================================================
# SECURITY HEADERS
# ============================================================

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    return response


# ============================================================
# ROUTES: HOME / LOGIN / DASHBOARD / LOGOUT
# ============================================================

@app.get("/")
def home():
    return redirect(url_for("dashboard" if logged_in() else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = configuration_error()

    if request.method == "POST":
        if error:
            return render_template("login.html", error=error), 503

        password = request.form.get("password", "")
        if hmac.compare_digest(password, LOGIN_PASSWORD):
            session.clear()
            session["authenticated"] = True
            session.permanent = True
            csrf_token()
            return redirect(url_for("dashboard"))

        error = "Incorrect password. Please try again."
        return render_template("login.html", error=error), 401

    return render_template("login.html", error=error)


@app.get("/dashboard")
def dashboard():
    if not logged_in():
        return redirect(url_for("login"))

    error = configuration_error()
    if error:
        return render_template("login.html", error=error), 503

    return render_template("index.html", csrf_token=csrf_token())


@app.post("/logout")
def logout():
    if not logged_in():
        return jsonify({"ok": False, "error": "Please log in again."}), 401
    if not csrf_ok():
        return jsonify({"ok": False, "error": "Security token expired."}), 403

    session.clear()
    return jsonify({"ok": True})


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/health")
def health():
    return jsonify({
        "ok": True,
        "configuration_ready": CONFIG_READY,
        "templates_directory_exists": os.path.isdir(TEMPLATE_DIR),
        "static_directory_exists": os.path.isdir(STATIC_DIR),
        "login_template_exists": os.path.isfile(os.path.join(TEMPLATE_DIR, "login.html")),
        "dashboard_template_exists": os.path.isfile(os.path.join(TEMPLATE_DIR, "index.html")),
        "smtp_host": SMTP_HOST,
        "smtp_port": SMTP_PORT,
        "max_recipients": MAX_RECIPIENTS,
        "smtp_connections_per_batch": 1,
        "seconds_between_messages": MIN_SEND_INTERVAL,
        "theoretical_max_messages_per_second": round(1 / MIN_SEND_INTERVAL, 2),
        "delivery_status_note": (
            "SMTP accepted means the receiving server accepted the message; "
            "it does not confirm Inbox or Primary placement."
        ),
        "opt_out_header_enabled": True,
    })


# ============================================================
# SEND BATCH: ONE SMTP CONNECTION, STEADY PACE, NO AUTO-RETRY
# ============================================================

@app.post("/send-batch")
def send_batch():
    if not logged_in():
        return jsonify({"ok": False, "error": "Please log in again."}), 401

    error = configuration_error()
    if error:
        return jsonify({"ok": False, "error": error}), 503

    if not csrf_ok():
        return jsonify({"ok": False, "error": "Security token expired. Refresh the page."}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"ok": False, "error": "Invalid request data."}), 400

    gmail = str(data.get("gmail") or "").strip().lower()
    app_password = str(data.get("app_password") or "").replace(" ", "").strip()
    sender_name = clean_header(data.get("sender_name") or "", 80)
    subject = clean_header(data.get("subject") or "", MAX_SUBJECT_LENGTH)
    body = data.get("body")
    is_html = data.get("is_html") is True
    consent = data.get("consent") is True

    if not consent:
        return jsonify({"ok": False, "error": "Only send to people who explicitly agreed to receive these emails."}), 400

    if not valid_email(gmail) or not gmail.endswith("@gmail.com") or not app_password:
        return jsonify({"ok": False, "error": "Enter a valid Gmail address and Gmail App Password."}), 400

    if len(app_password) > 200:
        return jsonify({"ok": False, "error": "Invalid App Password."}), 400

    if not subject or not isinstance(body, str) or not body.strip():
        return jsonify({"ok": False, "error": "Subject and message are required."}), 400

    if len(subject) > MAX_SUBJECT_LENGTH or len(body) > MAX_BODY_LENGTH:
        return jsonify({"ok": False, "error": "Subject or message exceeds the allowed length."}), 400

    try:
        recipients = parse_recipients(data.get("recipients"))
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    if gmail in recipients:
        return jsonify({"ok": False, "error": "Remove the sender Gmail address from recipients."}), 400

    batch = {
        "gmail": gmail,
        "app_password": app_password,
        "sender_name": sender_name,
        "subject": subject,
        "body": body,
        "is_html": is_html,
        "recipients": recipients,
    }

    def make_event(payload):
        return json.dumps(payload, ensure_ascii=False) + "\n"

    def generate_events():
        total = len(batch["recipients"])
        sent = 0
        failed = 0
        uncertain = 0
        stopped = False
        last_send_at = None
        server = None

        yield make_event({"event": "start", "total": total})

        try:
            context = ssl.create_default_context()
            server = smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                context=context,
                timeout=SMTP_TIMEOUT,
            )
            server.login(batch["gmail"], batch["app_password"])

            for index, recipient in enumerate(batch["recipients"]):
                # Maintain a steady rate between messages; do not burst.
                if last_send_at is not None:
                    elapsed = time.monotonic() - last_send_at
                    wait_for = MIN_SEND_INTERVAL - elapsed
                    if wait_for > 0:
                        time.sleep(wait_for)

                message = build_message(
                    recipient=recipient,
                    gmail=batch["gmail"],
                    sender_name=batch["sender_name"],
                    subject=batch["subject"],
                    body=batch["body"],
                    is_html=batch["is_html"],
                )

                try:
                    refused = server.send_message(
                        message,
                        from_addr=batch["gmail"],
                        to_addrs=[recipient],
                    )
                    last_send_at = time.monotonic()

                    if refused:
                        failed += 1
                        yield make_event({
                            "event": "progress",
                            "email": recipient,
                            "status": "failed",
                            "error": "Recipient refused by Gmail SMTP.",
                            "sent": sent,
                            "failed": failed,
                            "uncertain": uncertain,
                            "total": total,
                        })
                    else:
                        sent += 1
                        yield make_event({
                            "event": "progress",
                            "email": recipient,
                            "status": "sent",
                            "error": "",
                            "sent": sent,
                            "failed": failed,
                            "uncertain": uncertain,
                            "total": total,
                        })

                except smtplib.SMTPRecipientsRefused as exc:
                    failed += 1
                    detail = str(exc)[:220]
                    yield make_event({
                        "event": "progress",
                        "email": recipient,
                        "status": "failed",
                        "error": "Recipient rejected: " + detail,
                        "sent": sent,
                        "failed": failed,
                        "uncertain": uncertain,
                        "total": total,
                    })

                except smtplib.SMTPResponseException as exc:
                    classification, detail = smtp_result_for_exception(exc)
                    if classification == "temporary":
                        stopped = True
                        # Current message was rejected, not accepted.
                        failed += 1
                        yield make_event({
                            "event": "progress",
                            "email": recipient,
                            "status": "failed",
                            "error": detail,
                            "sent": sent,
                            "failed": failed,
                            "uncertain": uncertain,
                            "total": total,
                        })
                        break

                    failed += 1
                    yield make_event({
                        "event": "progress",
                        "email": recipient,
                        "status": "failed",
                        "error": detail,
                        "sent": sent,
                        "failed": failed,
                        "uncertain": uncertain,
                        "total": total,
                    })

                except (TimeoutError, OSError, smtplib.SMTPServerDisconnected) as exc:
                    # The server may have accepted DATA before the connection failed.
                    # Mark uncertain and stop; never auto-retry an ambiguous message.
                    uncertain += 1
                    stopped = True
                    yield make_event({
                        "event": "progress",
                        "email": recipient,
                        "status": "uncertain",
                        "error": "Connection interrupted; delivery is uncertain. Check Gmail Sent before retrying.",
                        "sent": sent,
                        "failed": failed,
                        "uncertain": uncertain,
                        "total": total,
                    })
                    break

            pending = total - sent - failed - uncertain
            logger.info(
                "Batch finished: total=%d smtp_accepted=%d failed=%d uncertain=%d pending=%d stopped=%s",
                total, sent, failed, uncertain, pending, stopped
            )
            yield make_event({
                "event": "complete",
                "sent": sent,
                "failed": failed,
                "uncertain": uncertain,
                "pending": pending,
                "total": total,
                "stopped": stopped,
                "message": (
                    "Gmail SMTP accepted the listed messages; Inbox/Primary placement is not confirmed. "
                    "Honor every unsubscribe request and suppress opted-out recipients from future sends."
                ),
                "stop_reason": (
                    "Temporary Gmail rejection. Do not retry for at least 10 minutes; review the error and Gmail Sent first."
                    if stopped else ""
                ),
            })

        except smtplib.SMTPAuthenticationError:
            yield make_event({
                "event": "error",
                "error": "Gmail authentication failed. Check that 2-Step Verification is enabled and use a valid Gmail App Password.",
            })

        except smtplib.SMTPResponseException as exc:
            classification, detail = smtp_result_for_exception(exc)
            yield make_event({
                "event": "error",
                "error": detail if classification == "temporary" else "Gmail SMTP rejected the connection: " + detail,
            })

        except (TimeoutError, OSError, smtplib.SMTPException):
            logger.exception("SMTP connection failed")
            yield make_event({
                "event": "error",
                "error": "SMTP connection failed. Check Gmail settings and Vercel Runtime Logs.",
            })

        except GeneratorExit:
            logger.info("Browser disconnected during sending stream.")
            raise

        except Exception:
            logger.exception("Unexpected batch sending error")
            yield make_event({
                "event": "error",
                "error": "Unexpected server error. Check Vercel Runtime Logs.",
            })

        finally:
            if server is not None:
                try:
                    server.quit()
                except Exception:
                    try:
                        server.close()
                    except Exception:
                        pass
            # Drop the local reference to the credential after the batch.
            batch["app_password"] = ""

    return Response(
        stream_with_context(generate_events()),
        mimetype="application/x-ndjson",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
        },
    )


# ============================================================
# VERCEL ENTRY POINT
# ============================================================

handler = app
