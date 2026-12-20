# ==========================================
# AI EMAIL SECURITY - BACKEND
# ==========================================

import os
import traceback

from dotenv import load_dotenv


# ==========================================
# ENVIRONMENT CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_PATH = os.path.join(BASE_DIR, ".env")
TOKEN_FILE = os.path.join(BASE_DIR, "token.json")
MODEL_FILE = os.path.join(BASE_DIR, "ml", "model.pkl")

# Load .env before importing OAuth libraries
load_dotenv(ENV_PATH, override=True)

# Local HTTP OAuth testing ONLY
os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"
os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "1"


# ==========================================
# IMPORTS
# ==========================================

import base64
import html
import json
import re

import joblib
import requests
from supabase import create_client

SUPABASE_URL = os.getenv('SUPABASE_URL')
SUPABASE_KEY = os.getenv('SUPABASE_KEY')
supabase = create_client(SUPABASE_URL, SUPABASE_KEY) if SUPABASE_URL and SUPABASE_KEY else None

from flask import Flask, jsonify, redirect, session, request
from flask_cors import CORS

from google_auth_oauthlib.flow import Flow
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
from googleapiclient.discovery import build


# ==========================================
# GOOGLE CONFIGURATION
# ==========================================

SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly"
]


# ==========================================
# ML MODEL HELPERS
# ==========================================

_model_cache = {"model": None}


def load_model():
    """Load ml/model.pkl once and reuse it."""

    if _model_cache["model"] is None:

        if not os.path.exists(MODEL_FILE):
            raise FileNotFoundError(
                "ml/model.pkl not found. Train the model first: "
                "python ml\\train_model.py"
            )

        _model_cache["model"] = joblib.load(MODEL_FILE)

    return _model_cache["model"]


def clean_text_for_model(text):
    """Make email text look like the training data:
    lowercase, no punctuation, single spaces."""

    text = text.lower()
    text = re.sub(r"[^a-z0-9\s]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()

    return text[:20000]


def get_threat_level(risk_score):
    """Starter thresholds (my own guess, tune them later)."""

    if risk_score is None:
        return "Unknown"

    if risk_score >= 70:
        return "Phishing"

    if risk_score >= 30:
        return "Suspicious"

    return "Safe"


# ==========================================
# GMAIL MESSAGE PARSING HELPERS
# ==========================================

def decode_body_data(data):
    """Gmail sends body text as base64url. Convert it to normal text."""

    if not data:
        return ""

    padded = data + "=" * (-len(data) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("utf-8"))

    return raw.decode("utf-8", errors="replace")


def html_to_text(html_text):
    """Very simple HTML to text (no extra library needed)."""

    html_text = re.sub(
        r"(?is)<(script|style).*?>.*?</\1>",
        " ",
        html_text
    )
    html_text = re.sub(r"(?s)<[^>]+>", " ", html_text)

    return html.unescape(html_text)


def collect_parts(payload, plain_parts, html_parts, attachments):
    """Walk through the email parts and collect text and attachment names."""

    mime_type = payload.get("mimeType", "")
    filename = payload.get("filename", "")
    body = payload.get("body", {})

    if filename:
        attachments.append(filename)

    elif mime_type == "text/plain":
        plain_parts.append(decode_body_data(body.get("data")))

    elif mime_type == "text/html":
        html_parts.append(decode_body_data(body.get("data")))

    for part in payload.get("parts", []) or []:
        collect_parts(part, plain_parts, html_parts, attachments)


def parse_gmail_message(message):
    """Turn a raw Gmail message into simple fields."""

    payload = message.get("payload", {})

    headers = {
        header["name"].lower(): header["value"]
        for header in payload.get("headers", [])
    }

    plain_parts = []
    html_parts = []
    attachments = []

    collect_parts(payload, plain_parts, html_parts, attachments)

    if plain_parts:
        body_text = "\n".join(plain_parts)
    else:
        body_text = html_to_text("\n".join(html_parts))

    return {
        "id": message.get("id"),
        "sender": headers.get("from", ""),
        "subject": headers.get("subject", ""),
        "date": headers.get("date", ""),
        "snippet": html.unescape(message.get("snippet", "")),
        "body_text": body_text,
        "attachments": attachments
    }


def score_email(model, subject, body_text):
    """Return phishing probability as a 0-100 score (or None if no text)."""

    cleaned = clean_text_for_model(subject + " " + body_text)

    # Too little English text (empty, image-only, other language)
    if len(cleaned.split()) < 3:
        return None

    classes = list(model.classes_)
    phishing_index = classes.index(1)

    probability = model.predict_proba([cleaned])[0][phishing_index]

    return round(float(probability) * 100, 1)


# ==========================================
# CREATE FLASK APP
# ==========================================

def create_app():

    app = Flask(__name__)

    app.config["SECRET_KEY"] = os.getenv(
        "SECRET_KEY",
        "development-only-change-me"
    )

    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = False

    CORS(
        app,
        resources={
            r"/api/*": {
                "origins": os.getenv(
                    "FRONTEND_ORIGIN",
                    "http://localhost:5173"
                )
            }
        },
        supports_credentials=True
    )

    # ======================================
    # GOOGLE OAUTH FLOW
    # ======================================

    def get_google_flow(state=None):

        client_id = os.getenv("GOOGLE_CLIENT_ID")
        client_secret = os.getenv("GOOGLE_CLIENT_SECRET")
        redirect_uri = os.getenv("GOOGLE_REDIRECT_URI")

        if not client_id:
            raise ValueError("Google Client ID is missing")

        if not client_secret:
            raise ValueError("Google Client Secret is missing")

        if not redirect_uri:
            raise ValueError("Google Redirect URI is missing")

        client_config = {
            "web": {
                "client_id": client_id,
                "client_secret": client_secret,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "redirect_uris": [redirect_uri]
            }
        }

        flow = Flow.from_client_config(
            client_config,
            scopes=SCOPES,
            state=state,
            autogenerate_code_verifier=True
        )

        flow.redirect_uri = redirect_uri

        return flow

    # ======================================
    # SAVED GOOGLE CREDENTIALS
    # ======================================

    def get_saved_credentials():

        if not os.path.exists(TOKEN_FILE):
            return None

        try:

            credentials = Credentials.from_authorized_user_file(
                TOKEN_FILE,
                SCOPES
            )

            if credentials.expired and credentials.refresh_token:

                credentials.refresh(Request())

                with open(
                    TOKEN_FILE,
                    "w",
                    encoding="utf-8"
                ) as token_file:

                    token_file.write(credentials.to_json())

            if not credentials.valid:
                return None

            if not credentials.has_scopes(SCOPES):
                return None

            return credentials

        except Exception:

            print("\nSAVED CREDENTIAL ERROR:")
            traceback.print_exc()

            return None

    # ======================================
    # GET GMAIL EMAIL
    # ======================================

    def get_gmail_email(credentials):

        gmail_service = build(
            "gmail",
            "v1",
            credentials=credentials
        )

        profile = gmail_service.users().getProfile(
            userId="me"
        ).execute()

        return profile.get("emailAddress")

    # ======================================
    # HEALTH CHECK
    # ======================================

    @app.get("/api/health")
    def health():

        credentials = get_saved_credentials()

        return jsonify({
            "status": "healthy",
            "service": "AI Email Security API",
            "gmail_connected": credentials is not None,
            "monitoring": "not_configured"
        })

    # ======================================
    # DASHBOARD SUMMARY
    # ======================================

    @app.get("/api/dashboard/summary")
    def dashboard_summary():

        return jsonify({
            "total_scanned": 0,
            "safe": 0,
            "suspicious": 0,
            "phishing": 0,
            "mode": "starter"
        })

    # ======================================
    # GOOGLE LOGIN
    # ======================================

    @app.get("/api/auth/google")
    def google_login():

        try:

            flow = get_google_flow()

            authorization_url, state = flow.authorization_url(
                access_type="offline",
                prompt="select_account consent"
            )

            # Save OAuth state
            session["oauth_state"] = state

            # Save PKCE verifier for callback
            session["oauth_code_verifier"] = flow.code_verifier

            print("\n========== GOOGLE LOGIN ==========")
            print("Authorization URL generated")
            print("OAuth state saved")
            print("PKCE verifier saved")
            print("Requested scopes:", SCOPES)
            print("==================================")

            return redirect(authorization_url)

        except Exception as error:

            print("\nGOOGLE LOGIN ERROR:")
            traceback.print_exc()

            return jsonify({
                "error": "Google login initialization failed",
                "details": str(error)
            }), 500

    # ======================================
    # GOOGLE CALLBACK
    # ======================================

    @app.get("/api/auth/google/callback")
    def google_callback():

        try:

            print("\n========== GOOGLE CALLBACK ==========")
            print("Callback reached")

            saved_state = session.get("oauth_state")
            returned_state = request.args.get("state")

            if not saved_state or saved_state != returned_state:

                raise ValueError(
                    "Invalid or expired OAuth state. Please login again."
                )

            authorization_code = request.args.get("code")

            if not authorization_code:

                raise ValueError(
                    "Google authorization code not received. "
                    + str(request.args.get("error"))
                )

            saved_verifier = session.get("oauth_code_verifier")

            if not saved_verifier:

                raise ValueError(
                    "OAuth PKCE verifier missing. Please login again."
                )

            # Recreate OAuth flow using saved state
            flow = get_google_flow(state=saved_state)

            # Restore original PKCE verifier
            flow.code_verifier = saved_verifier

            print("OAuth state verified")
            print("PKCE verifier restored")
            print(
                "RELAX TOKEN SCOPE:",
                repr(os.environ.get("OAUTHLIB_RELAX_TOKEN_SCOPE"))
            )
            print("Requested scopes:", SCOPES)
            print("Exchanging authorization code...")

            # IMPORTANT: Exchange authorization code for token
            flow.fetch_token(
                code=authorization_code
            )

            credentials = flow.credentials

            print("Token received successfully")
            print("Granted scopes:", credentials.scopes)

            # Verify Gmail read permission
            if not credentials.has_scopes(SCOPES):

                raise ValueError(
                    "Gmail read-only permission was not granted."
                )

            print("Gmail permission verified")

            # Get authenticated Gmail account
            user_email = get_gmail_email(credentials)

            if not user_email:

                raise ValueError(
                    "Gmail account email not received."
                )

            # Save credentials
            with open(
                TOKEN_FILE,
                "w",
                encoding="utf-8"
            ) as token_file:

                token_file.write(credentials.to_json())

            # Clear OAuth session values
            session.pop("oauth_state", None)
            session.pop("oauth_code_verifier", None)

            frontend_url = os.getenv(
                "FRONTEND_ORIGIN",
                "http://localhost:5173"
            )

            print("Gmail connected:", user_email)
            print("Token saved successfully")
            print("====================================")

            return redirect(
                frontend_url + "/?gmail_connected=true"
            )

        except Exception as error:

            print("\n========== GOOGLE OAUTH ERROR ==========")
            print("Error type:", type(error).__name__)
            print("Error details:", str(error))
            traceback.print_exc()
            print("=========================================")

            return jsonify({
                "error": "Google authentication failed",
                "error_type": type(error).__name__,
                "details": str(error)
            }), 400

    # ======================================
    # CHECK GMAIL CONNECTION
    # ======================================

    @app.get("/api/auth/status")
    def auth_status():

        credentials = get_saved_credentials()

        if credentials is None:

            return jsonify({
                "connected": False,
                "authenticated": False,
                "gmail_connected": False,
                "email": None
            })

        try:

            user_email = get_gmail_email(credentials)

            return jsonify({
                "connected": True,
                "authenticated": True,
                "gmail_connected": True,
                "email": user_email
            })

        except Exception:

            print("\nAUTH STATUS ERROR:")
            traceback.print_exc()

            return jsonify({
                "connected": False,
                "authenticated": False,
                "gmail_connected": False,
                "email": None
            })

    # ======================================
    # NEW: DISCONNECT GMAIL
    # Deletes token.json, revokes access at Google, clears session.
    # After this the user can connect a different Gmail account.
    # ======================================

    @app.post("/api/auth/disconnect")
    def disconnect_gmail():

        revoked = False

        try:

            if os.path.exists(TOKEN_FILE):

                # Try to tell Google to cancel the permission too
                try:

                    with open(
                        TOKEN_FILE,
                        "r",
                        encoding="utf-8"
                    ) as token_file:

                        token_data = json.load(token_file)

                    token_value = (
                        token_data.get("refresh_token")
                        or token_data.get("token")
                    )

                    if token_value:

                        response = requests.post(
                            "https://oauth2.googleapis.com/revoke",
                            params={"token": token_value},
                            headers={
                                "Content-Type":
                                "application/x-www-form-urlencoded"
                            },
                            timeout=10
                        )

                        revoked = response.status_code == 200

                except Exception:

                    # Revoke is a bonus. Local disconnect must still work.
                    print("\nTOKEN REVOKE WARNING:")
                    traceback.print_exc()

                # Most important step: delete the saved login
                os.remove(TOKEN_FILE)

            session.clear()

            print("\nGmail disconnected. Google revoke done:", revoked)

            return jsonify({
                "disconnected": True,
                "google_access_revoked": revoked
            })

        except Exception as error:

            print("\nDISCONNECT ERROR:")
            traceback.print_exc()

            return jsonify({
                "error": "Could not disconnect Gmail",
                "error_type": type(error).__name__,
                "details": str(error)
            }), 500

    # ======================================
    # NEW: FETCH AND SCORE GMAIL EMAILS
    # Example: /api/emails?limit=10
    # ======================================

    @app.get("/api/emails")
    def list_emails():

        credentials = get_saved_credentials()

        if credentials is None:

            return jsonify({
                "error": "Gmail is not connected",
                "details": "Connect Gmail first using /api/auth/google"
            }), 401

        try:
            limit = int(request.args.get("limit", 10))
        except ValueError:
            limit = 10

        # Keep it small for now (1 to 25 emails)
        limit = max(1, min(limit, 25))

        try:

            model = load_model()

            gmail_service = build(
                "gmail",
                "v1",
                credentials=credentials
            )

            listing = gmail_service.users().messages().list(
                userId="me",
                maxResults=limit,
                labelIds=["INBOX"]
            ).execute()

            emails = []
            counts = {
                "Safe": 0,
                "Suspicious": 0,
                "Phishing": 0,
                "Unknown": 0
            }

            for item in listing.get("messages", []):

                message = gmail_service.users().messages().get(
                    userId="me",
                    id=item["id"],
                    format="full"
                ).execute()

                parsed = parse_gmail_message(message)

                risk_score = score_email(
                    model,
                    parsed["subject"],
                    parsed["body_text"]
                )

                threat_level = get_threat_level(risk_score)
                counts[threat_level] += 1

                emails.append({
                    "id": parsed["id"],
                    "sender": parsed["sender"],
                    "subject": parsed["subject"],
                    "date": parsed["date"],
                    "snippet": parsed["snippet"],
                    "attachments": parsed["attachments"],
                    "risk_score": risk_score,
                    "threat_level": threat_level
                })

            return jsonify({
                "count": len(emails),
                "summary": counts,
                "emails": emails
            })

        except Exception as error:

            print("\nEMAIL FETCH ERROR:")
            traceback.print_exc()

            return jsonify({
                "error": "Could not fetch or analyze emails",
                "error_type": type(error).__name__,
                "details": str(error)
            }), 500

    return app


# ==========================================
# INITIALIZE APP
# ==========================================

app = create_app()


# ==========================================
# RUN SERVER
# ==========================================

if __name__ == "__main__":

    print("\nAI EMAIL SECURITY BACKEND")

    print("App file:", os.path.abspath(__file__))

    print(
        "Google Client ID loaded:",
        bool(os.getenv("GOOGLE_CLIENT_ID"))
    )

    print(
        "Google Client Secret loaded:",
        bool(os.getenv("GOOGLE_CLIENT_SECRET"))
    )

    print(
        "OAuth insecure transport:",
        os.getenv("OAUTHLIB_INSECURE_TRANSPORT")
    )

    print(
        "OAuth relaxed token scope:",
        os.getenv("OAUTHLIB_RELAX_TOKEN_SCOPE")
    )

    print("Gmail scopes:", SCOPES)

    print("ML model file found:", os.path.exists(MODEL_FILE))

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
        use_reloader=False
    )
