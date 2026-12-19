# AI-Powered Email Security & Phishing Detection Dashboard

Starter scaffold for a Gmail-connected defensive email security dashboard.

## Current milestone
- React + Vite frontend starter
- Flask backend starter
- Health-check API
- Environment template and safe Git defaults

## Planned milestones
1. Scaffold and local development
2. Google OAuth 2.0 (read-only Gmail access, offline refresh)
3. Gmail synchronization and message parsing
4. Explainable phishing/risk analysis
5. Database persistence and dashboard history
6. Gmail Pub/Sub push monitoring, renewal and fallback sync
7. Cloud deployment and production hardening

## Requirements
- Python 3.11+ recommended
- Node.js 20+ recommended
- MySQL 8+ (introduced in a later milestone)

## Run backend (Windows PowerShell)
```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
python app.py
```
Backend: http://127.0.0.1:5000/api/health

## Run frontend (second terminal)
```powershell
cd frontend
npm install
npm run dev
```
Frontend: http://localhost:5173

## Gmail integration security
- Never ask for or store a Gmail password.
- Use Google's OAuth consent screen and server-side OAuth code flow.
- Request only the minimum scopes required. Reading full message content requires `gmail.readonly`, which Google classifies as a restricted scope.
- Keep OAuth client secrets and refresh tokens on the backend, encrypted at rest in a production deployment.
- Do not commit `.env`, OAuth client secrets, tokens, or real email content.
- Start with your own test Gmail account and synthetic test emails.
- Production use of restricted Gmail data can require Google's verification and security assessment. Review current Google requirements before public launch.

## Current limitation
This scaffold does not yet connect to Gmail or classify real emails. Those are implemented in the next milestones after OAuth credentials and Google Cloud configuration are prepared.
