# ChoreGuard

A secure, cloud-based chore management web app for households and shared apartments.
CSCC Cybersecurity capstone project, built in three phases:

1. **Build** – requirements, threat model, data model, and a local prototype (this stage)
2. **Deploy** – move the backend to AWS (Lambda, API Gateway, DynamoDB, Cognito)
3. **Secure** – least-privilege IAM, server-side authorization, logging, and security testing

## Project layout

```
backend/            Flask API (Python) and SQLite database
  app.py            API routes
  db.py             database connection
  schema.sql        tables: users, households, memberships, chores
frontend/           HTML/JavaScript pages that call the API
docs/diagrams/      architecture, data model, and data-flow diagrams
ThreatDragonModels/ threat model (created by OWASP Threat Dragon)
```

## Run it locally

Requires Python 3.10 or newer.

```
python -m venv venv
venv\Scripts\activate          # Windows  (macOS/Linux: source venv/bin/activate)
pip install -r requirements.txt
python backend/app.py
```

Open http://127.0.0.1:5000. The page should say **API status: ok**.
