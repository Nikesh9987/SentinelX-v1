# SentinelX — Next-Gen AI SIEM (by Nikesh Mandal)

> Author: Nikesh Mandal | LinkedIn: https://www.linkedin.com/in/nikesh-mandal-6a208a216/ | GitHub: https://github.com/Nikesh9987
> Repo: https://github.com/Nikesh9987/SentinelX-v1

## Environment (FIXED)
- OS: Windows 10/11 only | Shell: **CMD** (cd /d, copy, venv\Scripts\activate.bat) | No Docker, no Linux commands
- Root: `G:\Cyber Security Tools\SIEM TOOLS Nikesh`
- Backend: Python 3.11+, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.0 (sync), SQLite -> PostgreSQL/Supabase via `.env`
- Agent: `agent/agent.py` | Rules: YAML Sigma-lite + MITRE | AI/TI: Gemini/Groq/OpenAI + AbuseIPDB/VirusTotal (mock fallback)
- Frontend: Next.js App Router + TS + Tailwind + Lucide + Recharts (Vercel)

## Phase Plan
| Phase | Scope | Status |
|-------|-------|--------|
| 1/6 | Scaffold: state, .gitignore, requirements, .env.example | DONE |
| 2/6 | Data layer: config, database, models, schemas | DONE |
| 3/6 | Engine: mitre.py, normalizer.py, rule_engine.py, 6 YAML rules | TODO |
| 4/6 | Services + API: ai_triage, enrichment, routers, banner.py, main.py, Procfile | TODO |
| 5/6 | agent.py + agent_config.json + simulate_attacks.py | TODO |
| 6/6 | Frontend dashboard + README + LICENSE + docs | TODO |

## Completed Files
- PROJECT_STATE.md, .gitignore, backend/requirements.txt, backend/.env.example
- backend/app/config.py, backend/app/database.py, backend/app/models.py, backend/app/schemas.py

## Key Contracts (do not change without updating dependants)
- Models: Event, Alert, RuleState, IOCEnrichment, alert_events; enums Severity, AlertStatus, EventCategory, EventOutcome, Verdict; SEVERITY_WEIGHT
- Event user column is `username`; extra fields in `extra` (JSON); dedupe key `event_uid` (sha256)
- DB helpers: Base, engine, SessionLocal, get_db, session_scope, init_db, db_healthcheck, utcnow, UTCDateTime
- Settings: `from app.config import settings` (effective_ai_provider, abuseipdb_enabled, virustotal_enabled, rules_path, cors_origin_list)
- Ingest: POST /api/ingest with IngestRequest, header X-API-Key = INGEST_API_KEY

## Next Exact Files
- backend/app/engine/mitre.py, backend/app/engine/normalizer.py, backend/app/engine/rule_engine.py