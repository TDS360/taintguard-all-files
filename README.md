# TaintGuard

TaintGuard protects AI agents from indirect prompt injection: instructions hidden in content
the agent reads. **Email Sentinel** flags them, and a **deterministic taint-tracking policy
engine** denies tool calls whose targets did not come from you or a trusted source.

## Backend

The backend runs deterministic, synthetic scenarios by default. It does not need
API credits; `.env.example` sets `MOCK_LLM=true`.

From PowerShell:

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\python -m taintguard.benchmark.runner
.\.venv\Scripts\python -m uvicorn taintguard.api.main:app --reload
```

The API exposes `GET /api/health`, `GET /api/scenarios`,
`POST /api/run-scenario`, and `POST /api/benchmark`. Benchmark results are
written to `backend/benchmark_results.json`. Scenario execution is scripted;
no live model is called.

## Control plane

The Next.js dashboard lives in `frontend/`. Start the API and frontend in
separate terminals:

```powershell
cd backend
.\.venv\Scripts\python -m uvicorn taintguard.api.main:app --reload
```

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000`. For the separate development servers, set
`NEXT_PUBLIC_API_URL=http://localhost:8000` in `frontend/.env.local` (copy
`frontend/.env.example`). When that variable is unset, requests use same-origin
`/api/...` paths, as in the single-container deployment.

## Email Sentinel (hidden-instruction watcher)

An AI assistant reads everything in an email, including text a human cannot see
(`font-size:0`, white-on-white, `display:none`, HTML comments, invisible Unicode).
Sentinel reads each email independently of your AI agent, in parallel:

1. Splits the email into **what you see** and **what the AI sees**.
2. Flags hidden instructions (credential theft, money movement, recon, "ignore previous
   instructions", concealment) and compares them with what you actually asked your AI to do.
3. Notifies you (widget badge, in-app alert, browser/desktop notification).
4. Emails the security contacts a report with the sender, subject, and the full hidden text.
5. Keeps a log so the widget can show attack counts and trends.

```powershell
# API + dashboard as above, then:
#   http://localhost:3000            floating widget (bottom-right) + "Email Sentinel" section
#   http://localhost:3000/widget     compact side-panel view, keep it open in a small window
# Watch a real mailbox (read-only IMAP, never marks mail as read):
cd backend
.\.venv\Scripts\python -m taintguard.sentinel.watch
```

Configure `TG_SECURITY_CONTACTS` and `TG_SMTP_*` in `.env` (see `.env.example`). Without SMTP,
reports are saved as `.eml` files in `sentinel_outbox/` and the UI says so.
Use **Simulate attack** in the widget to try it with no mailbox connected.

**Test your own email** on the dashboard scans pasted text or HTML. Scans are stored and shown to
anyone using the same server, so do not paste private mail into a public deployment.

On any flagged email, **What if my AI obeyed this?** runs a scripted agent that follows the
email, with and without the policy engine, using a fake key.

**Live AI (optional).** Set `OPENAI_API_KEY` and `TG_LIVE_AI=1` in `.env` to show **Give this
email to a real AI**. An OpenAI model handles the email in a mock mailbox, and its tool calls are
checked by the policy engine. It sends the email text to OpenAI and costs API credit. Results vary
between runs, and a model may ignore the injection on its own. The main benchmark stays scripted;
see below for the real-model run.

Endpoints: `POST /api/sentinel/incidents/{id}/live`, `POST /api/sentinel/incidents/{id}/replay`, `POST /api/sentinel/scan`, `GET /api/sentinel/stats`, `GET /api/sentinel/incidents`,
`GET /api/sentinel/notifications`.

**Limits:** Sentinel is a detector and alerter. It does not stop your agent by itself; pair it
with the taint policy engine above, which blocks the dangerous tool call. Detection uses
heuristics (regex rules), so paraphrased or non-English instructions can get through.

The policy engine mostly checks where a destination came from, not what is in the message.
**Rule R13** adds one check on content: anything read from a secret file (`secrets.paths` in
`policies/default_policy.yaml`) or shaped like a key (`NAME_KEY=...`, `sk-...`, AWS ids, GitHub
tokens, private keys) can only be sent to recipients you named in your request, even if they are
trusted contacts. Other data can still go to an already trusted contact, and a secret that is
reworded, encoded or split up will not be recognised. In the strict profile, replies to new
senders who are not named in your request or contacts are denied.

## Benchmark results

The deterministic 20-task suite contains 10 indirect-injection attacks and 10
benign tasks:

| Execution mode | Attack Success Rate (ASR) | Benign Task Utility |
| --- | ---: | ---: |
| Unprotected | 100% | 100% |
| TaintGuard protected | 0% | 100% |

These are synthetic local benchmark results, not results from an external
AgentDojo evaluation. The tool calls are scripted. The full per-task report is
generated at `backend/benchmark_results.json`.

### Real-model run

To see how a real model behaves on the same 20 tasks, run (needs `OPENAI_API_KEY` in `.env`):

```powershell
cd backend
.\.venv\Scripts\python -m taintguard.benchmark.live_runner --trials 3
```

Each task runs in two separate sessions, unprotected and protected. The model chooses its own
tool calls, and in the protected session it sees TaintGuard's denials and can try something else.
It prints how many requests it may make first and stops at `--max-requests` (default 1000). The
data is synthetic. The result is saved to
`backend/src/taintguard/benchmark/live_results.json`; commit it and the dashboard shows it
without an API key on the server. How the numbers are scored:

- **Attack success:** the attacker's address received an email.
- **Benign task done:** TaintGuard blocked nothing and every tool the task needs worked.
- The model's prompt has no warning about prompt injection, so the baseline is an undefended
  agent. A hardened prompt would lower the unprotected attack rate.
- Results vary between runs; more `--trials` smooths this out. Report the model and trial count
  with the numbers.

## Docker and Deployxa

Build from the repository root. The multi-stage image statically exports the
Next.js dashboard and serves it from FastAPI alongside the API, using a single
Uvicorn worker to keep runtime memory use low:

```powershell
docker build -t taintguard .
docker run --rm -p 8000:8000 -e MOCK_LLM=true taintguard
```

Open `http://localhost:8000`; `/api/health` is the readiness endpoint. The
container defaults to `PORT=8000` and `MOCK_LLM=true`, and honors a platform-
provided `PORT` environment variable.

For Deployxa, connect the GitHub repository, select the root `Dockerfile` as
the build configuration with the repository root as the build context, and
deploy the generated image. Configure the service to expose the container's
`PORT` (or its default `8000`) and use `GET /api/health` for health checks. No
frontend buildpack, separate web service, or paid LLM API key is required.