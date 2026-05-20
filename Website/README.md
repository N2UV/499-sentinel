# Sentinel Threat Intelligence Platform

A production-grade React + Vite **SOC (Security Operations Center) console** for an AI
threat-intelligence backend. The platform:

- Routes threat records to specialist models (router + network / web / malware / phishing
  specialists + generalist fallback).
- Returns a verdict (benign vs malicious), attack classification, OTX enrichment, risk
  score, recommended action, and an analyst-grade explanation.
- Synthesises **Recommended Fixes** — prioritised remediation steps (isolate host, block
  IP, rotate credentials, engage IR, etc.) — from the backend's output.
- Drives a full **case-management workflow** (New → Investigating → Escalated → Resolved
  → Closed / False Positive) with per-case notes and an audit trail.
- Provides role-based dashboards for **Admin** and **Analyst**.
- Lets admins **add, remove, and manage users** (analysts or other admins) from the UI at
  runtime — new accounts can sign in immediately.

All backend integration is strictly through `src/services/api.js`; the app treats the
backend as an external system.

---

## Tech Stack

- **React 18** + **Vite 5**
- **TailwindCSS 3** — custom SOC palette, dark-only
- **React Router 6**
- **Axios** for HTTP
- **lucide-react** for icons
- **clsx** for class composition

---

## Quick Start

```bash
npm install
npm run dev
```

Open `http://localhost:5173`. Because this is an internal-style console, `/` sends you
straight to `/login` (or to your role dashboard if you're already signed in) — there is
no public marketing page.

The app ships with:
- **Mock API mode** enabled (no backend needed)
- **Mock auth** with two demo users — extend it live from the Admin → Users page

### Mock login credentials

| Role    | Name                  | Email                  | Password      |
| ------- | --------------------- | ---------------------- | ------------- |
| Admin   | Abdulaziz Alzahrani   | `admin@sentinel.io`    | `admin123`    |
| Analyst | Ammar Fahad           | `analyst@sentinel.io`  | `analyst123`  |

Or click a **Quick sign-in** button on the Login page. Once signed in as Admin you can
add more users (analysts or admins) from **Administration → Users → Add User**; their
credentials will work on the very next login.

### Build & preview

```bash
npm run build
npm run preview
```

---

## Project Structure

```
src/
├── main.jsx                       ← wraps app in BrowserRouter + AuthProvider
├── App.jsx                        ← route tree, public / protected / role-guarded
├── index.css                      ← Tailwind base + SOC utility classes
├── context/
│   └── AuthContext.jsx            ← mock auth (login, logout, user, hasRole)
├── services/
│   ├── api.js                     ← single entry for ALL backend calls
│   └── mockApi.js                 ← realistic mock /analyze + /health
├── hooks/
│   ├── useReports.js              ← raw analysis history (localStorage)
│   ├── useCases.js                ← case CRUD + seeded demo cases
│   └── useUsers.js                ← user directory CRUD (add/remove analysts & admins)
├── layouts/
│   ├── DashboardLayout.jsx
│   ├── Sidebar.jsx                ← role-aware navigation
│   └── Topbar.jsx                 ← user menu + logout + mobile nav
├── components/
│   ├── Badge.jsx
│   ├── Card.jsx
│   ├── CaseStatusBadge.jsx
│   ├── EmptyState.jsx
│   ├── ProgressBar.jsx
│   ├── ProtectedRoute.jsx         ← auth + role guard
│   ├── RecommendedFixes.jsx       ← prioritised remediation panel
│   ├── ResultsPanel.jsx           ← routing + prediction + attack + enrichment + risk + explanation + fixes
│   ├── RiskGauge.jsx              ← semicircular SVG gauge
│   ├── Skeleton.jsx
│   ├── Spinner.jsx
│   ├── StatCard.jsx
│   └── VerdictBadge.jsx
├── pages/
│   ├── Login.jsx                  ← enterprise dark login + role selector
│   ├── AdminDashboard.jsx         ← admin overview (cases, workload, backend health)
│   ├── AnalystDashboard.jsx       ← analyst queue, my cases, shortcuts
│   ├── Analyze.jsx                ← submit → results → create case
│   ├── Cases.jsx                  ← filtered table (status tabs, scope, search)
│   ├── CaseDetail.jsx             ← full workflow: status, notes, assignment, audit
│   ├── Reports.jsx                ← raw analysis history
│   ├── SystemStatus.jsx           ← router / models / enrichment health
│   └── admin/
│       ├── UsersAndAnalysts.jsx   ← admin roster (live API / Supabase app_users)
│       ├── AuditLogs.jsx          ← every case-event, CSV export
│       └── Settings.jsx           ← integrations, API keys, access policy
└── utils/
    ├── cases.js                   ← CASE_STATUS, transitions, seed data, title builder
    ├── constants.js               ← risk/action/verdict style tables, sample payloads
    ├── formatters.js              ← date, percent, number, relative time
    ├── mockUsers.js               ← localStorage-backed user directory + ROLES + homeForRole
    ├── recommendations.js         ← heuristic fix-generator + priority styles
    └── storage.js                 ← reports localStorage helpers
```

---

## Routes

| Path                   | Who                | What                                              |
| ---------------------- | ------------------ | ------------------------------------------------- |
| `/`                    | Public / authed    | Redirect → `/login` or role dashboard             |
| `/login`               | Public             | Sign-in (email + password + role)                 |
| `/dashboard`           | Any authed user    | Redirect to the user's role dashboard             |
| `/admin/dashboard`     | Admin              | Oversight: cases, workload, backend health        |
| `/admin/users`         | Admin              | Roster + workload + **Add User / Remove**         |
| `/admin/audit`         | Admin              | Audit log of every case action (CSV export)       |
| `/admin/settings`      | Admin              | Integrations, API keys, access policy             |
| `/analyst/dashboard`   | Analyst            | My queue, assigned cases, critical, shortcuts     |
| `/analyze`             | Admin & Analyst    | Submit a record, see results, create case         |
| `/cases`               | Admin & Analyst    | Case list (status tabs, scope, search)            |
| `/cases/:id`           | Admin & Analyst    | Case detail, full workflow                        |
| `/reports`             | Admin & Analyst    | Raw analysis history                              |
| `/status`              | Admin & Analyst    | Backend health                                    |

---

## Backend API Contract (strict)

All calls go through `src/services/api.js`. Nothing else touches axios or URLs.

### `POST /analyze`

```json
{ "features": { "...": "..." } }
```

**Response**

```json
{
  "routing": { "selected_model": "string", "confidence": 0.0, "reason": "string" },
  "prediction": {
    "verdict": "MALICIOUS | BENIGN",
    "probability": 0.0,
    "threshold": 0.5,
    "confidence_level": "LOW | MEDIUM | HIGH"
  },
  "attack": { "type": "string", "confidence": 0.0 },
  "enrichment": { "otx_reputation": "string", "available": true },
  "analysis": {
    "risk_score": 0,
    "risk_level": "Informational | Low | Medium | High | Critical",
    "recommended_action": "NO ACTION | MONITOR | INVESTIGATE | BLOCK"
  },
  "explanation": "string"
}
```

Missing fields are normalised to safe defaults (`—`, `N/A`, etc.) — the UI never crashes.

### `GET /health` (optional)

Used by `System Status` and `Admin Dashboard`.

---

## Environment Variables

```
VITE_API_URL=https://your-backend.example.com
VITE_USE_MOCK=false
VITE_API_TIMEOUT=20000
```

---

## How Role Switching Works (today — mock)

1. `AuthContext` stores the current user in `localStorage` (or `sessionStorage` if
   "Remember me" is off) under the key `sentinel.auth.v1`.
2. On sign-in, `AuthProvider.login()` calls `findUserByCredentials()` which reads the
   **live user directory** (`sentinel.users.v1` in localStorage, seeded from
   `SEED_USERS` in `utils/mockUsers.js` on first run).
3. `ProtectedRoute` reads the user; if missing → redirect to `/login`. If a `roles` prop
   is set and the user's role isn't in it → redirect to that user's home dashboard.
4. The sidebar/topbar read the role and render role-specific sections (Admin shows
   "Administration" group; Analyst does not).

**Swapping to real auth** (no component changes required):

1. In `AuthContext.jsx`, replace the body of `login()` with a real API call
   (e.g. `POST /auth/login`). Keep the return shape `{ id, name, email, role, ... }`.
2. Replace the localStorage persistence with cookie / token handling (recommended:
   httpOnly cookies; or a token you attach to Axios in `services/api.js`).
3. If your backend returns different role labels, update `utils/mockUsers.js → ROLES`.

---

## User Management (Admin)

Admins can add and remove users from the UI — no code or config changes required.

**Add a user**
1. Sign in as Admin → sidebar → **Users** → **Add User**.
2. Pick role (Analyst or Admin), enter name, email, optional title, temporary password.
3. New account is persisted to `localStorage` (`sentinel.users.v1`) and can sign in
   immediately with those credentials.

**Remove a user** — per-row **Remove** button, with built-in guardrails:

- You can't remove your **own** account.
- You can't remove the **last admin** (prevents lockout).
- Deletion asks for confirmation.

**Live propagation.** The user directory is consumed by `useUsers()`. Anything that
needs an up-to-date roster reads from it — so newly added analysts appear in:

- the Admin Users table (with live case-workload stats),
- the **case-assignment** dropdown in `/cases/:id`,
- the **Analyst Workload** and analyst count on the Admin Dashboard.

**Swapping to a real users API** — only two files change:

1. `src/hooks/useUsers.js` — replace the `loadUsers` / `saveUsers` calls with
   `GET /users`, `POST /users`, `PATCH /users/:id`, `DELETE /users/:id`. Keep the
   return shape `{ users, addUser, updateUser, removeUser }`.
2. `src/utils/mockUsers.js → findUserByCredentials` — delete it if login goes through
   your backend; otherwise keep it for local/mock mode.

---

## Case Workflow

1. An analyst runs an analysis on `/analyze`.
2. On the results page they click **Create Case** in the *Recommended Fixes* panel.
3. `utils/cases.js → buildCaseFromAnalysis()` creates a case with:
   - `id`, `title`, `severity`, `risk_score`, `verdict`, `status: 'New'`,
     `assigned_to: null`, `source_model`, `routing_confidence`, `attack_type`,
     `request`, `result`, `notes: []`, `history: [{ CREATED }]`.
4. The case appears in `/cases`. An Analyst can claim it; an Admin can assign it.
5. Actions drive status transitions (`getAllowedTransitions`) — every transition,
   assignment, and note is appended to `history` (visible on the case page and in
   `/admin/audit`).

Case data lives in `localStorage` under `sentinel.cases.v1`. When the backend exposes
case APIs:

- Replace `useCases.js` internals (`readAll`, `writeAll`) with `fetch` / `axios` calls.
- Move the seed data into a backend fixture.
- The consuming pages (`Cases`, `CaseDetail`, `AdminDashboard`, `AnalystDashboard`) do
  not change.

---

## Recommended Fixes

Generated client-side by `utils/recommendations.js` based on the model's output
(verdict, risk level, attack type, OTX availability/reputation). Each fix carries:

- `title` (e.g. "Isolate affected host")
- `detail` (analyst-readable explanation)
- `category` (containment / escalation / investigation / monitoring / hardening /
  communication / documentation)
- `priority` (critical / high / medium / low / info)

If/when the backend starts returning its own `recommendations` array, replace the call
to `generateRecommendedFixes()` in `components/RecommendedFixes.jsx` with
`result.recommendations` — the rendering component doesn't change.

---

## Deploying on Vercel

1. `git init && git add . && git commit -m "init" && git push` to GitHub.
2. In Vercel, **Add New → Project → Import from GitHub**. Vite is auto-detected
   (`vercel.json` also pins it).
3. Under **Settings → Environment Variables**, add:
   - `VITE_API_URL` — your backend base URL
   - `VITE_USE_MOCK` — `false`
   - `VITE_API_TIMEOUT` — `20000` (optional)
4. Deploy. The SPA rewrite in `vercel.json` keeps deep links (e.g. `/cases/:id`)
   refresh-safe.

---

## Where mock logic will be replaced later

| File                             | Today (mock)                                            | Replace with                                            |
| -------------------------------- | ------------------------------------------------------- | ------------------------------------------------------- |
| `src/context/AuthContext.jsx`    | Credential lookup against local directory, LS persist   | `POST /auth/login`, token/cookie session                |
| `src/utils/mockUsers.js`         | localStorage-backed directory (seeded from SEED_USERS)  | `GET/POST/PATCH/DELETE /users`                          |
| `src/hooks/useUsers.js`          | Reads/writes the local directory                        | Same hook shape, backed by HTTP                         |
| `src/hooks/useCases.js`          | localStorage CRUD + seed data                           | `GET/POST/PATCH /cases` with server events              |
| `src/utils/recommendations.js`   | Heuristic fixes generated from output                   | Backend-supplied `result.recommendations`               |
| `src/services/mockApi.js`        | Mock `/analyze` + `/health`                             | Remove — `services/api.js` already has fallback         |

All consumer components read normalised shapes that do not need changes.
