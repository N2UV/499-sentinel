# Sentinel Threat Intelligence Platform — Setup & Integration Guide

This document explains two things:

1. **How to run the website locally** (mock mode — no backend needed).
2. **How to plug it into the real backend** (router + specialist models + enrichment + auth) when you're ready.

---

## 1. Prerequisites

| Tool    | Minimum Version | Notes                                             |
| ------- | --------------- | ------------------------------------------------- |
| Node.js | 18 LTS or newer | [nodejs.org](https://nodejs.org) — includes `npm` |
| npm     | 9+              | Ships with Node.js                                |
| Git     | any recent      | For cloning / version control                     |

Verify install:

```bash
node -v
npm -v
```

> **Windows PowerShell note:** if you see `npm : The term 'npm' is not recognized...`, run this **once** (as the current user, no admin needed):
>
> ```powershell
> Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
> ```
>
> Alternatively, use `npm.cmd` instead of `npm` in every command.

---

## 2. Running the Website Locally

From the project root (`c:\Users\there\Desktop\Website` or wherever you cloned it):

```bash
npm install
npm run dev
```

Vite will print a local URL (usually `http://localhost:5173`). Open it in your browser.

You'll land on the **login page** directly — `/` redirects there (or to your role
dashboard if you're already signed in). There is no public landing/marketing page.

Sign in with the built-in mock accounts:

| Role    | Name                 | Email                 | Password    |
| ------- | -------------------- | --------------------- | ----------- |
| Admin   | Abdulaziz Alzahrani  | `admin@sentinel.io`   | `admin123`  |
| Analyst | Ammar Fahad          | `analyst@sentinel.io` | `analyst123`|

Or just click the **"Sign in as Admin"** / **"Sign in as Analyst"** quick buttons on the login page.

> Need more analysts? Sign in as Admin → sidebar → **Users** → **Add User**. New
> accounts persist in `localStorage` and can sign in immediately. See the
> **User Management** section in `README.md`.

### Useful scripts

```bash
npm run dev        # start dev server with hot reload
npm run build      # production build → dist/
npm run preview    # preview the production build locally
npm run lint       # run ESLint
```

---

## 3. Environment Variables

The project reads config from a `.env` file at the project root.

```env
# .env
VITE_API_URL=                # leave empty while in mock mode
VITE_USE_MOCK=true           # true = mock backend, false = real backend
VITE_API_TIMEOUT=20000       # request timeout in ms
```

A template is available at `.env.example`. All three variables are **build-time** — if you change them, restart the dev server.

> Only variables prefixed with `VITE_` are exposed to the frontend. **Never** put secrets here (API keys, DB creds, etc.) — they end up in the bundle.

---

## 4. Project Structure (what lives where)

```
src/
├── components/      # Reusable UI (Card, Badge, ResultsPanel, RecommendedFixes, ...)
├── context/         # AuthContext — mock auth state (swap for real auth here)
├── hooks/           # useReports, useCases, useUsers — localStorage-backed state
├── layouts/         # DashboardLayout, Sidebar, Topbar
├── pages/           # Route-level pages (Login, Analyze, Cases, AdminDashboard, ...)
│   └── admin/       # Admin-only pages (Users, AuditLogs, Settings)
├── services/
│   ├── api.js       # 🔌 ONLY place that talks to the backend
│   └── mockApi.js   # Mock responses for local dev
├── utils/           # mockUsers, cases, recommendations, formatting helpers
├── App.jsx          # Routing (public /login, protected dashboards)
└── main.jsx         # App bootstrap + AuthProvider
```

---

## 5. Plugging in the Real Backend

The backend is treated as an **external HTTP service**. The frontend does **not** care what language/framework it's written in — only that the `/analyze` endpoint honors the agreed contract.

### 5.1 Required API contract

```
POST {VITE_API_URL}/analyze
Content-Type: application/json

Request body:
{
  "features": { "...": "..." }
}

Response body:
{
  "routing":    { "selected_model": string, "confidence": number, "reason": string },
  "prediction": { "verdict": "MALICIOUS" | "BENIGN",
                  "probability": number,
                  "threshold": number,
                  "confidence_level": "LOW" | "MEDIUM" | "HIGH" },
  "attack":     { "type": string, "confidence": number },
  "enrichment": { "otx_reputation": string, "available": boolean },
  "analysis":   { "risk_score": number,
                  "risk_level": "Informational" | "Low" | "Medium" | "High" | "Critical",
                  "recommended_action": "NO ACTION" | "MONITOR" | "INVESTIGATE" | "BLOCK" },
  "explanation": string
}
```

Optional:

```
GET {VITE_API_URL}/health          →  { status, model_status, ... }
```

Missing fields won't crash the UI — `services/api.js` normalizes the response defensively.

### 5.2 Step-by-step: switch from mock → real backend

1. **Point at the backend** — edit `.env`:

   ```env
   VITE_API_URL=https://your-backend.example.com
   VITE_USE_MOCK=false
   VITE_API_TIMEOUT=20000
   ```

2. **Restart the dev server** (`Ctrl+C`, then `npm run dev`). Vite only reads `.env` at startup.

3. **Enable CORS on the backend** so the browser can call it from the dev URL and your deployed URL. Example headers:

   ```
   Access-Control-Allow-Origin: http://localhost:5173
   Access-Control-Allow-Methods: POST, GET, OPTIONS
   Access-Control-Allow-Headers: Content-Type, Authorization
   ```

4. **Test the analyze flow** — sign in → go to **Analyze** → submit a sample JSON → confirm the results panel renders routing, verdict, attack, enrichment, risk, and recommended fixes.

5. **Verify `/health` (optional)** — open **System Status**. If your backend doesn't expose `/health`, the page will gracefully show "unknown".

### 5.3 Where the backend is actually called

All HTTP traffic is funnelled through **one file**: `src/services/api.js`.

- `analyzeThreat(payload)` → `POST /analyze`
- `getSystemHealth()`       → `GET /health`

If your backend uses different paths, edit those two calls — nothing else in the codebase needs to change. Example:

```js
// src/services/api.js
const res = await client.post('/v2/threats/analyze', payload);   // ← change path here
```

### 5.4 Adding auth headers (JWT, API keys, sessions)

Inside `api.js`, attach the token to every request via an axios interceptor:

```js
client.interceptors.request.use((cfg) => {
  const token = localStorage.getItem('sentinel.token'); // or from AuthContext
  if (token) cfg.headers.Authorization = `Bearer ${token}`;
  return cfg;
});
```

### 5.5 Replacing mock authentication with real auth

Right now, login is mocked in `src/context/AuthContext.jsx` against a localStorage-backed
user directory seeded from `src/utils/mockUsers.js → SEED_USERS`. Admins can add/remove
users at runtime via the **Admin → Users** page (see §5.6). To go live:

1. Add a real login endpoint call inside `AuthContext.login()`:

   ```js
   const res = await client.post('/auth/login', { email, password });
   const user = res.data.user;
   const token = res.data.token;
   localStorage.setItem('sentinel.token', token);
   setUser(user);
   ```

2. Make sure the backend returns a `role` field on the user object — one of `'admin'` or `'analyst'`. The routing/permission logic already consumes this (`src/utils/mockUsers.js` → `ROLES`, `homeForRole`).

3. Delete or ignore `SEED_USERS` / `findUserByCredentials` / `loadUsers` / `saveUsers` in `src/utils/mockUsers.js` — keep only `ROLES`, `homeForRole`, `roleLabel`, and `computeInitials` since the rest of the app imports them.

4. On logout, also clear the token:

   ```js
   localStorage.removeItem('sentinel.token');
   ```

### 5.6 Replacing the mock user directory with a real users API

Admins can add/remove users in the UI; the directory lives in localStorage under
`sentinel.users.v1`. To back this with a real service, change only **two** files:

1. **`src/hooks/useUsers.js`** — swap the `loadUsers()` / `saveUsers()` calls for HTTP:

   ```js
   // addUser → POST /users
   // removeUser → DELETE /users/:id
   // updateUser → PATCH /users/:id
   // on mount → GET /users
   ```
   Keep the exported hook shape `{ users, addUser, updateUser, removeUser }` so the
   Admin Users page, the case-assignment dropdown, and the Admin Dashboard continue
   to work without edits.

2. **`src/utils/mockUsers.js`** — once auth moves to `POST /auth/login`, you can delete
   `findUserByCredentials`, `loadUsers`, `saveUsers`, `SEED_USERS`, `MOCK_USERS`, and
   `STORAGE_KEY`. Keep `ROLES`, `homeForRole`, `roleLabel`, and `computeInitials`.

### 5.7 Replacing mock cases with a real case API

`src/hooks/useCases.js` persists cases to `localStorage`. When you're ready to wire a real case service:

- Swap the `localStorage` reads/writes for `fetch`/`axios` calls to your backend's `/cases` endpoints.
- Keep the **status model** (`New`, `Investigating`, `Escalated`, `Resolved`, `Closed`, `False Positive`) and the allowed transitions from `src/utils/cases.js` — the UI and audit trail depend on them.

---

## 6. Deploying to Vercel

1. Push the repo to GitHub.
2. On [vercel.com](https://vercel.com) → **New Project** → import the repo.
3. Framework preset: **Vite** (auto-detected).
4. Under **Environment Variables**, set:
   - `VITE_API_URL` = your backend URL
   - `VITE_USE_MOCK` = `false`
   - `VITE_API_TIMEOUT` = `20000`
5. **Deploy.** Vercel builds with `npm run build` and serves `dist/`.
6. Update the backend's CORS allow-list to include the Vercel URL (and any custom domain).

A `vercel.json` is already included for SPA fallback routing.

---

## 7. Troubleshooting

| Symptom                                                       | Likely cause / fix                                                                 |
| ------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `VITE_API_URL is not configured`                              | `VITE_USE_MOCK=false` but `VITE_API_URL` is empty. Fill it in, restart dev server. |
| "Network error — unable to reach the backend."                | CORS blocked, or backend is offline, or wrong URL.                                 |
| `Request timed out`                                           | Bump `VITE_API_TIMEOUT`, or the backend is too slow.                               |
| Changes to `.env` don't take effect                           | Restart the dev server — env vars are read at startup only.                        |
| Stale mock cases after rename / data change                   | Bump `STORAGE_KEY` in `src/hooks/useCases.js` (e.g. `v2` → `v3`) to reseed.        |
| New user can't sign in / missing from lists                   | Clear `sentinel.users.v1` in DevTools → Application → Local Storage to reseed.     |
| `npm` not recognized on Windows                               | See the PowerShell note in **§1**.                                                 |

---

## 8. Integration Checklist (quick reference)

- [ ] Backend exposes `POST /analyze` matching the contract in §5.1
- [ ] Backend CORS allows the frontend origin(s)
- [ ] `.env` → `VITE_API_URL` set, `VITE_USE_MOCK=false`
- [ ] Real auth wired in `src/context/AuthContext.jsx`
- [ ] Auth token attached via interceptor in `src/services/api.js`
- [ ] User directory wired to backend in `src/hooks/useUsers.js`
- [ ] (Optional) `/health` endpoint exposed for System Status page
- [ ] (Optional) Case CRUD endpoints wired in `src/hooks/useCases.js`
- [ ] Production build tested: `npm run build && npm run preview`
- [ ] Deployed to Vercel with env vars set

That's it — the UI is already contract-compliant and defensive, so once the backend is live and CORS is open, flipping `VITE_USE_MOCK=false` should be enough for the analyze flow to start rendering real results.
