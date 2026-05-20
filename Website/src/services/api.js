import axios from "axios";

const RAW_URL = (
  import.meta.env.VITE_API_URL || "http://127.0.0.1:5000"
).toString();
const API_URL = RAW_URL.replace(/\/+$/, "");
const TIMEOUT = Number(import.meta.env.VITE_API_TIMEOUT) || 20000;

export const config = {
  apiUrl: API_URL,
  timeout: TIMEOUT,
};

const client = axios.create({
  baseURL: API_URL,
  timeout: TIMEOUT,
  headers: { "Content-Type": "application/json" },
});

export const SENTINEL_AUTH_KEY = "sentinel_auth";
const LEGACY_USER_KEY = "sentinel_current_user";

let unauthorizedHandler = null;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

function readStoredAuthRecord() {
  try {
    const raw = localStorage.getItem(SENTINEL_AUTH_KEY);
    if (!raw) return null;
    const p = JSON.parse(raw);
    if (p && typeof p === "object" && p.user) return p;
  } catch {}
  try {
    const raw = localStorage.getItem(LEGACY_USER_KEY);
    if (!raw) return null;
    const u = JSON.parse(raw);
    if (u?.email && u?.role) return { accessToken: null, user: u };
  } catch {}
  return null;
}

function readStoredAccessToken() {
  const rec = readStoredAuthRecord();
  return typeof rec?.accessToken === "string" && rec.accessToken
    ? rec.accessToken
    : null;
}

function readStoredUserEmail() {
  const rec = readStoredAuthRecord();
  const u = rec?.user;
  if (u && typeof u.email === "string") return u.email;
  return null;
}

function readStoredUserRole() {
  const rec = readStoredAuthRecord();
  const u = rec?.user;
  if (u && typeof u.role === "string") return u.role;
  return null;
}

export function writeStoredAuth(accessToken, apiUser) {
  try {
    if (!accessToken || !apiUser?.id) {
      localStorage.removeItem(SENTINEL_AUTH_KEY);
      return;
    }
    localStorage.setItem(
      SENTINEL_AUTH_KEY,
      JSON.stringify({
        accessToken,
        user: {
          id: apiUser.id,
          email: apiUser.email,
          display_name: apiUser.display_name ?? apiUser.displayName,
          role: apiUser.role,
          is_active: apiUser.is_active !== false,
        },
      }),
    );
    localStorage.removeItem(LEGACY_USER_KEY);
  } catch {}
}

export function patchStoredAuthUser(partialApiUser) {
  try {
    const raw = localStorage.getItem(SENTINEL_AUTH_KEY);
    if (!raw) return;
    const p = JSON.parse(raw);
    if (!p?.accessToken || !p?.user) return;
    const next = { ...p.user, ...partialApiUser };
    if (
      partialApiUser.displayName != null &&
      partialApiUser.display_name == null
    ) {
      next.display_name = partialApiUser.displayName;
    }
    localStorage.setItem(
      SENTINEL_AUTH_KEY,
      JSON.stringify({ ...p, user: next }),
    );
  } catch {}
}

export function clearStoredAuth() {
  try {
    localStorage.removeItem(SENTINEL_AUTH_KEY);
    localStorage.removeItem(LEGACY_USER_KEY);
  } catch {}
}

client.interceptors.request.use((config) => {
  const token = readStoredAccessToken();
  config.headers = config.headers || {};
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  const email = readStoredUserEmail();
  if (email) {
    config.headers["X-User-Email"] = email;
    const role = readStoredUserRole();
    if (role) {
      config.headers["X-User-Role"] = role;
    }
  }
  return config;
});

client.interceptors.response.use(
  (r) => r,
  (err) => {
    if (axios.isAxiosError(err) && err.response?.status === 401) {
      const url = err.config?.url || "";
      if (url.includes("/api/auth/login")) {
        return Promise.reject(err);
      }

      if (/\/api\/users\/[^/]+\/password\b/.test(url)) {
        return Promise.reject(err);
      }
      unauthorizedHandler?.();
    }
    return Promise.reject(err);
  },
);

export class ApiError extends Error {
  constructor(message, code = "API_ERROR", status = 0, details = null) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

function toApiError(err) {
  if (err instanceof ApiError) return err;
  if (axios.isAxiosError(err)) {
    if (err.code === "ECONNABORTED") {
      return new ApiError(
        "Backend unavailable. Request timed out — check VITE_API_URL and the Flask server.",
        "TIMEOUT",
      );
    }
    if (!err.response) {
      return new ApiError(
        "Backend unavailable. Check VITE_API_URL and the Flask server.",
        "NETWORK",
      );
    }
    const status = err.response.status;
    const detail = err.response.data;
    const message =
      typeof detail?.error === "string"
        ? detail.error
        : typeof detail?.detail === "string"
          ? detail.detail
          : typeof detail?.message === "string"
            ? detail.message
            : `Backend returned HTTP ${status}.`;
    return new ApiError(message, "HTTP_ERROR", status, detail);
  }
  return new ApiError(err?.message || "Unknown error", "UNKNOWN");
}

export async function getHealth() {
  try {
    const res = await client.get("/api/health");
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function analyzeThreat(payload) {
  if (!payload || typeof payload !== "object" || !payload.features) {
    throw new ApiError(
      "Invalid payload — expected an object of the form { features: { ... } }.",
      "INVALID_PAYLOAD",
    );
  }
  try {
    const res = await client.post("/api/analyze", payload);
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function listThreats({ limit = 100, offset = 0, status } = {}) {
  try {
    const params = { limit, offset };
    if (status) params.status = status;
    const res = await client.get("/api/threats", { params });
    return Array.isArray(res.data?.items) ? res.data.items : [];
  } catch (err) {
    throw toApiError(err);
  }
}

export async function getThreat(id) {
  if (!id) throw new ApiError("Missing threat id.", "INVALID_ID");
  try {
    const res = await client.get(`/api/threats/${encodeURIComponent(id)}`);
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function listCaseEvents(threatId) {
  if (!threatId) throw new ApiError("Missing threat id.", "INVALID_ID");
  try {
    const res = await client.get(
      `/api/threats/${encodeURIComponent(threatId)}/events`,
    );
    return Array.isArray(res.data?.items) ? res.data.items : [];
  } catch (err) {
    throw toApiError(err);
  }
}

export async function addCaseNote(threatId, note) {
  if (!threatId) throw new ApiError("Missing threat id.", "INVALID_ID");
  const text = (note || "").toString().trim();
  if (!text) throw new ApiError("note is required.", "INVALID_PAYLOAD");
  try {
    const res = await client.post(
      `/api/threats/${encodeURIComponent(threatId)}/notes`,
      {
        note: text,
      },
    );
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function updateThreat(id, patch) {
  if (!id) throw new ApiError("Missing threat id.", "INVALID_ID");
  if (!patch || typeof patch !== "object") {
    throw new ApiError("Patch must be an object.", "INVALID_PATCH");
  }
  const allowed = {};
  if (typeof patch.status === "string") allowed.status = patch.status;
  if ("assigned_to" in patch) allowed.assigned_to = patch.assigned_to;
  if ("email_sent" in patch) allowed.email_sent = patch.email_sent;
  if (Object.keys(allowed).length === 0) {
    throw new ApiError("Nothing to update.", "EMPTY_PATCH");
  }
  try {
    const res = await client.patch(
      `/api/threats/${encodeURIComponent(id)}`,
      allowed,
    );
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function getStats() {
  try {
    const res = await client.get("/api/stats");
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function listUsers({ includeInactive = false } = {}) {
  try {
    const params = {};
    if (includeInactive) params.include_inactive = "true";
    const res = await client.get("/api/users", { params });
    return Array.isArray(res.data?.items) ? res.data.items : [];
  } catch (err) {
    throw toApiError(err);
  }
}

export async function updateUser(userId, payload) {
  if (!userId) throw new ApiError("Missing user id.", "INVALID_ID");
  if (!payload || typeof payload !== "object") {
    throw new ApiError("Payload must be an object.", "INVALID_PAYLOAD");
  }
  try {
    const res = await client.patch(
      `/api/users/${encodeURIComponent(userId)}`,
      payload,
    );
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function updateUserPassword(userId, body) {
  if (!userId) throw new ApiError("Missing user id.", "INVALID_ID");
  if (!body?.new_password) {
    throw new ApiError("new_password is required.", "INVALID_PAYLOAD");
  }
  try {
    const res = await client.patch(
      `/api/users/${encodeURIComponent(userId)}/password`,
      body,
    );
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function loginWithPassword(email, password) {
  const em = (email || "").trim();
  if (!em || password == null || String(password) === "") {
    throw new ApiError("Email and password are required.", "INVALID_PAYLOAD");
  }
  try {
    const res = await client.post("/api/auth/login", {
      email: em,
      password,
    });
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function listAnalysts() {
  try {
    const res = await client.get("/api/users/analysts");
    return Array.isArray(res.data?.items) ? res.data.items : [];
  } catch (err) {
    throw toApiError(err);
  }
}

export async function createUser(payload) {
  if (!payload?.email || !payload?.display_name || !payload?.role) {
    throw new ApiError(
      "email, display_name, and role are required.",
      "INVALID_PAYLOAD",
    );
  }
  const pw = (payload.password ?? "").toString().trim();
  if (pw.length < 8) {
    throw new ApiError(
      "password is required (min 8 characters).",
      "INVALID_PAYLOAD",
    );
  }
  try {
    const res = await client.post("/api/users", payload);
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function assignThreat(threatId, assigneeUserId) {
  if (!threatId) throw new ApiError("Missing threat id.", "INVALID_ID");
  try {
    const res = await client.patch(
      `/api/threats/${encodeURIComponent(threatId)}/assign`,
      {
        assigned_to_user_id:
          assigneeUserId == null || assigneeUserId === ""
            ? null
            : assigneeUserId,
      },
    );
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export async function deleteUser(userId) {
  if (!userId) throw new ApiError("Missing user id.", "INVALID_ID");
  try {
    const res = await client.delete(`/api/users/${encodeURIComponent(userId)}`);
    return res.data;
  } catch (err) {
    throw toApiError(err);
  }
}

export const getSystemHealth = getHealth;
