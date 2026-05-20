import {
  createContext,
  useCallback,
  useEffect,
  useMemo,
  useState,
} from "react";
import { useNavigate } from "react-router-dom";
import {
  ApiError,
  clearStoredAuth,
  loginWithPassword,
  patchStoredAuthUser,
  setUnauthorizedHandler,
  writeStoredAuth,
  SENTINEL_AUTH_KEY,
} from "../services/api.js";
import { computeInitials } from "../utils/mockUsers.js";

export const AuthContext = createContext(null);

const LEGACY_USER_KEY = "sentinel_current_user";

function normalizeUser(record) {
  const displayName =
    record.displayName ?? record.display_name ?? record.name ?? "";
  const isActive = record.is_active !== false && record.isActive !== false;
  return {
    id: record.id,
    email: record.email,
    displayName,
    name: displayName,
    role: record.role,
    isActive,
    initials: computeInitials(displayName),
  };
}

function loadStoredSession() {
  try {
    const raw = localStorage.getItem(SENTINEL_AUTH_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed?.user?.id && parsed?.user?.email && parsed?.user?.role) {
        return {
          accessToken:
            typeof parsed.accessToken === "string" ? parsed.accessToken : null,
          user: normalizeUser(parsed.user),
        };
      }
    }
    const legacy = localStorage.getItem(LEGACY_USER_KEY);
    if (legacy) {
      const parsed = JSON.parse(legacy);
      if (parsed?.id && parsed?.email && parsed?.role) {
        return {
          accessToken: null,
          user: normalizeUser(parsed),
        };
      }
    }
  } catch {}
  return { accessToken: null, user: null };
}

export function AuthProvider({ children }) {
  const navigate = useNavigate();
  const [user, setUser] = useState(() => loadStoredSession().user);
  const [accessToken, setAccessToken] = useState(
    () => loadStoredSession().accessToken,
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setAccessToken(null);
      clearStoredAuth();
      navigate("/login", { replace: true, state: { sessionExpired: true } });
    });
    return () => setUnauthorizedHandler(null);
  }, [navigate]);

  const login = useCallback(async (email, password) => {
    setLoading(true);
    setError(null);
    try {
      const data = await loginWithPassword(email, password);
      const token = data.access_token;
      const apiUser = data.user;
      if (!token || !apiUser) {
        throw new ApiError(
          "Invalid login response from server.",
          "INVALID_PAYLOAD",
        );
      }
      const safe = normalizeUser(apiUser);
      setAccessToken(token);
      setUser(safe);
      writeStoredAuth(token, apiUser);
      return safe;
    } catch (e) {
      const msg =
        e instanceof ApiError
          ? e.message
          : e?.message || "Sign-in failed. Is the Flask API running?";
      setError(msg);
      throw e instanceof Error ? e : new Error(msg);
    } finally {
      setLoading(false);
    }
  }, []);

  const updateLocalUser = useCallback((partial) => {
    setUser((prev) => {
      if (!prev) return prev;
      const next = { ...prev };
      if (partial.displayName != null) {
        next.displayName = partial.displayName;
        next.name = partial.displayName;
        next.initials = computeInitials(partial.displayName);
      }
      if (partial.email != null) next.email = partial.email;
      if (partial.role != null) next.role = partial.role;
      if (partial.isActive != null) next.isActive = partial.isActive;
      patchStoredAuthUser({
        display_name: next.displayName,
        email: next.email,
        role: next.role,
        is_active: next.isActive,
      });
      return next;
    });
  }, []);

  const logout = useCallback(() => {
    setUser(null);
    setAccessToken(null);
    clearStoredAuth();
  }, []);

  const value = useMemo(
    () => ({
      user,
      accessToken,
      loading,
      error,
      login,
      logout,
      updateLocalUser,
      isAuthenticated: !!user,
      hasRole: (role) => !!user && user.role === role,
      isAdmin: user?.role === "admin",
      isAnalyst: user?.role === "analyst",
    }),
    [user, accessToken, loading, error, login, logout, updateLocalUser],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
