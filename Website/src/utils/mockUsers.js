export const ROLES = {
  ADMIN: "admin",
  ANALYST: "analyst",
};

export const STORAGE_KEY = "sentinel.users.v1";

export const SEED_USERS = [
  {
    id: "usr_admin_001",
    name: "Abdulaziz Alzahrani",
    email: "admin@sentinel.io",
    password: "admin123",
    role: ROLES.ADMIN,
    title: "Security Operations Lead",
    initials: "AA",
  },
  {
    id: "usr_analyst_001",
    name: "Ammar Fahad",
    email: "analyst@sentinel.io",
    password: "analyst123",
    role: ROLES.ANALYST,
    title: "Tier-2 Threat Analyst",
    initials: "AF",
  },
];

export const MOCK_USERS = SEED_USERS;

export function loadUsers() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      saveUsers(SEED_USERS);
      return [...SEED_USERS];
    }
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed) || parsed.length === 0) {
      saveUsers(SEED_USERS);
      return [...SEED_USERS];
    }
    return parsed;
  } catch {
    return [...SEED_USERS];
  }
}

export function saveUsers(list) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(list));

    window.dispatchEvent(new CustomEvent("sentinel:users-changed"));
  } catch {}
}

export function findUserByCredentials({ email, password, role }) {
  const needle = (email || "").trim().toLowerCase();
  return (
    loadUsers().find(
      (u) =>
        u.email.toLowerCase() === needle &&
        u.password === password &&
        (!role || u.role === role),
    ) || null
  );
}

export function findUserById(id) {
  return loadUsers().find((u) => u.id === id) || null;
}

export function stripSensitive(user) {
  if (!user) return null;
  const { password, ...safe } = user;
  return safe;
}

export function homeForRole(role) {
  if (role === ROLES.ADMIN) return "/admin/dashboard";
  if (role === ROLES.ANALYST) return "/analyst/dashboard";
  return "/login";
}

export function roleLabel(role) {
  if (role === ROLES.ADMIN) return "Admin";
  if (role === ROLES.ANALYST) return "Analyst";
  return "Guest";
}

export function computeInitials(name = "") {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "??";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}
