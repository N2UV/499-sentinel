import { useCallback, useEffect, useState } from "react";
import {
  computeInitials,
  loadUsers,
  ROLES,
  saveUsers,
  STORAGE_KEY,
} from "../utils/mockUsers.js";

export function useUsers() {
  const [users, setUsers] = useState(() => loadUsers());

  useEffect(() => {
    const sync = () => setUsers(loadUsers());
    const onStorage = (e) => {
      if (e.key === STORAGE_KEY) sync();
    };
    window.addEventListener("sentinel:users-changed", sync);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener("sentinel:users-changed", sync);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const addUser = useCallback((input) => {
    const email = (input.email || "").trim().toLowerCase();
    const name = (input.name || "").trim();
    const password = input.password || "";
    const role = input.role === ROLES.ADMIN ? ROLES.ADMIN : ROLES.ANALYST;

    if (!name) throw new Error("Name is required.");
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      throw new Error("A valid email is required.");
    }
    if (!password || password.length < 6) {
      throw new Error("Password must be at least 6 characters.");
    }

    const current = loadUsers();
    if (current.some((u) => u.email.toLowerCase() === email)) {
      throw new Error("A user with that email already exists.");
    }

    const newUser = {
      id: `usr_${role}_${Date.now().toString(36)}`,
      name,
      email,
      password,
      role,
      title:
        (input.title || "").trim() ||
        (role === ROLES.ADMIN ? "Security Administrator" : "Threat Analyst"),
      initials: computeInitials(name),
      created_at: new Date().toISOString(),
    };

    const next = [...current, newUser];
    saveUsers(next);
    setUsers(next);
    return newUser;
  }, []);

  const updateUser = useCallback((id, patch) => {
    const current = loadUsers();
    const existing = current.find((u) => u.id === id);
    if (!existing) throw new Error("User not found.");

    const next = { ...existing };

    if (patch.name !== undefined) {
      const name = String(patch.name).trim();
      if (!name) throw new Error("Name is required.");
      next.name = name;
      next.initials = computeInitials(name);
    }

    if (patch.email !== undefined) {
      const email = String(patch.email).trim().toLowerCase();
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        throw new Error("A valid email is required.");
      }
      if (current.some((u) => u.id !== id && u.email.toLowerCase() === email)) {
        throw new Error("Another user already uses that email.");
      }
      next.email = email;
    }

    if (patch.title !== undefined) {
      next.title = String(patch.title).trim() || existing.title;
    }

    if (patch.role !== undefined) {
      const role = patch.role === ROLES.ADMIN ? ROLES.ADMIN : ROLES.ANALYST;
      next.role = role;
    }

    if (patch.password !== undefined && patch.password !== "") {
      if (String(patch.password).length < 6) {
        throw new Error("Password must be at least 6 characters.");
      }
      next.password = String(patch.password);
    }

    const updated = current.map((u) => (u.id === id ? next : u));
    saveUsers(updated);
    setUsers(updated);
    return next;
  }, []);

  const removeUser = useCallback((id) => {
    const current = loadUsers();
    const next = current.filter((u) => u.id !== id);
    saveUsers(next);
    setUsers(next);
  }, []);

  return { users, addUser, updateUser, removeUser };
}
