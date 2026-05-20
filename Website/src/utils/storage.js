import { STORAGE_KEYS } from "./constants.js";

function read(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function write(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {}
}

export function loadReports() {
  const list = read(STORAGE_KEYS.reports, []);
  return Array.isArray(list) ? list : [];
}

export function saveReport(entry) {
  const list = loadReports();
  const next = [entry, ...list].slice(0, 200);
  write(STORAGE_KEYS.reports, next);
  return next;
}

export function clearReports() {
  write(STORAGE_KEYS.reports, []);
}

export function deleteReport(id) {
  const next = loadReports().filter((r) => r.id !== id);
  write(STORAGE_KEYS.reports, next);
  return next;
}
