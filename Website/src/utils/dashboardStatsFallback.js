import { CASE_STATUS } from "./cases.js";

function assignedToEmail(c) {
  return c?.assignedToEmail ?? (c?.raw || {}).assigned_to_email;
}

function isUnassignedForFallback(c) {
  return (
    !c?.assignedTo && !assignedToEmail(c) && c?.assignedTo !== "Unassigned"
  );
}

export function computeFallbackDashboardStats(cases) {
  const list = Array.isArray(cases) ? cases : [];

  const activeCases = list.filter(
    (c) =>
      c?.status !== CASE_STATUS.CLOSED &&
      c?.status !== CASE_STATUS.RESOLVED &&
      c?.status !== CASE_STATUS.FALSE_POSITIVE,
  );

  const open_cases = activeCases.length;

  const critical_count = activeCases.filter(
    (c) => c?.severity === "Critical",
  ).length;

  const unassigned_count = activeCases.filter((c) =>
    isUnassignedForFallback(c),
  ).length;

  const malicious_count = list.filter(
    (c) => String(c?.verdict || "").toUpperCase() === "MALICIOUS",
  ).length;

  const benign_count = list.filter((c) => {
    const v = String(c?.verdict || "").toUpperCase();
    return v === "BENIGN" || v === "LIKELY BENIGN";
  }).length;

  const new_count = activeCases.filter(
    (c) => c?.status === CASE_STATUS.NEW,
  ).length;
  const escalated_count = activeCases.filter(
    (c) => c?.status === CASE_STATUS.ESCALATED,
  ).length;
  const investigating_count = activeCases.filter(
    (c) => c?.status === CASE_STATUS.INVESTIGATING,
  ).length;

  const closed_count = list.filter(
    (c) => c?.status === CASE_STATUS.CLOSED,
  ).length;
  const false_positive_count = list.filter(
    (c) => c?.status === CASE_STATUS.FALSE_POSITIVE,
  ).length;
  const resolved_count = list.filter(
    (c) => c?.status === CASE_STATUS.RESOLVED,
  ).length;

  return {
    total: list.length,
    open_cases,
    critical_count,
    unassigned_count,
    malicious_count,
    benign_count,
    escalated_count,
    new_count,
    investigating_count,
    resolved_count,
    closed_count,
    false_positive_count,
    latest_detections: [],
    system_health: {},
    generated_at: null,
  };
}
