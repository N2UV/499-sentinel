import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, listThreats, updateThreat } from "../services/api.js";
import {
  CASES_REFRESH_EVENT,
  requestDashboardRefresh,
} from "../utils/dashboardRefresh.js";
import {
  CASE_STATUS,
  buildDisplayCaseTitle,
  getNormalizedAttackTypeFromThreat,
} from "../utils/cases.js";

const NOTES_KEY = "sentinel.case_notes.v1";

function readNotesStore() {
  try {
    const raw = localStorage.getItem(NOTES_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function writeNotesStore(map) {
  try {
    localStorage.setItem(NOTES_KEY, JSON.stringify(map));
  } catch {}
}

const _SEVERITY_FROM = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  UNKNOWN: "Informational",
  INFORMATIONAL: "Informational",
};

const _STATUS_NORMALIZATION = {
  new: CASE_STATUS.NEW,
  investigating: CASE_STATUS.INVESTIGATING,
  in_review: CASE_STATUS.INVESTIGATING,
  "in review": CASE_STATUS.INVESTIGATING,
  escalated: CASE_STATUS.ESCALATED,
  resolved: CASE_STATUS.RESOLVED,
  closed: CASE_STATUS.CLOSED,
  false_positive: CASE_STATUS.FALSE_POSITIVE,
  "false positive": CASE_STATUS.FALSE_POSITIVE,
};

function severityLabel(t) {
  const explicit = (t?.severity || "").trim();
  if (explicit) {
    const upper = explicit.toUpperCase();
    return _SEVERITY_FROM[upper] ?? explicit;
  }
  const level = (t?.risk_level || "").trim().toUpperCase();
  return _SEVERITY_FROM[level] ?? "Informational";
}

function statusLabel(t) {
  const raw = String(t?.status || "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, "_");
  return _STATUS_NORMALIZATION[raw] || CASE_STATUS.NEW;
}

function assignedFromString(value) {
  if (value && typeof value === "object") {
    const id = String(value.id || value.name || "").trim();
    const name = String(value.name || value.id || "").trim();
    if (!id && !name) return null;
    return { id: id || name, name: name || id, role: value.role || "analyst" };
  }
  const s = String(value || "").trim();
  if (!s) return null;
  return { id: s, name: s, role: "analyst" };
}

function assignedFromThreatRecord(t) {
  const uid = t.assigned_to_user_id;
  const email = t.assigned_to_email;
  const name = t.assigned_to_name;
  if (uid || email || (name && String(name).trim())) {
    const display = (name && String(name).trim()) || email || "";
    return {
      id: String(uid || email || display),
      name: display || email || "Analyst",
      role: "analyst",
      email: email || null,
    };
  }
  return assignedFromString(t.assigned_to);
}

export function caseAssigneeLabel(c) {
  const raw = c?.raw || {};
  const n = raw.assigned_to_name && String(raw.assigned_to_name).trim();
  if (n) return n;
  const em = raw.assigned_to_email && String(raw.assigned_to_email).trim();
  if (em) return em;
  const a = c.assignedTo || c.assigned_to;
  if (a?.name) return a.name;
  return null;
}

export function isCaseUnassigned(c) {
  const raw = c?.raw || {};
  if (raw.assigned_to_user_id) return false;
  if (raw.assigned_to_email) return false;
  if (raw.assigned_to_name) return false;
  return !(c.assignedTo || c.assigned_to);
}

function mergeFullResultFromThreat(t) {
  const base = t.full_result || legacyResultFromFlat(t);
  const tiOtx = t.threat_intel?.otx || base?.threat_intel?.otx;
  if (!tiOtx) return base;

  const available = Boolean(tiOtx.available) && tiOtx.source === "live";
  let otxReputation = "";
  if (available) {
    const rep = tiOtx.reputation || "unknown";
    const pulses = tiOtx.pulse_count;
    const tags = Array.isArray(tiOtx.tags) ? tiOtx.tags : [];
    otxReputation = `Reputation: ${rep}`;
    if (pulses != null) otxReputation += ` | Pulses: ${pulses}`;
    if (tags.length) otxReputation += ` | Tags: ${tags.slice(0, 8).join(", ")}`;
  } else if (tiOtx.source === "error") {
    otxReputation = `OTX unavailable — ${tiOtx.error || "error"}`;
  } else if (tiOtx.source === "skipped") {
    otxReputation = `OTX skipped — ${tiOtx.error || "private/local/invalid/no indicator"}`;
  } else {
    otxReputation = "OTX no enrichment data";
  }

  return {
    ...base,
    threat_intel: t.threat_intel || base.threat_intel,
    enrichment: {
      ...(base.enrichment || {}),
      available,
      otx_reputation: otxReputation,
      pulse_count: tiOtx.pulse_count,
      tags: Array.isArray(tiOtx.tags) ? tiOtx.tags : [],
      source: tiOtx.source,
    },
  };
}

export function normalizeThreatToCase(t, notesStore = {}) {
  if (!t || typeof t !== "object") return null;

  const verdict = (t.verdict || "UNKNOWN").toUpperCase();
  const attack = getNormalizedAttackTypeFromThreat(t);
  const indicator = t.indicator || "";
  const title = buildDisplayCaseTitle({
    raw: t,
    indicator,
    request: { features: t.raw_input || {} },
  });

  const fixes = Array.isArray(t.full_result?.fixes)
    ? t.full_result.fixes
    : null;

  return {
    id: t.id,
    title,
    severity: severityLabel(t),
    riskScore: Number(t.risk_score ?? 0),
    risk_score: Number(t.risk_score ?? 0),
    risk_level: t.risk_level ?? null,
    verdict,
    status: statusLabel(t),
    assignedTo: assignedFromThreatRecord(t),
    assigned_to: assignedFromThreatRecord(t),
    created_by: null,
    createdAt: t.created_at || new Date().toISOString(),
    created_at: t.created_at || new Date().toISOString(),
    updatedAt: t.updated_at || t.created_at || new Date().toISOString(),
    updated_at: t.updated_at || t.created_at || new Date().toISOString(),
    model:
      t.routing_model || t.full_result?.routing?.selected_model || "unknown",
    source_model:
      t.routing_model || t.full_result?.routing?.selected_model || "unknown",
    routing_confidence: Number(t.routing_confidence ?? t.ml_probability ?? 0),
    attackType: attack,
    attack_type: attack,
    indicator,
    raw: t,
    request: { features: t.raw_input || {} },
    result: mergeFullResultFromThreat(t),
    explanation: t.explanation || "",
    recommended_fix: t.recommended_fix || "",
    otx: (() => {
      const x = t.threat_intel?.otx || t.full_result?.threat_intel?.otx;
      if (x && typeof x === "object") {
        return {
          reputation: x.reputation ?? t.otx_reputation ?? "unknown",
          pulse_count: x.pulse_count ?? t.otx_pulse_count ?? null,
          tags: Array.isArray(x.tags)
            ? x.tags
            : Array.isArray(t.otx_tags)
              ? t.otx_tags
              : [],
          source: x.source ?? t.full_result?.otx?.source ?? null,
        };
      }
      return {
        reputation: t.otx_reputation || "unknown",
        pulse_count: t.otx_pulse_count ?? null,
        tags: Array.isArray(t.otx_tags) ? t.otx_tags : [],
        source: t.full_result?.otx?.source ?? null,
      };
    })(),
    email_sent: Boolean(t.email_sent),
    notes: Array.isArray(notesStore[t.id]?.notes) ? notesStore[t.id].notes : [],
    history: notesStore[t.id]?.history?.length
      ? notesStore[t.id].history
      : [
          {
            id: `evt_created_${t.id}`,
            at: t.created_at,
            actor: null,
            type: "CREATED",
            message: "Detected by AI pipeline and persisted",
          },
        ],
    fixes,
  };
}

export const threatToCase = normalizeThreatToCase;

function legacyResultFromFlat(t) {
  return {
    routing: {
      selected_model: t.routing_model || "unknown",
      confidence: Number(t.routing_confidence ?? 0),
      reason: "",
    },
    prediction: {
      verdict:
        (t.verdict || "BENIGN").toUpperCase() === "MALICIOUS"
          ? "MALICIOUS"
          : "BENIGN",
      probability: Number(t.ml_probability ?? 0),
      threshold: 0.5,
      confidence_level: t.confidence_level || "LOW",
    },
    attack: { type: t.attack_type || "N/A", confidence: 0 },
    enrichment: {
      otx_reputation: t.otx_reputation || "unknown",
      available: t.otx_reputation && t.otx_reputation !== "unknown",
    },
    analysis: {
      risk_score: Number(t.risk_score ?? 0),
      risk_level: severityLabel(t),
      recommended_action: t.recommended_action || "NO ACTION",
    },
    explanation: t.explanation || "",
  };
}

export function useCases() {
  const [rawThreats, setRawThreats] = useState([]);
  const [notesStore, setNotesStore] = useState(() => readNotesStore());
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const refreshCases = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await listThreats({ limit: 200 });
      setRawThreats(Array.isArray(items) ? items : []);
    } catch (err) {
      setError(
        err instanceof ApiError ? err : new ApiError(err?.message || "Error"),
      );
      setRawThreats([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshCases();
  }, [refreshCases]);

  useEffect(() => {
    const onCasesRefresh = () => {
      refreshCases();
    };
    window.addEventListener(CASES_REFRESH_EVENT, onCasesRefresh);
    return () =>
      window.removeEventListener(CASES_REFRESH_EVENT, onCasesRefresh);
  }, [refreshCases]);

  useEffect(() => {
    const onStorage = (e) => {
      if (e.key === NOTES_KEY) setNotesStore(readNotesStore());
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const cases = useMemo(
    () =>
      rawThreats
        .map((t) => normalizeThreatToCase(t, notesStore))
        .filter(Boolean),
    [rawThreats, notesStore],
  );

  useEffect(() => {
    if (!import.meta.env.DEV) return;
    console.log(
      "[useCases] loaded",
      cases.length,
      cases.map((c) => ({
        id: c.id,
        status: c.status,
        assignedTo: c.assignedTo?.name ?? null,
        severity: c.severity,
      })),
    );
  }, [cases]);

  const getById = useCallback(
    (id) => cases.find((c) => c.id === id) || null,
    [cases],
  );

  const updateCase = useCallback(async (id, patch, historyEvent) => {
    const apiPatch = {};
    if (typeof patch?.status === "string") apiPatch.status = patch.status;
    if ("email_sent" in (patch || {})) apiPatch.email_sent = patch.email_sent;
    if ("assigned_to" in (patch || {})) {
      const next = patch.assigned_to;
      if (next == null) apiPatch.assigned_to = null;
      else if (typeof next === "string") apiPatch.assigned_to = next;
      else if (next && typeof next === "object")
        apiPatch.assigned_to = next.name || next.id || null;
    }

    let updated = null;
    if (Object.keys(apiPatch).length > 0) {
      try {
        updated = await updateThreat(id, apiPatch);
      } catch (err) {
        setError(
          err instanceof ApiError ? err : new ApiError(err?.message || "Error"),
        );
        return null;
      }
      setRawThreats((prev) =>
        prev.map((t) => (t.id === id ? { ...t, ...updated } : t)),
      );
      requestDashboardRefresh();
    }

    if (historyEvent) {
      const evt = {
        id: `evt_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        at: new Date().toISOString(),
        ...historyEvent,
      };
      setNotesStore((prev) => {
        const next = { ...prev };
        const entry = next[id] || { notes: [], history: [] };
        next[id] = { ...entry, history: [...(entry.history || []), evt] };
        writeNotesStore(next);
        return next;
      });
    }

    return updated;
  }, []);

  const updateCaseStatus = useCallback(
    async (id, status) => {
      if (!status) return null;
      return updateCase(id, { status });
    },
    [updateCase],
  );

  const claimCase = useCallback(
    async (id, analystName) => {
      if (!analystName) return null;
      return updateCase(id, { assigned_to: analystName });
    },
    [updateCase],
  );

  const addNote = useCallback((id, note) => {
    const entry = {
      id: `note_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      at: new Date().toISOString(),
      ...note,
    };
    setNotesStore((prev) => {
      const next = { ...prev };
      const slot = next[id] || { notes: [], history: [] };
      next[id] = {
        ...slot,
        notes: [...(slot.notes || []), entry],
        history: [
          ...(slot.history || []),
          {
            id: `evt_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
            at: new Date().toISOString(),
            actor: note.actor || null,
            type: "NOTE",
            message: "Note added",
          },
        ],
      };
      writeNotesStore(next);
      return next;
    });
    return entry;
  }, []);

  const removeCase = useCallback(() => {
    console.warn(
      "useCases.removeCase: deletion is owned by the backend; ignored.",
    );
  }, []);

  const addCase = useCallback(() => {
    console.warn(
      "useCases.addCase: cases are now created server-side via /api/analyze.",
    );
  }, []);

  return {
    cases,
    loading,
    error,
    refresh: refreshCases,
    refreshCases,
    updateCaseStatus,
    claimCase,
    addCase,
    updateCase,
    addNote,
    removeCase,
    getById,
  };
}
