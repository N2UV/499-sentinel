import { useCallback, useEffect, useState } from "react";
import { ApiError, getStats } from "../services/api.js";
import { STATS_REFRESH_EVENT } from "../utils/dashboardRefresh.js";

const DEFAULT_STATS = {
  total: 0,
  open_cases: 0,
  critical_count: 0,
  unassigned_count: 0,
  malicious_count: 0,
  benign_count: 0,
  escalated_count: 0,
  new_count: 0,
  investigating_count: 0,
  resolved_count: 0,
  closed_count: 0,
  false_positive_count: 0,
  latest_detections: [],
  system_health: {},
};

function _num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

export function normalizeStatsPayload(raw) {
  if (!raw || typeof raw !== "object") {
    return { ...DEFAULT_STATS, generated_at: null };
  }
  return {
    total: _num(raw.total),
    open_cases: _num(raw.open_cases),
    critical_count: _num(raw.critical_count),
    unassigned_count: _num(raw.unassigned_count),
    malicious_count: _num(raw.malicious_count),
    benign_count: _num(raw.benign_count),
    escalated_count: _num(raw.escalated_count),
    new_count: _num(raw.new_count),
    investigating_count: _num(raw.investigating_count),
    resolved_count: _num(raw.resolved_count),
    closed_count: _num(raw.closed_count),
    false_positive_count: _num(raw.false_positive_count),
    latest_detections: Array.isArray(raw.latest_detections)
      ? raw.latest_detections
      : [],
    system_health:
      raw.system_health && typeof raw.system_health === "object"
        ? raw.system_health
        : {},
    generated_at: raw.generated_at ?? null,
  };
}

export function useStats() {
  const [stats, setStats] = useState(() => normalizeStatsPayload(null));
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const refreshStats = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await getStats();
      setStats(normalizeStatsPayload(data));
    } catch (err) {
      setError(
        err instanceof ApiError ? err : new ApiError(err?.message || "Error"),
      );
      setStats(normalizeStatsPayload(null));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshStats();
  }, [refreshStats]);

  useEffect(() => {
    const onRefresh = () => {
      refreshStats();
    };
    window.addEventListener(STATS_REFRESH_EVENT, onRefresh);
    return () => window.removeEventListener(STATS_REFRESH_EVENT, onRefresh);
  }, [refreshStats]);

  return {
    stats,
    loading,
    error,
    refreshStats,
  };
}
