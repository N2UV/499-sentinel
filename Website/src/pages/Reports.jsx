import {
  Download,
  Eye,
  RefreshCw,
  ScanSearch,
  ScrollText,
  Search,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import Badge from "../components/Badge.jsx";
import Card, { CardHeader } from "../components/Card.jsx";
import EmptyState from "../components/EmptyState.jsx";
import ResultsPanel from "../components/ResultsPanel.jsx";
import VerdictBadge from "../components/VerdictBadge.jsx";
import { ApiError, listThreats } from "../services/api.js";
import { RISK_LEVEL_STYLES } from "../utils/constants.js";
import { formatDateTime, truncate } from "../utils/formatters.js";

export default function Reports() {
  const [threats, setThreats] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState("ALL");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await listThreats({ limit: 200 });
      setThreats(items);
    } catch (err) {
      setError(
        err instanceof ApiError ? err : new ApiError(err?.message || "Error"),
      );
      setThreats([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const filtered = useMemo(() => {
    let list = threats;
    if (filter !== "ALL") {
      list = list.filter((t) => (t.verdict || "").toUpperCase() === filter);
    }
    if (query.trim()) {
      const q = query.toLowerCase();
      list = list.filter((t) => JSON.stringify(t).toLowerCase().includes(q));
    }
    return list;
  }, [threats, filter, query]);

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(threats, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `threat-reports-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Reports
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            All analyses persisted by the backend (GET <code>/api/threats</code>
            ).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-600 dark:text-slate-500" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search reports…"
              className="input pl-8 text-xs"
            />
          </div>
          <div className="inline-flex rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-200 dark:bg-base-850 p-1 text-xs">
            {["ALL", "MALICIOUS", "BENIGN"].map((f) => (
              <button
                key={f}
                onClick={() => setFilter(f)}
                className={`rounded-md px-3 py-1.5 font-medium transition-colors ${
                  filter === f
                    ? "bg-white text-slate-900 shadow-sm dark:bg-white/10 dark:text-slate-100"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                }`}
              >
                {f}
              </button>
            ))}
          </div>
          <button
            onClick={refresh}
            className="btn-secondary"
            disabled={loading}
          >
            <RefreshCw className="h-4 w-4" /> Refresh
          </button>
          <button
            onClick={exportJson}
            disabled={threats.length === 0}
            className="btn-secondary"
          >
            <Download className="h-4 w-4" /> Export
          </button>
        </div>
      </div>

      {error && (
        <Card className="border-rose-500/30">
          <p className="text-sm text-rose-800 dark:text-rose-200">
            {error.message}
          </p>
        </Card>
      )}

      <Card>
        <CardHeader
          title={`${filtered.length} report${filtered.length === 1 ? "" : "s"}`}
          subtitle="Backed by the Supabase / SQLite threats table"
          icon={ScrollText}
        />
        {loading ? (
          <p className="text-sm text-slate-600 dark:text-slate-400">Loading…</p>
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={ScrollText}
            title={
              threats.length === 0 ? "No analyzed threats yet." : "No matches"
            }
            description={
              threats.length === 0
                ? "Run an analysis to populate this list."
                : "Adjust your search or filter to see results."
            }
            action={
              threats.length === 0 ? (
                <Link to="/analyze" className="btn-primary">
                  <ScanSearch className="h-4 w-4" /> Analyze a threat
                </Link>
              ) : null
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200/90 dark:border-white/5 text-[11px] uppercase tracking-[0.14em] text-slate-600 dark:text-slate-500">
                  <th className="py-2.5 pr-3 font-semibold">Time</th>
                  <th className="py-2.5 pr-3 font-semibold">Verdict</th>
                  <th className="py-2.5 pr-3 font-semibold">Indicator</th>
                  <th className="py-2.5 pr-3 font-semibold">Attack</th>
                  <th className="py-2.5 pr-3 font-semibold">Risk</th>
                  <th className="py-2.5 pr-3 font-semibold">Action</th>
                  <th className="py-2.5 pr-3 font-semibold text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/90 dark:divide-white/5">
                {filtered.map((t) => {
                  const riskStyle =
                    RISK_LEVEL_STYLES[t.severity] ||
                    RISK_LEVEL_STYLES[
                      (t.risk_level && capitalize(t.risk_level)) ||
                        "Informational"
                    ] ||
                    RISK_LEVEL_STYLES.Informational;
                  return (
                    <tr key={t.id} className="align-middle">
                      <td className="whitespace-nowrap py-3 pr-3 text-xs text-slate-600 dark:text-slate-400">
                        {formatDateTime(t.created_at)}
                      </td>
                      <td className="py-3 pr-3">
                        <VerdictBadge verdict={t.verdict} size="sm" />
                      </td>
                      <td className="py-3 pr-3">
                        <code className="font-mono text-xs text-slate-700 dark:text-slate-300">
                          {truncate(t.indicator || "—", 26)}
                        </code>
                      </td>
                      <td className="py-3 pr-3 text-xs text-slate-700 dark:text-slate-300">
                        {t.attack_type || "—"}
                      </td>
                      <td className="py-3 pr-3">
                        <Badge className={riskStyle.badge}>
                          {t.severity || t.risk_level || "—"}
                        </Badge>
                      </td>
                      <td className="py-3 pr-3 text-xs text-slate-700 dark:text-slate-300">
                        {t.recommended_action || "—"}
                      </td>
                      <td className="py-3 pr-3">
                        <div className="flex items-center justify-end gap-1">
                          <button
                            onClick={() => setSelected(t)}
                            className="rounded-md p-1.5 text-slate-600 dark:text-slate-400 hover:bg-slate-200/70 dark:hover:bg-white/5 hover:text-accent-cyan"
                            aria-label="View"
                          >
                            <Eye className="h-4 w-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {selected && (
        <ReportDrawer threat={selected} onClose={() => setSelected(null)} />
      )}
    </div>
  );
}

function ReportDrawer({ threat, onClose }) {
  const result = threat.full_result;
  return (
    <div className="fixed inset-0 z-50 flex">
      <button
        type="button"
        aria-label="Close"
        onClick={onClose}
        className="flex-1 bg-black/60 backdrop-blur-sm"
      />
      <div className="flex h-full w-full max-w-3xl flex-col border-l border-slate-200 dark:border-white/10 bg-white shadow-2xl dark:bg-base-900">
        <div className="flex h-16 shrink-0 items-center justify-between border-b border-slate-200/90 dark:border-white/5 px-5">
          <div>
            <div className="text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-600 dark:text-slate-500">
              Report · {threat.id}
            </div>
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {formatDateTime(threat.created_at)}
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-md p-2 text-slate-600 dark:text-slate-400 hover:bg-slate-200/70 dark:hover:bg-white/5 hover:text-slate-200"
            aria-label="Close drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-5">
          {result ? (
            <ResultsPanel result={result} />
          ) : (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              No legacy result block on this row.
            </p>
          )}
          <div className="mt-6">
            <div className="section-title mb-2">Submitted Payload</div>
            <pre className="overflow-x-auto rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-4 font-mono text-xs leading-relaxed text-slate-700 dark:text-slate-300">
              {JSON.stringify(threat.raw_input ?? {}, null, 2)}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}

function capitalize(s) {
  if (!s) return "";
  return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();
}
