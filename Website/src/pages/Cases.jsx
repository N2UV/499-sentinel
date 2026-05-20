import clsx from "clsx";
import {
  Briefcase,
  FileEdit,
  Filter,
  Inbox,
  ScanSearch,
  Trash2,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import Badge from "../components/Badge.jsx";
import Card, { CardHeader } from "../components/Card.jsx";
import CaseStatusBadge from "../components/CaseStatusBadge.jsx";
import EmptyState from "../components/EmptyState.jsx";
import VerdictBadge from "../components/VerdictBadge.jsx";
import { caseAssigneeLabel, useCases } from "../hooks/useCases.js";
import { useAuth } from "../hooks/useAuth.js";
import { CASE_STATUS, SEVERITY_STYLES } from "../utils/cases.js";
import { formatCaseTitle, formatRelativeTime } from "../utils/formatters.js";
import { ROLES } from "../utils/mockUsers.js";

const FILTERS = [
  "All",
  "New",
  "Investigating",
  "Escalated",
  "Resolved",
  "Closed",
  "False Positive",
];

export default function Cases() {
  const { user } = useAuth();
  const { cases, loading, error, refresh, removeCase } = useCases();
  const [activeFilter, setActiveFilter] = useState("All");
  const navigate = useNavigate();

  const filteredCases = useMemo(() => {
    if (activeFilter === "All") return cases;
    return cases.filter((c) => {
      switch (activeFilter) {
        case "New":
          return c.status === CASE_STATUS.NEW;
        case "Investigating":
          return c.status === CASE_STATUS.INVESTIGATING;
        case "Escalated":
          return c.status === CASE_STATUS.ESCALATED;
        case "Resolved":
          return c.status === CASE_STATUS.RESOLVED;
        case "Closed":
          return c.status === CASE_STATUS.CLOSED;
        case "False Positive":
          return c.status === CASE_STATUS.FALSE_POSITIVE;
        default:
          return true;
      }
    });
  }, [cases, activeFilter]);

  const counts = useMemo(() => {
    return {
      All: cases.length,
      New: cases.filter((c) => c.status === CASE_STATUS.NEW).length,
      Investigating: cases.filter((c) => c.status === CASE_STATUS.INVESTIGATING)
        .length,
      Escalated: cases.filter((c) => c.status === CASE_STATUS.ESCALATED).length,
      Resolved: cases.filter((c) => c.status === CASE_STATUS.RESOLVED).length,
      Closed: cases.filter((c) => c.status === CASE_STATUS.CLOSED).length,
      "False Positive": cases.filter(
        (c) => c.status === CASE_STATUS.FALSE_POSITIVE,
      ).length,
    };
  }, [cases]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Cases
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Case management workflow — backed by <code>/api/threats</code>.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={refresh}
            className="btn-secondary"
            disabled={loading}
          >
            Refresh
          </button>
          <Link to="/analyze" className="btn-primary">
            <ScanSearch className="h-4 w-4" />
            New Analysis
          </Link>
        </div>
      </div>

      {error && (
        <Card className="border-rose-500/30">
          <p className="text-sm text-rose-200">{error.message}</p>
        </Card>
      )}

      <div className="flex flex-wrap items-center gap-1.5">
        {FILTERS.map((filterName) => (
          <button
            key={filterName}
            onClick={() => setActiveFilter(filterName)}
            className={clsx(
              "inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium transition-colors",
              activeFilter === filterName
                ? "border-accent-cyan/40 bg-accent-cyan/10 text-accent-cyan"
                : "border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200",
            )}
          >
            {filterName}
            <span className="rounded-full bg-white/5 px-1.5 text-[10px] text-slate-600 dark:text-slate-400">
              {counts[filterName] ?? 0}
            </span>
          </button>
        ))}
      </div>

      <Card>
        <CardHeader
          icon={Briefcase}
          title={`${filteredCases.length} case${filteredCases.length === 1 ? "" : "s"}`}
          subtitle="Double-click a row to open"
          action={
            <Badge className="border-slate-200 dark:border-white/10 bg-white/5 text-slate-700 dark:text-slate-300">
              <Filter className="h-3 w-3" />
              {activeFilter}
            </Badge>
          }
        />
        {loading ? (
          <p className="p-4 text-sm text-slate-600 dark:text-slate-400">
            Loading…
          </p>
        ) : filteredCases.length === 0 ? (
          <EmptyState
            icon={Inbox}
            title={
              cases.length === 0 ? "No analyzed threats yet." : "No cases match"
            }
            description={
              cases.length === 0
                ? "Run an analysis to populate this list."
                : "Try changing the selected status filter."
            }
            action={
              cases.length === 0 ? (
                <Link to="/analyze" className="btn-primary">
                  <ScanSearch className="h-4 w-4" />
                  Start analyzing
                </Link>
              ) : null
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200/90 dark:border-white/5 text-[11px] uppercase tracking-[0.14em] text-slate-600 dark:text-slate-500">
                  <th className="py-2.5 pr-3 font-semibold">Case</th>
                  <th className="py-2.5 pr-3 font-semibold">Status</th>
                  <th className="py-2.5 pr-3 font-semibold">Severity</th>
                  <th className="py-2.5 pr-3 font-semibold">Verdict</th>
                  <th className="py-2.5 pr-3 font-semibold">Model</th>
                  <th className="py-2.5 pr-3 font-semibold">Assigned</th>
                  <th className="py-2.5 pr-3 font-semibold">Updated</th>
                  <th className="py-2.5 pr-3 font-semibold text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/90 dark:divide-white/5">
                {filteredCases.map((c) => (
                  <tr
                    key={c.id}
                    className="group cursor-pointer align-middle hover:bg-white/[0.02]"
                    onDoubleClick={() => navigate(`/cases/${c.id}`)}
                  >
                    <td className="py-3 pr-3">
                      <Link
                        to={`/cases/${c.id}`}
                        className="block font-medium text-slate-900 dark:text-slate-100 hover:text-accent-cyan"
                      >
                        {formatCaseTitle(c)}
                      </Link>
                      <div className="mt-0.5 font-mono text-[10px] text-slate-600 dark:text-slate-500">
                        {c.id}
                      </div>
                    </td>
                    <td className="py-3 pr-3">
                      <CaseStatusBadge status={c.status} />
                    </td>
                    <td className="py-3 pr-3">
                      <Badge
                        className={
                          SEVERITY_STYLES[c.severity] ??
                          "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300"
                        }
                      >
                        {c.severity}
                      </Badge>
                    </td>
                    <td className="py-3 pr-3">
                      <VerdictBadge verdict={c.verdict} size="sm" />
                    </td>
                    <td className="py-3 pr-3">
                      <code className="font-mono text-xs text-slate-700 dark:text-slate-300">
                        {c.source_model}
                      </code>
                    </td>
                    <td className="py-3 pr-3">
                      {caseAssigneeLabel(c) ? (
                        <span className="text-xs text-slate-700 dark:text-slate-300">
                          {caseAssigneeLabel(c)}
                        </span>
                      ) : (
                        <span className="text-xs italic text-slate-600 dark:text-slate-500">
                          Unassigned
                        </span>
                      )}
                    </td>
                    <td className="py-3 pr-3 whitespace-nowrap text-xs text-slate-600 dark:text-slate-400">
                      {formatRelativeTime(c.updated_at)}
                    </td>
                    <td className="py-3 pr-3">
                      <div className="flex items-center justify-end gap-1">
                        <Link
                          to={`/cases/${c.id}`}
                          className="rounded-md p-1.5 text-slate-600 dark:text-slate-400 hover:bg-slate-200/70 dark:hover:bg-white/5 hover:text-accent-cyan"
                          aria-label="Open"
                        >
                          <FileEdit className="h-4 w-4" />
                        </Link>
                        {user?.role === ROLES.ADMIN && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              if (
                                confirm(`Delete case "${formatCaseTitle(c)}"?`)
                              )
                                removeCase(c.id);
                            }}
                            className="rounded-md p-1.5 text-slate-600 dark:text-slate-400 hover:bg-rose-500/10 hover:text-rose-300"
                            aria-label="Delete"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
