import clsx from "clsx";
import { Download, Filter, ScrollText, Search } from "lucide-react";
import { useMemo, useState } from "react";
import Badge from "../../components/Badge.jsx";
import Card, { CardHeader } from "../../components/Card.jsx";
import EmptyState from "../../components/EmptyState.jsx";
import { useCases } from "../../hooks/useCases.js";
import {
  formatCaseTitle,
  formatDateTime,
  formatRelativeTime,
} from "../../utils/formatters.js";

const EVENT_STYLES = {
  CREATED: "border-accent-cyan/40 bg-accent-cyan/10 text-accent-cyan",
  STATUS: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  ASSIGNED: "border-violet-500/40 bg-violet-500/10 text-violet-300",
  UNASSIGNED:
    "border-slate-500/40 bg-slate-500/10 text-slate-700 dark:text-slate-300",
  NOTE: "border-sky-500/40 bg-sky-500/10 text-sky-300",
};

export default function AuditLogs() {
  const { cases } = useCases();
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState("ALL");

  const events = useMemo(() => {
    const all = [];
    for (const c of cases) {
      for (const h of c.history || []) {
        all.push({
          ...h,
          caseId: c.id,
          caseTitle: formatCaseTitle(c),
        });
      }
    }
    all.sort((a, b) => new Date(b.at) - new Date(a.at));
    return all;
  }, [cases]);

  const visible = useMemo(() => {
    let list = events;
    if (typeFilter !== "ALL") list = list.filter((e) => e.type === typeFilter);
    if (query.trim()) {
      const q = query.toLowerCase();
      list = list.filter((e) =>
        [e.caseTitle, e.caseId, e.message, e.actor?.name, e.type]
          .filter(Boolean)
          .join(" ")
          .toLowerCase()
          .includes(q),
      );
    }
    return list;
  }, [events, query, typeFilter]);

  const exportCsv = () => {
    const rows = [
      [
        "timestamp",
        "type",
        "actor",
        "actor_role",
        "case_id",
        "case_title",
        "message",
      ],
      ...visible.map((e) => [
        e.at,
        e.type,
        e.actor?.name ?? "",
        e.actor?.role ?? "",
        e.caseId,
        e.caseTitle,
        e.message,
      ]),
    ]
      .map((r) =>
        r
          .map((cell) => `"${String(cell ?? "").replace(/"/g, '""')}"`)
          .join(","),
      )
      .join("\n");
    const blob = new Blob([rows], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `audit-logs-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Audit Logs
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Immutable record of every case-management action.
          </p>
        </div>
        <button
          onClick={exportCsv}
          disabled={visible.length === 0}
          className="btn-secondary"
        >
          <Download className="h-4 w-4" />
          Export CSV
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-600 dark:text-slate-500" />
          <input
            className="input pl-8 text-xs"
            placeholder="Search events…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <div className="inline-flex flex-wrap rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-200 dark:bg-base-850 p-1 text-xs">
          {["ALL", "CREATED", "STATUS", "ASSIGNED", "NOTE"].map((t) => (
            <button
              key={t}
              onClick={() => setTypeFilter(t)}
              className={clsx(
                "rounded-md px-3 py-1.5 font-medium transition-colors",
                typeFilter === t
                  ? "bg-white text-slate-900 shadow-sm dark:bg-white/10 dark:text-slate-100"
                  : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200",
              )}
            >
              {t}
            </button>
          ))}
        </div>
      </div>

      <Card>
        <CardHeader
          icon={ScrollText}
          title={`${visible.length} event${visible.length === 1 ? "" : "s"}`}
          subtitle="Newest first"
          action={
            <Badge className="border-slate-200 dark:border-white/10 bg-white/5 text-slate-700 dark:text-slate-300">
              <Filter className="h-3 w-3" />
              {typeFilter}
            </Badge>
          }
        />
        {visible.length === 0 ? (
          <EmptyState
            icon={ScrollText}
            title="No audit events"
            description="Case activity will appear here."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200/90 dark:border-white/5 text-[11px] uppercase tracking-[0.14em] text-slate-600 dark:text-slate-500">
                  <th className="py-2.5 pr-3 font-semibold">When</th>
                  <th className="py-2.5 pr-3 font-semibold">Type</th>
                  <th className="py-2.5 pr-3 font-semibold">Actor</th>
                  <th className="py-2.5 pr-3 font-semibold">Case</th>
                  <th className="py-2.5 pr-3 font-semibold">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/90 dark:divide-white/5">
                {visible.map((e) => (
                  <tr key={`${e.caseId}_${e.id}`} className="align-middle">
                    <td
                      className="py-3 pr-3 text-xs text-slate-600 dark:text-slate-400"
                      title={formatDateTime(e.at)}
                    >
                      {formatRelativeTime(e.at)}
                    </td>
                    <td className="py-3 pr-3">
                      <Badge
                        className={
                          EVENT_STYLES[e.type] ??
                          "border-slate-500/40 bg-slate-500/10 text-slate-700 dark:text-slate-300"
                        }
                      >
                        {e.type}
                      </Badge>
                    </td>
                    <td className="py-3 pr-3 text-xs text-slate-800 dark:text-slate-200">
                      {e.actor?.name ?? "system"}
                      {e.actor?.role && (
                        <span className="ml-1 text-[10px] uppercase tracking-wider text-slate-600 dark:text-slate-500">
                          · {e.actor.role}
                        </span>
                      )}
                    </td>
                    <td className="py-3 pr-3">
                      <a
                        href={`#/cases/${e.caseId}`}
                        className="text-xs text-slate-700 dark:text-slate-300 hover:text-accent-cyan"
                      >
                        {e.caseTitle}
                      </a>
                      <div className="font-mono text-[10px] text-slate-600 dark:text-slate-500">
                        {e.caseId}
                      </div>
                    </td>
                    <td className="py-3 pr-3 text-xs text-slate-700 dark:text-slate-300">
                      {e.message}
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
