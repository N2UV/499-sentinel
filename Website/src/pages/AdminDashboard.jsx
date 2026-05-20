import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Brain,
  Briefcase,
  Crosshair,
  FileText,
  Globe2,
  Route,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Users,
} from "lucide-react";
import { useMemo } from "react";
import { Link } from "react-router-dom";
import Badge from "../components/Badge.jsx";
import Card, { CardHeader } from "../components/Card.jsx";
import CaseStatusBadge from "../components/CaseStatusBadge.jsx";
import EmptyState from "../components/EmptyState.jsx";
import StatCard from "../components/StatCard.jsx";
import VerdictBadge from "../components/VerdictBadge.jsx";
import { SkeletonText } from "../components/Skeleton.jsx";
import { caseAssigneeLabel, useCases } from "../hooks/useCases.js";
import { useAuth } from "../hooks/useAuth.js";
import { useStats } from "../hooks/useStats.js";
import { computeFallbackDashboardStats } from "../utils/dashboardStatsFallback.js";
import { CASE_STATUS, SEVERITY_STYLES } from "../utils/cases.js";
import {
  formatCaseTitle,
  formatRelativeTime,
  truncate,
} from "../utils/formatters.js";

export default function AdminDashboard() {
  const { user } = useAuth();
  const { cases, loading: casesLoading, error: casesError } = useCases();
  const { stats, loading: statsLoading, error: statsError } = useStats();

  const fallbackStats = useMemo(
    () => computeFallbackDashboardStats(cases),
    [cases],
  );
  const dashboardStats = statsError ? fallbackStats : stats;

  const recent = useMemo(() => cases.slice(0, 8), [cases]);
  const analystWorkload = useMemo(() => {
    const open = new Set([
      CASE_STATUS.NEW,
      CASE_STATUS.INVESTIGATING,
      CASE_STATUS.ESCALATED,
    ]);
    const map = new Map();
    for (const c of cases) {
      if (!open.has(c.status)) continue;
      const label = caseAssigneeLabel(c);
      const key = label || "Unassigned";
      map.set(key, (map.get(key) || 0) + 1);
    }
    return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  }, [cases]);
  const loading = statsLoading || casesLoading;
  const sysHealth = dashboardStats.system_health || {};

  const showThreatsLoadError =
    Boolean(casesError) && !casesLoading && cases.length === 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-accent-violet/30 bg-accent-violet/5 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-[0.18em] text-accent-violet">
            <ShieldCheck className="h-3 w-3" /> Admin Console
          </div>
          <h2 className="mt-2 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Welcome back, {user?.name?.split(" ")[0] ?? "Admin"}
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Live data from <code>/api/stats</code> and <code>/api/threats</code>
            .
          </p>
          {statsError && (
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-500">
              Stats API unavailable — using loaded case metrics.
            </p>
          )}
        </div>
        <div className="flex gap-2">
          <Link to="/cases" className="btn-secondary">
            <Briefcase className="h-4 w-4" />
            All Cases
          </Link>
          <Link to="/admin/users" className="btn-primary">
            <Users className="h-4 w-4" />
            Manage Users
          </Link>
        </div>
      </div>

      {showThreatsLoadError && (
        <Card className="border-rose-500/30">
          <p className="text-sm text-rose-200">{casesError.message}</p>
        </Card>
      )}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Open Cases"
          value={dashboardStats.open_cases ?? 0}
          hint={
            statsError
              ? "From loaded cases"
              : `${stats.total ?? 0} total threats`
          }
          icon={Briefcase}
          accent="cyan"
        />
        <StatCard
          label="Critical Severity"
          value={dashboardStats.critical_count ?? 0}
          hint="Require immediate action"
          icon={ShieldAlert}
          accent="rose"
        />
        <StatCard
          label="Unassigned"
          value={dashboardStats.unassigned_count ?? 0}
          hint="Waiting for triage"
          icon={AlertTriangle}
          accent="amber"
        />
        <StatCard
          label="Malicious / Benign"
          value={`${dashboardStats.malicious_count ?? 0} / ${dashboardStats.benign_count ?? 0}`}
          hint="Verdict split"
          icon={Activity}
          accent="violet"
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            icon={Activity}
            title="Recent Detections"
            subtitle="Latest threats analyzed by the platform"
            action={
              <Link
                to="/cases"
                className="inline-flex items-center gap-1 text-xs font-medium text-accent-cyan hover:underline"
              >
                View all <ArrowRight className="h-3 w-3" />
              </Link>
            }
          />
          {loading ? (
            <SkeletonText lines={4} />
          ) : recent.length === 0 ? (
            <EmptyState
              icon={Activity}
              title="No analyzed threats yet."
              description="Run an analysis from the Analyze page to populate this list."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200/90 dark:border-white/5 text-[11px] uppercase tracking-[0.14em] text-slate-600 dark:text-slate-500">
                    <th className="py-2.5 pr-3 font-semibold">Case</th>
                    <th className="py-2.5 pr-3 font-semibold">Verdict</th>
                    <th className="py-2.5 pr-3 font-semibold">Severity</th>
                    <th className="py-2.5 pr-3 font-semibold">Status</th>
                    <th className="py-2.5 pr-3 font-semibold">Assigned</th>
                    <th className="py-2.5 pr-3 font-semibold">Detected</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/90 dark:divide-white/5">
                  {recent.map((t) => (
                    <tr key={t.id} className="align-middle">
                      <td className="py-3 pr-3">
                        <Link
                          to={`/cases/${t.id}`}
                          className="font-medium text-slate-900 dark:text-slate-100 hover:text-accent-cyan"
                        >
                          {truncate(formatCaseTitle(t), 40)}
                        </Link>
                        <div className="font-mono text-[10px] text-slate-600 dark:text-slate-500">
                          {t.attackType || t.attack_type || "—"}
                        </div>
                      </td>
                      <td className="py-3 pr-3">
                        <VerdictBadge verdict={t.verdict} size="sm" />
                      </td>
                      <td className="py-3 pr-3">
                        <Badge
                          className={
                            SEVERITY_STYLES[t.severity] ??
                            SEVERITY_STYLES.Informational
                          }
                        >
                          {t.severity || t.risk_level || "—"}
                        </Badge>
                      </td>
                      <td className="py-3 pr-3">
                        <CaseStatusBadge status={t.status || "New"} />
                      </td>
                      <td className="py-3 pr-3 text-xs text-slate-700 dark:text-slate-300">
                        {caseAssigneeLabel(t) || (
                          <span className="italic text-slate-600 dark:text-slate-500">
                            Unassigned
                          </span>
                        )}
                      </td>
                      <td className="py-3 pr-3 text-xs text-slate-600 dark:text-slate-400">
                        {formatRelativeTime(t.createdAt || t.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card>
          <CardHeader
            icon={ShieldCheck}
            title="System Health"
            subtitle="ML pipeline / OTX / Database"
          />
          {statsLoading ? (
            <SkeletonText lines={3} />
          ) : (
            <ul className="space-y-3 text-sm">
              <HealthRow
                label="ML Pipeline"
                status={sysHealth.model}
                icon={Brain}
              />
              <HealthRow
                label="OTX (AlienVault)"
                status={sysHealth.otx}
                icon={Globe2}
              />
              <HealthRow
                label="Database"
                status={sysHealth.supabase}
                icon={Route}
              />
            </ul>
          )}
          <Link
            to="/status"
            className="mt-4 inline-flex items-center gap-1 text-xs font-medium text-accent-cyan hover:underline"
          >
            Full system status <ArrowRight className="h-3 w-3" />
          </Link>
        </Card>

        <Card>
          <CardHeader
            icon={Users}
            title="Analyst workload"
            subtitle="Open cases per assignee (from loaded cases)"
          />
          {analystWorkload.length === 0 ? (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              No open cases in the current load.
            </p>
          ) : (
            <ul className="space-y-2 text-sm">
              {analystWorkload.map(([name, n]) => (
                <li
                  key={name}
                  className="flex items-center justify-between rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/40 px-3 py-2"
                >
                  <span className="truncate text-slate-700 dark:text-slate-300">
                    {name}
                  </span>
                  <span className="font-mono text-xs text-accent-cyan">
                    {n}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <QuickLink
          to="/admin/users"
          icon={Users}
          title="Manage Users"
          sub="Add analyst emails and roles"
        />
        <QuickLink
          to="/admin/audit"
          icon={ScrollText}
          title="Audit Logs"
          sub="Every action, by user"
        />
        <QuickLink
          to="/admin/settings"
          icon={Crosshair}
          title="Settings & Integrations"
          sub="API keys, webhooks, SSO"
        />
        <QuickLink
          to="/reports"
          icon={FileText}
          title="Raw Reports"
          sub="All analyses run"
        />
      </div>
    </div>
  );
}

function QuickLink({ to, icon: Icon, title, sub }) {
  return (
    <Link
      to={to}
      className="card card-hover flex items-center gap-3 p-4 transition-colors hover:border-accent-cyan/30"
    >
      <div className="rounded-lg border border-accent-cyan/20 bg-accent-cyan/5 p-2 text-accent-cyan">
        <Icon className="h-4 w-4" strokeWidth={2.2} />
      </div>
      <div className="min-w-0 flex-1">
        <div className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
          {title}
        </div>
        <div className="truncate text-xs text-slate-600 dark:text-slate-400">
          {sub}
        </div>
      </div>
      <ArrowRight className="h-4 w-4 text-slate-600 dark:text-slate-500" />
    </Link>
  );
}

function HealthRow({ label, status, icon: Icon }) {
  const ok = status === "ok" || status === "healthy";
  const mock = status === "mock";
  return (
    <li className="flex items-center justify-between">
      <span className="inline-flex items-center gap-2 text-xs uppercase tracking-wider text-slate-600 dark:text-slate-400">
        <Icon className="h-3.5 w-3.5" /> {label}
      </span>
      <Badge
        className={
          ok
            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
            : mock
              ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
              : "border-rose-500/30 bg-rose-500/10 text-rose-300"
        }
      >
        {(status ?? "unknown").toString().toUpperCase()}
      </Badge>
    </li>
  );
}
