import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Briefcase,
  CheckCircle2,
  ClipboardList,
  FileText,
  Flame,
  Inbox,
  ScanSearch,
  Siren,
} from "lucide-react";
import { useMemo } from "react";
import { Link } from "react-router-dom";
import Badge from "../components/Badge.jsx";
import Card, { CardHeader } from "../components/Card.jsx";
import CaseStatusBadge from "../components/CaseStatusBadge.jsx";
import EmptyState from "../components/EmptyState.jsx";
import StatCard from "../components/StatCard.jsx";
import VerdictBadge from "../components/VerdictBadge.jsx";
import { useAuth } from "../hooks/useAuth.js";
import { isCaseUnassigned, useCases } from "../hooks/useCases.js";
import { useStats } from "../hooks/useStats.js";
import { computeFallbackDashboardStats } from "../utils/dashboardStatsFallback.js";
import { CASE_STATUS, SEVERITY_STYLES } from "../utils/cases.js";
import {
  formatCaseTitle,
  formatRelativeTime,
  truncate,
} from "../utils/formatters.js";

export default function AnalystDashboard() {
  const { user, currentUser } = useAuth();
  const { cases, loading } = useCases();
  const { stats, error: statsError } = useStats();

  const fallbackStats = useMemo(
    () => computeFallbackDashboardStats(cases),
    [cases],
  );
  const dashboardStats = statsError ? fallbackStats : stats;

  const { mine, queue, escalated, cardCounts } = useMemo(() => {
    const activeCases = cases.filter(
      (c) =>
        c.status !== CASE_STATUS.CLOSED &&
        c.status !== CASE_STATUS.RESOLVED &&
        c.status !== CASE_STATUS.FALSE_POSITIVE,
    );

    const matchAssignee = (c) => {
      const raw = c.raw || {};
      const uid = raw.assigned_to_user_id && String(raw.assigned_to_user_id);
      const em = (raw.assigned_to_email || "").toLowerCase();
      const uemail = (currentUser?.email || user?.email || "").toLowerCase();
      if (uid && currentUser?.id && uid === String(currentUser.id)) return true;
      if (em && uemail && em === uemail) return true;
      const id = c.assignedTo?.id || c.assigned_to?.id;
      const name = c.assignedTo?.name || c.assigned_to?.name;
      if (currentUser?.id && id === currentUser.id) return true;
      if (user?.name && name === user.name) return true;
      if (user?.email && em === uemail) return true;
      return false;
    };

    const mineList = activeCases.filter((c) => matchAssignee(c));

    const queueList = activeCases.filter(
      (c) => c.status === CASE_STATUS.NEW && isCaseUnassigned(c),
    );

    const escalatedList = cases.filter(
      (c) => c.status === CASE_STATUS.ESCALATED,
    );

    const criticalCount = activeCases.filter(
      (c) => c.severity === "Critical",
    ).length;
    const escalatedCardCount = activeCases.filter(
      (c) => c.status === CASE_STATUS.ESCALATED,
    ).length;

    return {
      mine: mineList,
      queue: queueList,
      escalated: escalatedList,
      cardCounts: {
        assignedToMe: mineList.length,
        queue: queueList.length,
        critical: criticalCount,
        escalated: escalatedCardCount,
      },
    };
  }, [cases, user, currentUser]);

  const criticalCardValue = statsError
    ? cardCounts.critical
    : dashboardStats.critical_count;
  const escalatedCardValue = statsError
    ? cardCounts.escalated
    : dashboardStats.escalated_count;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-accent-cyan/30 bg-accent-cyan/5 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-[0.18em] text-accent-cyan">
            <Briefcase className="h-3 w-3" /> Analyst Console
          </div>
          <h2 className="mt-2 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Good {timeOfDay()}, {user?.name?.split(" ")[0] ?? "Analyst"}
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Cards and lists from loaded cases (<code>/api/threats</code>).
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
          <Link to="/analyze" className="btn-primary">
            <ScanSearch className="h-4 w-4" />
            Analyze Threat
          </Link>
        </div>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Assigned To Me"
          value={cardCounts.assignedToMe}
          hint="Active investigations"
          icon={ClipboardList}
          accent="cyan"
        />
        <StatCard
          label="Queue"
          value={cardCounts.queue}
          hint="New, unassigned"
          icon={Inbox}
          accent="violet"
        />
        <StatCard
          label="Critical"
          value={criticalCardValue}
          hint={
            statsError
              ? "Active cases, Critical severity (loaded list)"
              : "From /api/stats"
          }
          icon={Flame}
          accent="rose"
        />
        <StatCard
          label="Escalated"
          value={escalatedCardValue}
          hint={
            statsError ? "Active escalations (loaded list)" : "From /api/stats"
          }
          icon={Siren}
          accent="amber"
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            icon={ClipboardList}
            title="My Assigned Cases"
            subtitle="Open work assigned to you"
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
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Loading…
            </p>
          ) : mine.length === 0 ? (
            <EmptyState
              icon={CheckCircle2}
              title="Nothing assigned"
              description="Claim a case from the queue to get started."
            />
          ) : (
            <CaseList cases={mine.slice(0, 6)} />
          )}
        </Card>

        <Card>
          <CardHeader
            icon={Inbox}
            title="New Detections Queue"
            subtitle="Unassigned cases ready for triage"
            action={
              queue.length > 0 && (
                <Badge className="border-accent-cyan/40 bg-accent-cyan/10 text-accent-cyan">
                  {queue.length} waiting
                </Badge>
              )
            }
          />
          {loading ? (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Loading…
            </p>
          ) : queue.length === 0 ? (
            <EmptyState
              icon={Inbox}
              title="Queue empty"
              description="All new detections have been picked up."
            />
          ) : (
            <CaseList cases={queue.slice(0, 6)} />
          )}
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            icon={Siren}
            title="Escalated Cases"
            subtitle="Active escalations across all cases"
          />
          {escalated.length === 0 ? (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              No active escalations.
            </p>
          ) : (
            <CaseList cases={escalated} />
          )}
        </Card>

        <Card>
          <CardHeader
            icon={Activity}
            title="Shortcuts"
            subtitle="Quick access to common actions"
          />
          <div className="space-y-2">
            <ShortcutLink
              to="/analyze"
              icon={ScanSearch}
              label="Run new analysis"
            />
            <ShortcutLink
              to="/cases"
              icon={Briefcase}
              label="Browse all cases"
            />
            <ShortcutLink
              to="/reports"
              icon={FileText}
              label="View raw reports"
            />
            <ShortcutLink
              to="/status"
              icon={AlertTriangle}
              label="Check system status"
            />
          </div>
        </Card>
      </div>
    </div>
  );
}

function CaseList({ cases }) {
  return (
    <ul className="space-y-2">
      {cases.map((c) => (
        <li key={c.id}>
          <Link
            to={`/cases/${c.id}`}
            className="group flex items-start gap-3 rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-3 transition-colors hover:border-accent-cyan/30"
          >
            <div className="mt-0.5 shrink-0">
              <CaseStatusBadge status={c.status} />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between gap-3">
                <div className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100 group-hover:text-accent-cyan">
                  {truncate(formatCaseTitle(c), 48)}
                </div>
                <VerdictBadge verdict={c.verdict} size="sm" />
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-600 dark:text-slate-400">
                <Badge
                  className={
                    SEVERITY_STYLES[c.severity] ??
                    "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300"
                  }
                >
                  {c.severity}
                </Badge>
                <span>{c.attack_type}</span>
                <span>·</span>
                <span>{formatRelativeTime(c.updated_at)}</span>
              </div>
            </div>
          </Link>
        </li>
      ))}
    </ul>
  );
}

function ShortcutLink({ to, icon: Icon, label }) {
  return (
    <Link
      to={to}
      className="flex items-center justify-between rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-2.5 text-sm transition-colors hover:border-accent-cyan/30 hover:bg-slate-200/70 dark:hover:bg-white/5"
    >
      <span className="flex items-center gap-2.5 text-slate-800 dark:text-slate-200">
        <Icon className="h-4 w-4 text-accent-cyan" strokeWidth={2.2} />
        {label}
      </span>
      <ArrowRight className="h-3.5 w-3.5 text-slate-600 dark:text-slate-500" />
    </Link>
  );
}

function timeOfDay() {
  const h = new Date().getHours();
  if (h < 12) return "morning";
  if (h < 18) return "afternoon";
  return "evening";
}
