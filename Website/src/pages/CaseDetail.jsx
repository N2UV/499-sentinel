import clsx from "clsx";
import {
  ArrowLeft,
  ArrowRightCircle,
  CheckCircle2,
  ClipboardList,
  Clock,
  Download,
  FileText,
  History,
  MessagesSquare,
  PlusCircle,
  Send,
  Trash2,
  UserCheck,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import Badge from "../components/Badge.jsx";
import Card, { CardHeader } from "../components/Card.jsx";
import CaseStatusBadge from "../components/CaseStatusBadge.jsx";
import RecommendedFixes from "../components/RecommendedFixes.jsx";
import ResultsPanel from "../components/ResultsPanel.jsx";
import { useAuth } from "../hooks/useAuth.js";
import { useCases, isCaseUnassigned } from "../hooks/useCases.js";
import {
  CASE_STATUS,
  SEVERITY_STYLES,
  getAllowedTransitions,
} from "../utils/cases.js";
import {
  formatCaseTitle,
  formatDateTime,
  formatRelativeTime,
} from "../utils/formatters.js";
import { ROLES } from "../utils/mockUsers.js";
import {
  ApiError,
  addCaseNote,
  assignThreat,
  listAnalysts,
  listCaseEvents,
} from "../services/api.js";

export default function CaseDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { user } = useAuth();
  const { cases, updateCase, removeCase, refreshCases } = useCases();
  const [caseEvents, setCaseEvents] = useState([]);
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventsError, setEventsError] = useState(null);
  const [noteSaving, setNoteSaving] = useState(false);
  const [noteFeedback, setNoteFeedback] = useState(null);
  const [analysts, setAnalysts] = useState([]);
  const [selectedAnalystId, setSelectedAnalystId] = useState("");
  const [assignFeedback, setAssignFeedback] = useState(null);
  const kase = cases.find((c) => c.id === id);

  useEffect(() => {
    if (user?.role !== ROLES.ADMIN) {
      setAnalysts([]);
      return;
    }
    let cancelled = false;
    (async () => {
      try {
        const rows = await listAnalysts();
        if (!cancelled) setAnalysts(Array.isArray(rows) ? rows : []);
      } catch {
        if (!cancelled) setAnalysts([]);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [user?.role]);

  useEffect(() => {
    if (!kase) return;
    setSelectedAnalystId(
      kase.raw?.assigned_to_user_id != null
        ? String(kase.raw.assigned_to_user_id)
        : "",
    );
    setAssignFeedback(null);
  }, [kase?.id, kase?.raw?.assigned_to_user_id]);

  const [noteDraft, setNoteDraft] = useState("");

  const loadCaseEvents = useCallback(async () => {
    if (!id) return;
    setEventsLoading(true);
    setEventsError(null);
    try {
      const rows = await listCaseEvents(id);
      setCaseEvents(Array.isArray(rows) ? rows : []);
    } catch (e) {
      setEventsError(
        e instanceof ApiError ? e.message : "Failed to load case history.",
      );
      setCaseEvents([]);
    } finally {
      setEventsLoading(false);
    }
  }, [id]);

  useEffect(() => {
    if (!kase) return;
    loadCaseEvents();
  }, [kase, loadCaseEvents]);

  if (!kase) {
    return (
      <div className="card p-8 text-center">
        <div className="mb-2 text-sm font-semibold text-slate-800 dark:text-slate-200">
          Case not found
        </div>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          The case id <code className="font-mono">{id}</code> does not exist in
          your local store.
        </p>
        <Link to="/cases" className="btn-secondary mt-4 inline-flex">
          <ArrowLeft className="h-4 w-4" />
          Back to cases
        </Link>
      </div>
    );
  }

  const allowedNext = getAllowedTransitions(kase.status, user?.role);

  const transitionStatus = async (next) => {
    await updateCase(
      kase.id,
      { status: next },
      {
        actor: user ? { id: user.id, name: user.name, role: user.role } : null,
        type: "STATUS",
        message: `Status changed to ${next}`,
      },
    );
    await loadCaseEvents();
  };

  const assigneeName =
    (kase.raw?.assigned_to_name && String(kase.raw.assigned_to_name).trim()) ||
    kase.assigned_to?.name ||
    "";
  const assigneeEmail =
    (kase.raw?.assigned_to_email &&
      String(kase.raw.assigned_to_email).trim()) ||
    "";
  const uid = user?.id != null ? String(user.id) : "";
  const assignedUid =
    kase.raw?.assigned_to_user_id != null
      ? String(kase.raw.assigned_to_user_id)
      : "";
  const assignedToMe = uid !== "" && assignedUid === uid;
  const unassigned = isCaseUnassigned(kase);

  const assignTo = async (userId) => {
    const tid = userId ? String(userId) : "";
    const target = analysts.find((u) => String(u.id) === tid);
    setAssignFeedback(null);
    try {
      if (!userId) {
        await assignThreat(kase.id, null);
      } else {
        await assignThreat(kase.id, userId);
      }
      await refreshCases();
      if (target) {
        setSelectedAnalystId(String(target.id));
        updateCase(
          kase.id,
          {},
          {
            actor: user
              ? { id: user.id, name: user.name, role: user.role }
              : null,
            type: "ASSIGNED",
            message: `Assigned to ${target.display_name}`,
          },
        );
        setAssignFeedback(`Assigned to ${target.display_name}.`);
      } else if (!userId) {
        setSelectedAnalystId("");
        updateCase(
          kase.id,
          {},
          {
            actor: user
              ? { id: user.id, name: user.name, role: user.role }
              : null,
            type: "UNASSIGNED",
            message: "Unassigned",
          },
        );
        setAssignFeedback("Case unassigned.");
      }
      await loadCaseEvents();
    } catch (e) {
      console.error(e instanceof ApiError ? e.message : e);
      setAssignFeedback(
        e instanceof ApiError ? e.message : "Assignment failed.",
      );
    }
  };

  const unassign = () => assignTo("");

  const applyAdminAssign = async () => {
    if (!selectedAnalystId) return;
    await assignTo(selectedAnalystId);
  };

  const claim = async () => {
    if (!user) return;
    setAssignFeedback(null);
    try {
      await updateCase(
        kase.id,
        { assigned_to: user.email },
        {
          actor: { id: user.id, name: user.name, role: user.role },
          type: "ASSIGNED",
          message: `Claimed by ${user.name}`,
        },
      );
      await refreshCases();
      setAssignFeedback("Case claimed.");
      await loadCaseEvents();
    } catch (e) {
      setAssignFeedback(
        e instanceof ApiError ? e.message : "Could not claim case.",
      );
    }
  };

  const canAddNote =
    Boolean(user) &&
    (user.role === ROLES.ADMIN ||
      (user.role === ROLES.ANALYST && assignedToMe));

  const submitNote = async (e) => {
    e.preventDefault();
    const text = noteDraft.trim();
    if (!text || !canAddNote) return;
    setNoteSaving(true);
    setNoteFeedback(null);
    try {
      await addCaseNote(kase.id, text);
      setNoteDraft("");
      setNoteFeedback({ ok: true, message: "Note saved to case timeline." });
      await loadCaseEvents();
    } catch (err) {
      setNoteFeedback({
        ok: false,
        message: err instanceof ApiError ? err.message : "Could not save note.",
      });
    } finally {
      setNoteSaving(false);
    }
  };

  const exportCase = () => {
    const blob = new Blob([JSON.stringify(kase, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${kase.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4">
        <Link
          to="/cases"
          className="inline-flex w-fit items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-200"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to cases
        </Link>
        <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <CaseStatusBadge status={kase.status} />
              <Badge
                className={
                  SEVERITY_STYLES[kase.severity] ??
                  "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300"
                }
              >
                {kase.severity}
              </Badge>
              <span className="font-mono text-[10px] text-slate-600 dark:text-slate-500">
                {kase.id}
              </span>
            </div>
            <h2 className="mt-2 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              {formatCaseTitle(kase)}
            </h2>
            <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <Clock className="h-3 w-3" />
                Created {formatDateTime(kase.created_at)}
              </span>
              {kase.created_by && (
                <span>
                  by{" "}
                  <span className="text-slate-700 dark:text-slate-300">
                    {kase.created_by.name}
                  </span>
                </span>
              )}
              <span className="inline-flex items-center gap-1.5">
                <History className="h-3 w-3" />
                Updated {formatRelativeTime(kase.updated_at)}
              </span>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button onClick={exportCase} className="btn-secondary">
              <Download className="h-4 w-4" />
              Export JSON
            </button>
            {user?.role === ROLES.ADMIN && (
              <button
                onClick={() => {
                  if (confirm(`Delete case "${formatCaseTitle(kase)}"?`)) {
                    removeCase(kase.id);
                    navigate("/cases");
                  }
                }}
                className="btn-ghost text-rose-300 hover:bg-rose-500/10"
              >
                <Trash2 className="h-4 w-4" />
                Delete
              </button>
            )}
          </div>
        </div>
      </div>

      <Card>
        <CardHeader
          icon={ArrowRightCircle}
          title="Workflow Actions"
          subtitle="Transition this case through its lifecycle"
        />
        {allowedNext.length === 0 ? (
          <p className="text-sm text-slate-600 dark:text-slate-400">
            No further transitions available.
          </p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {allowedNext.map((next) => (
              <button
                key={next}
                onClick={() => transitionStatus(next)}
                className={clsx(
                  "inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors",
                  transitionButtonStyle(next),
                )}
              >
                <ArrowRightCircle className="h-3.5 w-3.5" />
                Mark {next}
              </button>
            ))}
          </div>
        )}
      </Card>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_360px]">
        <div className="space-y-6">
          <Card>
            <CardHeader
              icon={FileText}
              title="Case Summary"
              subtitle="Routing, verdict, scoring, and recommended action"
            />
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Selected Specialist">
                <code className="font-mono text-sm text-slate-900 dark:text-slate-100">
                  {kase.source_model}
                </code>
              </Field>
              <Field label="Routing Confidence">
                <span className="font-mono text-sm text-slate-900 dark:text-slate-100">
                  {(kase.routing_confidence * 100).toFixed(1)}%
                </span>
              </Field>
              <Field label="Attack Type">
                <span className="text-sm text-slate-900 dark:text-slate-100">
                  {kase.attack_type}
                </span>
              </Field>
              <Field label="Risk Score">
                <span className="font-mono text-sm text-slate-900 dark:text-slate-100">
                  {kase.risk_score} / 100
                </span>
              </Field>
            </div>
          </Card>

          <ResultsPanel result={kase.result} showFixes={false} />

          <RecommendedFixes
            result={kase.result}
            actionHint={kase.raw?.recommended_fix || kase.recommended_fix || ""}
          />

          <Card>
            <CardHeader
              icon={History}
              title="Case History"
              subtitle="Server timeline — assignments, status, pipeline, and analyst notes"
            />
            {eventsError && (
              <p className="mb-3 text-xs text-rose-300">{eventsError}</p>
            )}
            {eventsLoading && caseEvents.length === 0 ? (
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Loading timeline…
              </p>
            ) : caseEvents.length === 0 ? (
              <p className="text-sm text-slate-600 dark:text-slate-400">
                No events recorded yet.
              </p>
            ) : (
              <ol className="relative space-y-4 border-l border-slate-200/90 dark:border-white/5 pl-4">
                {caseEvents.map((evt) => (
                  <li key={evt.id} className="relative">
                    <span className="absolute -left-[21px] top-1 grid h-3 w-3 place-items-center rounded-full border border-accent-cyan/30 bg-white dark:bg-base-900">
                      <span className="h-1.5 w-1.5 rounded-full bg-accent-cyan" />
                    </span>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {evt.title}
                      </span>
                      <Badge className="border-slate-200 dark:border-white/10 bg-white/5 text-[10px] font-medium uppercase tracking-wide text-slate-600 dark:text-slate-400">
                        {String(evt.event_type || "")
                          .replace(/_/g, " ")
                          .trim() || "event"}
                      </Badge>
                    </div>
                    {evt.description ? (
                      <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300 whitespace-pre-wrap">
                        {evt.description}
                      </p>
                    ) : null}
                    <div className="mt-1 text-[10px] uppercase tracking-wider text-slate-600 dark:text-slate-500">
                      {[evt.actor_name, evt.actor_email]
                        .filter(Boolean)
                        .join(" · ") || "System"}{" "}
                      · {formatDateTime(evt.created_at)}
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </Card>

          <Card>
            <CardHeader
              icon={MessagesSquare}
              title="Investigation Notes"
              subtitle="Saved to the case timeline (visible in Case History)"
            />
            <form onSubmit={submitNote} className="mb-4 space-y-2">
              <textarea
                value={noteDraft}
                onChange={(e) => {
                  setNoteDraft(e.target.value);
                  if (noteFeedback) setNoteFeedback(null);
                }}
                placeholder="Add an investigation note — what you found, what you did next…"
                rows={3}
                className="input text-sm"
                disabled={!canAddNote || noteSaving}
              />
              {!canAddNote && user?.role === ROLES.ANALYST && (
                <p className="text-xs text-slate-600 dark:text-slate-500">
                  Claim this case or ask an admin to assign it to you to add
                  notes.
                </p>
              )}
              {!user && (
                <p className="text-xs text-slate-600 dark:text-slate-500">
                  Sign in to add notes.
                </p>
              )}
              {noteFeedback && (
                <p
                  className={clsx(
                    "text-xs",
                    noteFeedback.ok ? "text-emerald-300" : "text-rose-300",
                  )}
                >
                  {noteFeedback.message}
                </p>
              )}
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={!noteDraft.trim() || !canAddNote || noteSaving}
                  className="btn-primary"
                >
                  <Send className="h-4 w-4" />
                  {noteSaving ? "Saving…" : "Add Note"}
                </button>
              </div>
            </form>
          </Card>
        </div>

        <div className="space-y-6">
          <Card>
            <CardHeader
              icon={UserCheck}
              title="Assignment"
              subtitle="Who owns this case"
            />
            <div className="mb-3 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
              <span className="font-semibold text-slate-600 dark:text-slate-400">
                Assigned to:{" "}
              </span>
              {unassigned ? (
                <span className="text-slate-600 dark:text-slate-500">
                  Unassigned
                </span>
              ) : (
                <>
                  <span className="text-slate-900 dark:text-slate-100">
                    {assigneeName || "—"}
                  </span>
                  {assigneeEmail ? (
                    <span className="text-slate-600 dark:text-slate-500">
                      {" "}
                      · {assigneeEmail}
                    </span>
                  ) : null}
                </>
              )}
            </div>
            {assignedToMe && user?.role === ROLES.ANALYST && (
              <div className="mb-3">
                <Badge className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                  My case
                </Badge>
              </div>
            )}
            {assignFeedback && (
              <p className="mb-3 text-xs text-emerald-300">{assignFeedback}</p>
            )}

            {!unassigned && (
              <div className="mb-3 flex items-center justify-between rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-3">
                <div className="flex items-center gap-3">
                  <Avatar name={assigneeName || assigneeEmail} />
                  <div>
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {assigneeName || assigneeEmail || "Assignee"}
                    </div>
                    {assigneeEmail &&
                    assigneeName &&
                    assigneeName !== assigneeEmail ? (
                      <div className="text-xs text-slate-600 dark:text-slate-500">
                        {assigneeEmail}
                      </div>
                    ) : null}
                  </div>
                </div>
                {assignedToMe && user?.role === ROLES.ANALYST && (
                  <button
                    type="button"
                    onClick={unassign}
                    className="text-xs text-rose-300 hover:underline"
                  >
                    Unassign
                  </button>
                )}
              </div>
            )}

            {user?.role === ROLES.ANALYST && unassigned && (
              <button
                type="button"
                onClick={claim}
                className="btn-primary w-full justify-center"
              >
                <UserCheck className="h-4 w-4" />
                Claim case
              </button>
            )}

            {user?.role === ROLES.ANALYST && !unassigned && !assignedToMe && (
              <p className="text-xs text-slate-600 dark:text-slate-500">
                This case is assigned to another analyst. You cannot reassign
                it.
              </p>
            )}

            {user?.role === ROLES.ADMIN && (
              <div className="space-y-2 border-t border-slate-200/90 dark:border-white/5 pt-4">
                <label className="label">Assign to analyst</label>
                <select
                  className="input text-sm"
                  value={selectedAnalystId}
                  onChange={(e) => setSelectedAnalystId(e.target.value)}
                >
                  <option value="">— Select analyst —</option>
                  {analysts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.display_name} · {a.email}
                    </option>
                  ))}
                </select>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={applyAdminAssign}
                    className="btn-primary"
                    disabled={!selectedAnalystId}
                  >
                    Assign
                  </button>
                  <button
                    type="button"
                    onClick={unassign}
                    className="btn-secondary"
                    disabled={unassigned}
                  >
                    Unassign
                  </button>
                </div>
              </div>
            )}
          </Card>

          <Card>
            <CardHeader
              icon={ClipboardList}
              title="Metadata"
              subtitle="Snapshot of case fields"
            />
            <dl className="space-y-2 text-xs">
              <Row label="Case ID" mono value={kase.id} />
              <Row label="Verdict">
                <span
                  className={
                    kase.verdict === "MALICIOUS"
                      ? "text-rose-300"
                      : "text-emerald-300"
                  }
                >
                  {kase.verdict}
                </span>
              </Row>
              <Row label="Severity" value={kase.severity} />
              <Row label="Status" value={kase.status} />
              <Row label="Source Model" mono value={kase.source_model} />
              <Row
                label="Routing Confidence"
                mono
                value={`${(kase.routing_confidence * 100).toFixed(1)}%`}
              />
              <Row label="Created" value={formatDateTime(kase.created_at)} />
              <Row label="Updated" value={formatDateTime(kase.updated_at)} />
            </dl>
          </Card>

          <Card>
            <CardHeader
              icon={History}
              title="Audit Trail"
              subtitle="Every action on this case"
            />
            <ol className="relative space-y-3 border-l border-slate-200/90 dark:border-white/5 pl-4">
              {(kase.history || [])
                .slice()
                .reverse()
                .map((evt) => (
                  <li key={evt.id} className="relative">
                    <span className="absolute -left-[21px] top-1 grid h-3 w-3 place-items-center rounded-full border border-accent-cyan/30 bg-white dark:bg-base-900">
                      <span className="h-1.5 w-1.5 rounded-full bg-accent-cyan" />
                    </span>
                    <div className="text-xs text-slate-700 dark:text-slate-300">
                      {evt.message}
                    </div>
                    <div className="mt-0.5 text-[10px] uppercase tracking-wider text-slate-600 dark:text-slate-500">
                      {evt.actor?.name || "system"} ·{" "}
                      {formatRelativeTime(evt.at)}
                    </div>
                  </li>
                ))}
            </ol>
          </Card>

          <Card>
            <CardHeader
              icon={PlusCircle}
              title="Submitted Payload"
              subtitle="Original features"
            />
            <pre className="max-h-72 overflow-auto rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-3 font-mono text-[11px] leading-relaxed text-slate-700 dark:text-slate-300">
              {JSON.stringify(kase.request ?? {}, null, 2)}
            </pre>
          </Card>
        </div>
      </div>
    </div>
  );
}

function Field({ label, children }) {
  return (
    <div className="rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-3">
      <div className="label">{label}</div>
      <div className="mt-0.5">{children}</div>
    </div>
  );
}

function Row({ label, value, mono, children }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <dt className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-600 dark:text-slate-500">
        {label}
      </dt>
      <dd
        className={clsx(
          "truncate text-right text-slate-800 dark:text-slate-200",
          mono && "font-mono text-[11px]",
        )}
      >
        {children ?? value}
      </dd>
    </div>
  );
}

function Avatar({ name }) {
  const initials = (name || "?")
    .split(" ")
    .map((s) => s[0])
    .slice(0, 2)
    .join("")
    .toUpperCase();
  return (
    <div className="grid h-9 w-9 place-items-center rounded-full border border-slate-200 dark:border-white/10 bg-gradient-to-br from-accent-cyan/20 to-accent-blue/20 text-xs font-semibold text-slate-900 dark:text-slate-100">
      {initials}
    </div>
  );
}

function transitionButtonStyle(status) {
  switch (status) {
    case CASE_STATUS.INVESTIGATING:
      return "border-amber-500/40 bg-amber-500/10 text-amber-300 hover:bg-amber-500/15";
    case CASE_STATUS.ESCALATED:
      return "border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/15";
    case CASE_STATUS.RESOLVED:
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/15";
    case CASE_STATUS.CLOSED:
      return "border-slate-500/40 bg-slate-500/10 text-slate-700 dark:text-slate-300 hover:bg-slate-500/15";
    case CASE_STATUS.FALSE_POSITIVE:
      return "border-violet-500/40 bg-violet-500/10 text-violet-300 hover:bg-violet-500/15";
    case CASE_STATUS.NEW:
      return "border-accent-cyan/40 bg-accent-cyan/10 text-accent-cyan hover:bg-accent-cyan/15";
    default:
      return "border-slate-200 dark:border-white/10 bg-white/5 text-slate-800 dark:text-slate-200 hover:bg-white/10";
  }
}
