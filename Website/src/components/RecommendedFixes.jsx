import clsx from "clsx";
import {
  AlertOctagon,
  ArrowRight,
  BookText,
  CheckCircle2,
  FileEdit,
  Flame,
  Shield,
  ShieldCheck,
  Siren,
  Target,
  Users,
  Wrench,
} from "lucide-react";
import Badge from "./Badge.jsx";
import Card, { CardHeader } from "./Card.jsx";
import {
  PRIORITY_STYLES,
  generateRecommendedFixes,
} from "../utils/recommendations.js";

const CATEGORY_ICONS = {
  containment: Shield,
  escalation: Siren,
  investigation: Target,
  monitoring: CheckCircle2,
  hardening: Flame,
  communication: Users,
  documentation: BookText,
};

export default function RecommendedFixes({ result, onCreateCase, actionHint }) {
  if (!result) return null;
  const fixes = generateRecommendedFixes(result);

  return (
    <Card>
      <CardHeader
        icon={Wrench}
        title="Recommended Fixes"
        subtitle="Prioritised remediation steps derived from verdict, attack, and intel"
        action={
          onCreateCase && (
            <button
              type="button"
              onClick={onCreateCase}
              className="btn-primary"
            >
              <FileEdit className="h-4 w-4" />
              Create Case
            </button>
          )
        }
      />
      {fixes.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">
          No remediation suggestions.
        </p>
      ) : (
        <ul className="space-y-2.5">
          {fixes.map((fix) => (
            <FixItem key={fix.id} fix={fix} />
          ))}
        </ul>
      )}
      {actionHint && (
        <div className="mt-4 flex items-center gap-2 rounded-md border border-accent-cyan/20 bg-accent-cyan/5 px-3 py-2 text-xs text-accent-cyan">
          <ArrowRight className="h-3.5 w-3.5" />
          {actionHint}
        </div>
      )}
    </Card>
  );
}

function FixItem({ fix }) {
  const style = PRIORITY_STYLES[fix.priority] || PRIORITY_STYLES.info;
  const Icon = CATEGORY_ICONS[fix.category] || ShieldCheck;

  return (
    <li
      className={clsx(
        "relative flex items-start gap-3 overflow-hidden rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-3.5 transition-colors hover:border-slate-300 dark:hover:border-white/10",
        "before:absolute before:left-0 before:top-0 before:h-full before:w-[3px]",
        style.accent,
      )}
    >
      <div className="ml-1 mt-0.5 rounded-md border border-slate-200 dark:border-white/10 bg-white/5 p-2 text-slate-700 dark:text-slate-300">
        <Icon className="h-4 w-4" strokeWidth={2.2} />
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex items-center justify-between gap-3">
          <div className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
            {fix.title}
          </div>
          <Badge className={style.badge}>
            <span className={clsx("h-1.5 w-1.5 rounded-full", style.dot)} />
            {style.label}
          </Badge>
        </div>
        <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
          {fix.detail}
        </p>
        <div className="mt-2 flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-600 dark:text-slate-500">
          <AlertOctagon className="h-3 w-3" />
          {fix.category}
        </div>
      </div>
    </li>
  );
}
