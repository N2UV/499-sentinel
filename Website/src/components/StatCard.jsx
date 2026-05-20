import clsx from "clsx";

export default function StatCard({
  label,
  value,
  hint,
  icon: Icon,
  accent = "cyan",
  trend,
}) {
  const accents = {
    cyan: "text-accent-cyan bg-accent-cyan/10 border-accent-cyan/20",
    emerald: "text-emerald-300 bg-emerald-500/10 border-emerald-500/20",
    rose: "text-rose-300 bg-rose-500/10 border-rose-500/20",
    amber: "text-amber-300 bg-amber-500/10 border-amber-500/20",
    violet: "text-violet-300 bg-violet-500/10 border-violet-500/20",
  };

  return (
    <div className="card card-hover p-5">
      <div className="flex items-start justify-between">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-[0.18em] text-slate-600 dark:text-slate-400">
            {label}
          </div>
          <div className="mt-2 font-mono text-3xl font-semibold tabular-nums tracking-tight text-slate-900 dark:text-slate-100">
            {value}
          </div>
          {hint && (
            <div className="mt-1 text-xs text-slate-600 dark:text-slate-500">
              {hint}
            </div>
          )}
        </div>
        {Icon && (
          <div
            className={clsx(
              "rounded-lg border p-2",
              accents[accent] ?? accents.cyan,
            )}
          >
            <Icon className="h-4 w-4" strokeWidth={2.2} />
          </div>
        )}
      </div>
      {trend && (
        <div className="mt-3 text-xs text-slate-600 dark:text-slate-400">
          {trend}
        </div>
      )}
    </div>
  );
}
