import clsx from "clsx";

export default function EmptyState({
  icon: Icon,
  title,
  description,
  action,
  className,
}) {
  return (
    <div
      className={clsx(
        "flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-slate-200 dark:border-white/10 bg-white/[0.02] px-6 py-12 text-center",
        className,
      )}
    >
      {Icon && (
        <div className="rounded-full border border-slate-200 dark:border-white/10 bg-white/5 p-3 text-slate-600 dark:text-slate-400">
          <Icon className="h-6 w-6" strokeWidth={1.8} />
        </div>
      )}
      <div>
        <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200">
          {title}
        </h3>
        {description && (
          <p className="mt-1 max-w-md text-xs text-slate-600 dark:text-slate-400">
            {description}
          </p>
        )}
      </div>
      {action}
    </div>
  );
}
