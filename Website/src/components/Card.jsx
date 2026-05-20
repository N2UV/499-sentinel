import clsx from "clsx";

export default function Card({
  children,
  className,
  as: As = "div",
  hover = false,
}) {
  return (
    <As className={clsx("card p-5", hover && "card-hover", className)}>
      {children}
    </As>
  );
}

export function CardHeader({ title, subtitle, icon: Icon, action, className }) {
  return (
    <div
      className={clsx("mb-4 flex items-start justify-between gap-3", className)}
    >
      <div className="flex items-start gap-3">
        {Icon && (
          <div className="rounded-lg border border-slate-200 bg-slate-100/80 p-2 text-cyan-700 dark:border-white/10 dark:bg-white/5 dark:text-accent-cyan">
            <Icon className="h-4 w-4" strokeWidth={2.2} />
          </div>
        )}
        <div>
          <h3 className="text-sm font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {title}
          </h3>
          {subtitle && (
            <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
              {subtitle}
            </p>
          )}
        </div>
      </div>
      {action}
    </div>
  );
}
