import clsx from "clsx";
import { formatPercent } from "../utils/formatters.js";

export default function ProgressBar({
  value,
  label,
  showValue = true,
  fillClass = "bg-gradient-to-r from-accent-cyan to-accent-blue",
  trackClass = "bg-white/5",
  size = "md",
}) {
  const v = Math.max(0, Math.min(1, Number(value) || 0));
  const height = size === "sm" ? "h-1.5" : size === "lg" ? "h-3" : "h-2";

  return (
    <div>
      {(label || showValue) && (
        <div className="mb-1.5 flex items-center justify-between text-xs">
          {label && (
            <span className="font-medium text-slate-700 dark:text-slate-300">
              {label}
            </span>
          )}
          {showValue && (
            <span className="font-mono text-slate-600 dark:text-slate-400">
              {formatPercent(v, 1)}
            </span>
          )}
        </div>
      )}
      <div
        className={clsx(
          "w-full overflow-hidden rounded-full",
          trackClass,
          height,
        )}
      >
        <div
          className={clsx(
            "h-full rounded-full transition-all duration-500",
            fillClass,
          )}
          style={{ width: `${v * 100}%` }}
        />
      </div>
    </div>
  );
}
