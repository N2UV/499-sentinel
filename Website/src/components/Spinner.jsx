import clsx from "clsx";

export default function Spinner({ size = "md", className }) {
  const s = size === "sm" ? "h-4 w-4" : size === "lg" ? "h-8 w-8" : "h-5 w-5";
  return (
    <span
      role="status"
      aria-label="Loading"
      className={clsx(
        "inline-block animate-spin rounded-full border-2 border-slate-200 dark:border-white/10 border-t-accent-cyan",
        s,
        className,
      )}
    />
  );
}
