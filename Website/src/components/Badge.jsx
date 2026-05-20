import clsx from "clsx";

export default function Badge({ children, className, dot, icon: Icon }) {
  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold tracking-wide",
        className,
      )}
    >
      {dot && <span className={clsx("h-1.5 w-1.5 rounded-full", dot)} />}
      {Icon && <Icon className="h-3.5 w-3.5" strokeWidth={2.2} />}
      {children}
    </span>
  );
}
