import { Moon, Sun } from "lucide-react";

export default function ThemeToggleButton({ theme, onToggle, className = "" }) {
  const isDark = theme === "dark";
  return (
    <button
      type="button"
      onClick={onToggle}
      className={`btn-ghost rounded-lg border border-slate-200/90 px-2.5 py-1.5 text-xs dark:border-white/10 ${className}`.trim()}
      title={isDark ? "Switch to light mode" : "Switch to dark mode"}
      aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
    >
      {isDark ? (
        <>
          <Sun className="h-4 w-4" strokeWidth={2.2} aria-hidden />
          <span className="hidden sm:inline">Light</span>
        </>
      ) : (
        <>
          <Moon className="h-4 w-4" strokeWidth={2.2} aria-hidden />
          <span className="hidden sm:inline">Dark</span>
        </>
      )}
    </button>
  );
}
