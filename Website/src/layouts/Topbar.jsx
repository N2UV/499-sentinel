import clsx from "clsx";
import {
  Activity,
  ChevronDown,
  IdCard,
  LogOut,
  Menu,
  ScanSearch,
  Settings,
  ShieldCheck,
  User as UserIcon,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import ThemeToggleButton from "../components/ThemeToggleButton.jsx";
import { useTheme } from "../context/ThemeContext.jsx";
import { useAuth } from "../hooks/useAuth.js";
import { config } from "../services/api.js";
import { ROLES, homeForRole, roleLabel } from "../utils/mockUsers.js";

export default function Topbar() {
  const { pathname } = useLocation();
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const title = titleFor(pathname);
  const [mobileOpen, setMobileOpen] = useState(false);

  const navItems = [
    { to: homeForRole(user?.role), label: "Dashboard", end: true },
    { to: "/analyze", label: "Analyze" },
    { to: "/cases", label: "Cases" },
    { to: "/account", label: "Account" },
    { to: "/reports", label: "Reports" },
    { to: "/status", label: "Status" },
  ];

  const handleLogout = () => {
    logout();
    navigate("/login", { replace: true });
  };

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-slate-200/90 bg-white/90 px-4 backdrop-blur-md dark:border-white/5 dark:bg-base-900/80 lg:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          className="rounded-md p-2 text-slate-600 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/5 dark:hover:text-slate-200 lg:hidden"
          onClick={() => setMobileOpen((v) => !v)}
          aria-label="Toggle navigation"
        >
          <Menu className="h-5 w-5" />
        </button>
        <div className="flex items-center gap-2">
          <div className="grid h-8 w-8 place-items-center rounded-md bg-gradient-to-br from-accent-cyan to-accent-blue text-base-950 lg:hidden">
            <ShieldCheck className="h-4 w-4" strokeWidth={2.4} />
          </div>
          <div>
            <div className="text-[10px] font-semibold uppercase tracking-[0.22em] text-slate-600 dark:text-slate-500">
              Sentinel Threat Intelligence
            </div>
            <h1 className="text-sm font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              {title}
            </h1>
          </div>
        </div>
      </div>

      <div className="flex items-center gap-2">
        <ThemeToggleButton theme={theme} onToggle={toggleTheme} />
        <StatusPill />
        <Link to="/analyze" className="btn-primary hidden sm:inline-flex">
          <ScanSearch className="h-4 w-4" strokeWidth={2.2} />
          New Analysis
        </Link>
        <UserMenu user={user} onLogout={handleLogout} />
      </div>

      {mobileOpen && (
        <div className="absolute inset-x-0 top-16 border-b border-slate-200/90 bg-white/98 backdrop-blur-md dark:border-white/5 dark:bg-base-900/95 lg:hidden">
          <nav className="flex flex-col p-2">
            {navItems.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  clsx(
                    "rounded-md px-3 py-2 text-sm",
                    isActive
                      ? "bg-slate-200/80 text-slate-900 dark:bg-white/5 dark:text-slate-100"
                      : "text-slate-600 hover:bg-slate-200/60 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/5 dark:hover:text-slate-200",
                  )
                }
              >
                {item.label}
              </NavLink>
            ))}
            {user?.role === ROLES.ADMIN && (
              <>
                <div className="mt-2 px-3 py-1 text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-600 dark:text-slate-500">
                  Admin
                </div>
                {[
                  { to: "/admin/users", label: "Manage Users" },
                  { to: "/admin/audit", label: "Audit Logs" },
                  { to: "/admin/settings", label: "Settings" },
                ].map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={() => setMobileOpen(false)}
                    className={({ isActive }) =>
                      clsx(
                        "rounded-md px-3 py-2 text-sm",
                        isActive
                          ? "bg-slate-200/80 text-slate-900 dark:bg-white/5 dark:text-slate-100"
                          : "text-slate-600 hover:bg-slate-200/60 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/5 dark:hover:text-slate-200",
                      )
                    }
                  >
                    {item.label}
                  </NavLink>
                ))}
              </>
            )}
          </nav>
        </div>
      )}
    </header>
  );
}

function StatusPill() {
  return (
    <span
      className="hidden items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium sm:inline-flex border-emerald-600/25 bg-emerald-500/10 text-emerald-800 dark:border-emerald-500/30 dark:text-emerald-300"
      title={config.apiUrl}
    >
      <Activity className="h-3.5 w-3.5 animate-pulseSoft" strokeWidth={2.4} />
      Live API
    </span>
  );
}

function UserMenu({ user, onLogout }) {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);

  useEffect(() => {
    const handle = (e) => {
      if (!ref.current?.contains(e.target)) setOpen(false);
    };
    const esc = (e) => e.key === "Escape" && setOpen(false);
    window.addEventListener("mousedown", handle);
    window.addEventListener("keydown", esc);
    return () => {
      window.removeEventListener("mousedown", handle);
      window.removeEventListener("keydown", esc);
    };
  }, []);

  if (!user) return null;

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex items-center gap-2 rounded-lg border border-slate-200/90 bg-slate-100 px-2 py-1.5 transition-colors hover:border-slate-300 dark:border-white/5 dark:bg-base-850/60 dark:hover:border-white/10"
      >
        <div className="grid h-7 w-7 place-items-center rounded-full border border-slate-200 bg-gradient-to-br from-accent-cyan/20 to-accent-blue/20 text-[11px] font-semibold text-slate-800 dark:border-white/10 dark:text-slate-100">
          {user.initials ?? user.name?.[0]}
        </div>
        <div className="hidden text-left sm:block">
          <div className="text-xs font-semibold leading-tight text-slate-900 dark:text-slate-100">
            {user.name}
          </div>
          <div className="text-[10px] uppercase leading-tight tracking-wider text-slate-600 dark:text-slate-500">
            {roleLabel(user.role)}
          </div>
        </div>
        <ChevronDown className="h-3.5 w-3.5 text-slate-600 dark:text-slate-500" />
      </button>

      {open && (
        <div className="absolute right-0 top-[calc(100%+8px)] w-64 overflow-hidden rounded-lg border border-slate-200/90 bg-white/98 shadow-xl backdrop-blur-md dark:border-white/10 dark:bg-base-900/95">
          <div className="border-b border-slate-200/90 p-3 dark:border-white/5">
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {user.name}
            </div>
            <div className="mt-0.5 truncate text-xs text-slate-600 dark:text-slate-400">
              {user.email}
            </div>
            <div className="mt-2 inline-flex items-center gap-1.5 rounded-full border border-accent-cyan/35 bg-accent-cyan/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-cyan-700 dark:border-accent-cyan/30 dark:text-accent-cyan">
              {roleLabel(user.role)}
            </div>
          </div>
          <div className="p-1">
            <Link
              to="/account"
              onClick={() => setOpen(false)}
              className="flex items-center gap-2.5 rounded-md px-3 py-2 text-sm text-slate-700 hover:bg-slate-200/70 dark:text-slate-300 dark:hover:bg-white/5"
            >
              <IdCard className="h-4 w-4 text-slate-600 dark:text-slate-500" />
              Account
            </Link>
            <Link
              to={homeForRole(user.role)}
              onClick={() => setOpen(false)}
              className="flex items-center gap-2.5 rounded-md px-3 py-2 text-sm text-slate-700 hover:bg-slate-200/70 dark:text-slate-300 dark:hover:bg-white/5"
            >
              <UserIcon className="h-4 w-4 text-slate-600 dark:text-slate-500" />
              My Dashboard
            </Link>
            {user.role === ROLES.ADMIN && (
              <Link
                to="/admin/settings"
                onClick={() => setOpen(false)}
                className="flex items-center gap-2.5 rounded-md px-3 py-2 text-sm text-slate-700 hover:bg-slate-200/70 dark:text-slate-300 dark:hover:bg-white/5"
              >
                <Settings className="h-4 w-4 text-slate-600 dark:text-slate-500" />
                Settings
              </Link>
            )}
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onLogout();
              }}
              className="flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm text-rose-700 hover:bg-rose-500/10 dark:text-rose-300"
            >
              <LogOut className="h-4 w-4" />
              Sign out
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function titleFor(pathname) {
  if (pathname.startsWith("/account")) return "Account";
  if (pathname.startsWith("/admin/audit")) return "Audit Logs";
  if (pathname.startsWith("/admin/settings")) return "Settings & Integrations";
  if (pathname.startsWith("/admin")) return "Admin Dashboard";
  if (pathname.startsWith("/analyst")) return "Analyst Dashboard";
  if (pathname.startsWith("/analyze")) return "Threat Intake & Analysis";
  if (pathname.startsWith("/cases/")) return "Case Detail";
  if (pathname.startsWith("/cases")) return "Cases";
  if (pathname.startsWith("/reports")) return "Reports";
  if (pathname.startsWith("/status")) return "System Status";
  return "Overview";
}
