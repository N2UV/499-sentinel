import clsx from "clsx";
import {
  Activity,
  Briefcase,
  LayoutDashboard,
  Radar,
  ScanSearch,
  ScrollText,
  Settings,
  Shield,
  ShieldCheck,
  Users,
} from "lucide-react";
import { NavLink } from "react-router-dom";
import { useAuth } from "../hooks/useAuth.js";
import { config } from "../services/api.js";
import { ROLES, homeForRole, roleLabel } from "../utils/mockUsers.js";

const COMMON_NAV = [
  { to: "/analyze", label: "Analyze", icon: ScanSearch },
  { to: "/cases", label: "Cases", icon: Briefcase },
  { to: "/reports", label: "Reports", icon: ScrollText },
  { to: "/status", label: "System Status", icon: Activity },
];

const ADMIN_NAV = [
  { to: "/admin/users", label: "Manage Users", icon: Users },
  { to: "/admin/audit", label: "Audit Logs", icon: Shield },
  { to: "/admin/settings", label: "Settings", icon: Settings },
];

export default function Sidebar() {
  const { user } = useAuth();
  const home = homeForRole(user?.role);

  return (
    <aside className="hidden w-64 shrink-0 border-r border-slate-200/90 bg-white/90 backdrop-blur-sm dark:border-white/5 dark:bg-base-900/70 lg:flex lg:flex-col">
      <div className="flex h-16 items-center gap-2.5 border-b border-slate-200/90 px-5 dark:border-white/5">
        <div className="relative grid h-9 w-9 place-items-center rounded-lg bg-gradient-to-br from-accent-cyan to-accent-blue text-base-950 shadow-[0_4px_20px_-4px_rgba(34,211,238,0.6)]">
          <ShieldCheck className="h-5 w-5" strokeWidth={2.4} />
        </div>
        <div className="leading-tight">
          <div className="text-sm font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Sentinel
          </div>
          <div className="text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-600 dark:text-slate-500">
            Threat Intelligence
          </div>
        </div>
      </div>

      <nav className="flex-1 space-y-6 overflow-y-auto p-3">
        <Section label="Workspace">
          <SidebarLink to={home} label="Dashboard" icon={LayoutDashboard} end />
          {COMMON_NAV.map((item) => (
            <SidebarLink key={item.to} {...item} />
          ))}
        </Section>

        {user?.role === ROLES.ADMIN && (
          <Section label="Administration">
            {ADMIN_NAV.map((item) => (
              <SidebarLink key={item.to} {...item} />
            ))}
          </Section>
        )}
      </nav>

      <div className="border-t border-slate-200/90 p-3 space-y-3 dark:border-white/5">
        {user && (
          <div className="flex items-center gap-2.5 rounded-lg border border-slate-200/90 bg-slate-100 p-2.5 dark:border-white/5 dark:bg-base-850/60">
            <div className="grid h-8 w-8 place-items-center rounded-full border border-slate-200 bg-gradient-to-br from-accent-cyan/20 to-accent-blue/20 text-[11px] font-semibold text-slate-800 dark:border-white/10 dark:text-slate-100">
              {user.initials ?? user.name?.[0] ?? "?"}
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                {user.name}
              </div>
              <div className="truncate text-[10px] uppercase tracking-wider text-slate-600 dark:text-slate-500">
                {roleLabel(user.role)}
              </div>
            </div>
          </div>
        )}

        <div className="rounded-lg border border-slate-200/90 bg-slate-100 p-3 dark:border-white/5 dark:bg-base-850/60">
          <div className="mb-2 flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.18em] text-slate-600 dark:text-slate-400">
            <Radar className="h-3 w-3 text-accent-cyan" /> API Endpoint
          </div>
          <div className="flex items-center justify-between">
            <span className="text-xs text-slate-700 dark:text-slate-300">
              Backend
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-600/25 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-emerald-800 dark:border-emerald-500/30 dark:text-emerald-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulseSoft" />
              LIVE
            </span>
          </div>
          {config.apiUrl && (
            <div
              className="mt-2 truncate font-mono text-[10px] text-slate-600 dark:text-slate-500"
              title={config.apiUrl}
            >
              {config.apiUrl}
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}

function Section({ label, children }) {
  return (
    <div>
      <div className="px-3 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-600 dark:text-slate-500">
        {label}
      </div>
      <div className="space-y-1">{children}</div>
    </div>
  );
}

function SidebarLink({ to, label, icon: Icon, end }) {
  return (
    <NavLink
      to={to}
      end={end}
      className={({ isActive }) =>
        clsx(
          "group flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
          isActive
            ? "bg-gradient-to-r from-accent-cyan/15 to-transparent text-slate-900 ring-1 ring-inset ring-accent-cyan/25 dark:from-accent-cyan/10 dark:text-slate-100 dark:ring-accent-cyan/20"
            : "text-slate-600 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/5 dark:hover:text-slate-200",
        )
      }
    >
      {({ isActive }) => (
        <>
          <Icon
            className={clsx(
              "h-4 w-4",
              isActive
                ? "text-accent-cyan"
                : "text-slate-600 dark:text-slate-500 group-hover:text-slate-700 dark:group-hover:text-slate-300",
            )}
            strokeWidth={2.2}
          />
          <span>{label}</span>
        </>
      )}
    </NavLink>
  );
}
