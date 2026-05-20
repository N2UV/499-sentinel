import { AlertCircle, ArrowRight, Lock, Mail, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import Spinner from "../components/Spinner.jsx";
import ThemeToggleButton from "../components/ThemeToggleButton.jsx";
import { useTheme } from "../context/ThemeContext.jsx";
import { useAuth } from "../hooks/useAuth.js";
import { homeForRole } from "../utils/mockUsers.js";

export default function Login() {
  const { user, login, loading } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState("ammar.fb23@gmail.com");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(null);

  if (user) {
    const target = location.state?.from?.pathname || homeForRole(user.role);
    return <Navigate to={target} replace />;
  }

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    try {
      const signedIn = await login(email, password);
      const target =
        location.state?.from?.pathname || homeForRole(signedIn.role);
      navigate(target, { replace: true });
    } catch (err) {
      if (err?.code === "NETWORK" || err?.code === "TIMEOUT") {
        setError(err?.message || "Sign-in failed.");
      } else {
        setError("Invalid email or password");
      }
    }
  };

  return (
    <div className="relative grid min-h-screen lg:grid-cols-[1.05fr_1fr]">
      <div className="absolute right-4 top-4 z-20 lg:right-6 lg:top-6">
        <ThemeToggleButton theme={theme} onToggle={toggleTheme} />
      </div>
      <div className="absolute inset-0 -z-10 bg-grid opacity-40" />
      <div className="absolute inset-x-0 top-0 -z-10 h-[600px] bg-radial-fade" />

      <aside className="hidden flex-col justify-between border-r border-slate-200/90 dark:border-white/5 bg-white/90 dark:bg-base-900/70 px-12 py-10 backdrop-blur-sm lg:flex">
        <div className="flex items-center gap-3">
          <div className="grid h-10 w-10 place-items-center rounded-lg bg-gradient-to-br from-accent-cyan to-accent-blue text-base-950 shadow-[0_4px_20px_-4px_rgba(34,211,238,0.6)]">
            <ShieldCheck className="h-5 w-5" strokeWidth={2.4} />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              Sentinel Threat Intelligence
            </div>
            <div className="text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-600 dark:text-slate-500">
              Platform Console
            </div>
          </div>
        </div>

        <div>
          <h2 className="text-balance text-3xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Sign in to the Sentinel{" "}
            <span className="bg-gradient-to-r from-accent-cyan via-accent-blue to-accent-violet bg-clip-text text-transparent">
              SOC Console
            </span>
          </h2>
          <p className="mt-4 max-w-md text-sm leading-relaxed text-slate-600 dark:text-slate-400">
            Route threats to specialist models, review risk-scored verdicts with
            OTX enrichment, and drive cases through a full SOC workflow — from
            detection to recommended fixes and closure.
          </p>
          <ul className="mt-8 space-y-3 text-sm text-slate-700 dark:text-slate-300">
            {[
              "Role-based dashboards for Admins and Analysts",
              "Case management with status transitions and audit history",
              "Recommended fixes prioritised from verdict, attack, and intel",
              "Routing visibility on every decision",
            ].map((line) => (
              <li key={line} className="flex items-start gap-2">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-cyan-700 dark:text-accent-cyan" />
                {line}
              </li>
            ))}
          </ul>
        </div>

        <div className="text-[11px] font-semibold uppercase tracking-[0.2em] text-slate-600 dark:text-slate-500">
          Classified · Internal · SOC
        </div>
      </aside>

      <section className="flex items-center justify-center px-6 py-10 lg:px-12">
        <div className="w-full max-w-md">
          <div className="mb-8 flex items-center gap-2.5 lg:hidden">
            <div className="grid h-9 w-9 place-items-center rounded-lg bg-gradient-to-br from-accent-cyan to-accent-blue text-base-950">
              <ShieldCheck className="h-5 w-5" strokeWidth={2.4} />
            </div>
            <div className="text-sm font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              Sentinel Threat Intelligence
            </div>
          </div>

          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              Welcome back
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Sign in with your Sentinel account email and password.
            </p>
          </div>

          {location.state?.sessionExpired ? (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-sm text-amber-950 dark:text-amber-100">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>
                Your session expired or was invalidated. Please sign in again.
              </span>
            </div>
          ) : null}

          <form onSubmit={handleSubmit} className="mt-8 space-y-4">
            <div>
              <label className="label">Work email</label>
              <div className="relative">
                <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-600 dark:text-slate-500" />
                <input
                  type="email"
                  autoComplete="email"
                  className="input pl-9"
                  placeholder="name@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
            </div>

            <div>
              <label className="label">Password</label>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-600 dark:text-slate-500" />
                <input
                  type="password"
                  autoComplete="current-password"
                  className="input pl-9"
                  placeholder="••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>
            </div>

            {error && (
              <div className="flex items-start gap-2 rounded-md border border-rose-500/30 bg-rose-500/5 p-2.5 text-xs text-rose-800 dark:text-rose-300">
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="btn-primary w-full justify-center py-2.5"
            >
              {loading ? (
                <>
                  <Spinner
                    size="sm"
                    className="border-base-950/60 border-t-base-950"
                  />
                  Signing in…
                </>
              ) : (
                <>
                  Continue
                  <ArrowRight className="h-4 w-4" />
                </>
              )}
            </button>
          </form>

          <p className="mt-8 text-center text-[11px] text-slate-600 dark:text-slate-500">
            By continuing you agree to the Sentinel acceptable-use policy. All
            activity is logged.
          </p>
        </div>
      </section>
    </div>
  );
}
