import {
  Activity,
  Brain,
  CheckCircle2,
  Globe2,
  RefreshCw,
  Route,
  Server,
  XCircle,
} from "lucide-react";
import clsx from "clsx";
import { useCallback, useEffect, useState } from "react";
import Card, { CardHeader } from "../components/Card.jsx";
import Spinner from "../components/Spinner.jsx";
import { SkeletonText } from "../components/Skeleton.jsx";
import Badge from "../components/Badge.jsx";
import { ApiError, config, getSystemHealth } from "../services/api.js";

export default function SystemStatus() {
  const [loading, setLoading] = useState(true);
  const [health, setHealth] = useState(null);
  const [error, setError] = useState(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await getSystemHealth();
      setHealth(data);
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(e?.message || "Error"));
      setHealth(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  return (
    <div className="space-y-6">
      <div className="flex items-end justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            System Status
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Backend health reported by <code>GET /health</code>.
          </p>
        </div>
        <button onClick={refresh} className="btn-secondary" disabled={loading}>
          {loading ? <Spinner size="sm" /> : <RefreshCw className="h-4 w-4" />}
          Refresh
        </button>
      </div>

      <div className="grid gap-4 sm:grid-cols-3">
        <EnvCard
          label="API Mode"
          value={(health?.mode || "live").toUpperCase()}
          tone="emerald"
        />
        <EnvCard label="API URL" value={config.apiUrl || "— not set —"} mono />
        <EnvCard label="Request Timeout" value={`${config.timeout} ms`} mono />
      </div>

      {error && (
        <Card className="border-rose-500/30">
          <div className="flex items-start gap-3">
            <XCircle className="mt-0.5 h-5 w-5 text-rose-300" />
            <div>
              <div className="text-sm font-semibold text-rose-200">
                Health check failed
              </div>
              <p className="mt-0.5 text-xs text-rose-300/90">{error.message}</p>
            </div>
          </div>
        </Card>
      )}

      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader
            title="ML Pipeline"
            subtitle="Router + specialist models"
            icon={Brain}
          />
          {loading ? (
            <SkeletonText lines={2} />
          ) : (
            <div className="space-y-2 text-sm">
              <Row label="Status">
                <StatusBadge status={health?.model_loaded ? "ok" : "error"} />
              </Row>
              <Row label="Version">
                <code className="font-mono text-xs text-slate-700 dark:text-slate-300">
                  {health?.version ?? "—"}
                </code>
              </Row>
              {health?.model_error ? (
                <p className="text-xs text-rose-300">{health.model_error}</p>
              ) : null}
            </div>
          )}
        </Card>

        <Card>
          <CardHeader
            title="Threat Intelligence"
            subtitle="OTX (AlienVault)"
            icon={Globe2}
          />
          {loading ? (
            <SkeletonText lines={2} />
          ) : (
            <div className="space-y-2 text-sm">
              <Row label="Status">
                <StatusBadge status={health?.otx?.status} />
              </Row>
              <Row label="Configured">
                <code className="font-mono text-xs text-slate-700 dark:text-slate-300">
                  {String(Boolean(health?.otx?.configured))}
                </code>
              </Row>
            </div>
          )}
        </Card>

        <Card>
          <CardHeader
            title="Database"
            subtitle="Persistence backend"
            icon={Route}
          />
          {loading ? (
            <SkeletonText lines={2} />
          ) : (
            <div className="space-y-2 text-sm">
              <Row label="Status">
                <StatusBadge status={health?.supabase?.status} />
              </Row>
              <Row label="Backend">
                <code className="font-mono text-xs text-slate-700 dark:text-slate-300">
                  {health?.supabase?.backend ?? "—"}
                </code>
              </Row>
              {health?.supabase?.error ? (
                <p className="text-xs text-rose-300">{health.supabase.error}</p>
              ) : null}
            </div>
          )}
        </Card>
      </div>

      {health?.uptime_s != null && (
        <Card>
          <CardHeader
            title="Uptime"
            subtitle="Time since last restart"
            icon={Server}
          />
          <div className="flex items-center gap-3">
            <Activity className="h-5 w-5 text-accent-cyan" />
            <div className="font-mono text-xl tabular-nums text-slate-900 dark:text-slate-100">
              {formatUptime(health.uptime_s)}
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}

function EnvCard({ label, value, tone = "cyan", mono = false }) {
  const tones = {
    cyan: "text-accent-cyan",
    emerald: "text-emerald-300",
    amber: "text-amber-300",
  };
  return (
    <div className="card p-4">
      <div className="text-[11px] font-semibold uppercase tracking-[0.18em] text-slate-600 dark:text-slate-500">
        {label}
      </div>
      <div
        className={clsx(
          "mt-1 truncate text-base font-semibold",
          tones[tone] ?? "text-slate-900 dark:text-slate-100",
          mono && "font-mono text-sm",
        )}
        title={String(value)}
      >
        {value}
      </div>
    </div>
  );
}

function StatusBadge({ status }) {
  const ok = status === "healthy" || status === "ok";
  const degraded = status === "degraded";
  return (
    <Badge
      className={
        ok
          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
          : degraded
            ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
            : "border-rose-500/30 bg-rose-500/10 text-rose-300"
      }
      icon={ok ? CheckCircle2 : XCircle}
    >
      {(status ?? "unknown").toUpperCase()}
    </Badge>
  );
}

function Row({ label, children }) {
  return (
    <div className="flex items-center justify-between">
      <span className="text-xs uppercase tracking-wider text-slate-600 dark:text-slate-500">
        {label}
      </span>
      {children}
    </div>
  );
}

function formatUptime(s) {
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  return `${d}d ${h}h ${m}m ${sec}s`;
}
