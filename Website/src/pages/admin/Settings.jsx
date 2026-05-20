import clsx from "clsx";
import {
  Bell,
  CheckCircle2,
  Copy,
  Database,
  Globe2,
  Key,
  Network,
  RefreshCw,
  Save,
  Settings as SettingsIcon,
  ShieldCheck,
  Slack,
  Webhook,
} from "lucide-react";
import { useState } from "react";
import Badge from "../../components/Badge.jsx";
import Card, { CardHeader } from "../../components/Card.jsx";
import { config } from "../../services/api.js";

export default function Settings() {
  const [saved, setSaved] = useState(false);

  const save = (e) => {
    e.preventDefault();
    setSaved(true);
    setTimeout(() => setSaved(false), 1800);
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Settings & Integrations
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Configure Sentinel backend, enrichment, notifications, and access
          policy.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            icon={Network}
            title="Backend API"
            subtitle="Reads from VITE_API_URL at build time"
          />
          <div className="space-y-3 text-sm">
            <KV label="Mode">
              <Badge className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                LIVE
              </Badge>
            </KV>
            <KV label="API URL" mono value={config.apiUrl || "— not set —"} />
            <KV label="Timeout" mono value={`${config.timeout} ms`} />
          </div>
          <div className="mt-4 rounded-md border border-accent-cyan/20 bg-accent-cyan/5 p-3 text-xs text-accent-cyan">
            To change these, edit your <code>.env</code> file and redeploy.
          </div>
        </Card>

        <Card>
          <CardHeader
            icon={Globe2}
            title="Threat Intelligence"
            subtitle="OTX (AlienVault) enrichment"
          />
          <form onSubmit={save} className="space-y-3 text-sm">
            <div>
              <label className="label">OTX API Key</label>
              <div className="flex gap-2">
                <input
                  className="input font-mono text-xs"
                  defaultValue="otx_********************"
                  type="password"
                />
                <button
                  type="button"
                  className="btn-secondary shrink-0"
                  onClick={() => navigator.clipboard?.writeText("otx_demo_key")}
                >
                  <Copy className="h-4 w-4" />
                </button>
              </div>
            </div>
            <Toggle
              label="Enable enrichment on every analysis"
              defaultChecked
            />
            <Toggle label="Cache enrichment results for 24h" defaultChecked />
            <div className="flex justify-end">
              <button type="submit" className="btn-primary">
                {saved ? (
                  <>
                    <CheckCircle2 className="h-4 w-4" />
                    Saved
                  </>
                ) : (
                  <>
                    <Save className="h-4 w-4" />
                    Save changes
                  </>
                )}
              </button>
            </div>
          </form>
        </Card>

        <Card>
          <CardHeader
            icon={Bell}
            title="Notifications"
            subtitle="Alerting and escalation paths"
          />
          <div className="space-y-3 text-sm">
            <IntegrationRow
              icon={Slack}
              name="Slack"
              description="#soc-alerts channel"
              connected
            />
            <IntegrationRow
              icon={Webhook}
              name="Webhook"
              description="POST case events to external SIEM"
              connected
            />
            <IntegrationRow
              icon={Bell}
              name="PagerDuty"
              description="On-call escalation for Critical severity"
              connected={false}
            />
          </div>
        </Card>

        <Card>
          <CardHeader
            icon={ShieldCheck}
            title="Access & Policy"
            subtitle="Who can do what"
          />
          <div className="space-y-3 text-sm">
            <Toggle label="Require MFA for all users" defaultChecked />
            <Toggle label="Analysts can delete their own cases" />
            <Toggle
              label="Auto-close Resolved cases after 7 days"
              defaultChecked
            />
            <Toggle
              label="Audit all payloads (retain 30 days)"
              defaultChecked
            />
          </div>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader
            icon={Key}
            title="API Keys"
            subtitle="Programmatic access tokens"
            action={
              <button
                type="button"
                className="btn-secondary"
                onClick={() => alert("Mock: rotate key")}
              >
                <RefreshCw className="h-4 w-4" />
                Rotate
              </button>
            }
          />
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200/90 dark:border-white/5 text-[11px] uppercase tracking-[0.14em] text-slate-600 dark:text-slate-500">
                  <th className="py-2.5 pr-3 font-semibold">Name</th>
                  <th className="py-2.5 pr-3 font-semibold">Key</th>
                  <th className="py-2.5 pr-3 font-semibold">Scope</th>
                  <th className="py-2.5 pr-3 font-semibold">Created</th>
                  <th className="py-2.5 pr-3 font-semibold">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/90 dark:divide-white/5">
                {[
                  {
                    name: "Production SIEM Ingest",
                    key: "sk_live_...a1c",
                    scope: "read:cases",
                  },
                  {
                    name: "Analyst CLI",
                    key: "sk_live_...9fe",
                    scope: "read:all",
                  },
                  {
                    name: "Bot Bridge",
                    key: "sk_live_...7d2",
                    scope: "write:cases",
                  },
                ].map((k) => (
                  <tr key={k.name}>
                    <td className="py-3 pr-3 text-sm text-slate-900 dark:text-slate-100">
                      {k.name}
                    </td>
                    <td className="py-3 pr-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                      {k.key}
                    </td>
                    <td className="py-3 pr-3 text-xs text-slate-700 dark:text-slate-300">
                      {k.scope}
                    </td>
                    <td className="py-3 pr-3 text-xs text-slate-600 dark:text-slate-400">
                      2 months ago
                    </td>
                    <td className="py-3 pr-3">
                      <Badge className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                        ACTIVE
                      </Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      <div className="rounded-lg border border-dashed border-slate-200 dark:border-white/10 bg-white/[0.02] p-4 text-center text-xs text-slate-600 dark:text-slate-400">
        <SettingsIcon className="mx-auto mb-1 h-4 w-4 text-slate-600 dark:text-slate-500" />
        These are UI stubs. Wire them to your backend settings / integrations
        API when ready.
      </div>
    </div>
  );
}

function KV({ label, value, mono, children }) {
  return (
    <div className="flex items-center justify-between">
      <span className="text-xs uppercase tracking-wider text-slate-600 dark:text-slate-500">
        {label}
      </span>
      {children ? (
        children
      ) : (
        <span
          className={clsx(
            "text-right text-slate-800 dark:text-slate-200",
            mono && "font-mono text-xs",
          )}
        >
          {value}
        </span>
      )}
    </div>
  );
}

function Toggle({ label, defaultChecked = false }) {
  const [on, setOn] = useState(defaultChecked);
  return (
    <label className="flex cursor-pointer items-center justify-between rounded-md border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 px-3 py-2.5">
      <span className="text-slate-800 dark:text-slate-200">{label}</span>
      <button
        type="button"
        onClick={() => setOn((v) => !v)}
        className={clsx(
          "relative h-5 w-9 rounded-full transition-colors",
          on ? "bg-accent-cyan" : "bg-slate-300 dark:bg-white/10",
        )}
        aria-pressed={on}
      >
        <span
          className={clsx(
            "absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all dark:bg-base-950",
            on ? "left-[18px]" : "left-0.5",
          )}
        />
      </button>
    </label>
  );
}

function IntegrationRow({ icon: Icon, name, description, connected }) {
  return (
    <div className="flex items-center justify-between rounded-md border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 px-3 py-2.5">
      <div className="flex items-center gap-3">
        <div className="rounded-md border border-slate-200 dark:border-white/10 bg-white/5 p-2 text-slate-700 dark:text-slate-300">
          <Icon className="h-4 w-4" />
        </div>
        <div>
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            {name}
          </div>
          <div className="text-[11px] text-slate-600 dark:text-slate-400">
            {description}
          </div>
        </div>
      </div>
      <Badge
        className={
          connected
            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
            : "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300"
        }
      >
        {connected ? "CONNECTED" : "SET UP"}
      </Badge>
    </div>
  );
}
