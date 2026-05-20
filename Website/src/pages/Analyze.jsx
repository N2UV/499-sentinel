import {
  AlertCircle,
  Beaker,
  BookOpen,
  ChevronRight,
  Code2,
  FileJson,
  Info,
  ListTree,
  MapPin,
  Plus,
  Radar,
  Send,
  Wand2,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import clsx from "clsx";
import Card, { CardHeader } from "../components/Card.jsx";
import ResultsPanel from "../components/ResultsPanel.jsx";
import Spinner from "../components/Spinner.jsx";
import Badge from "../components/Badge.jsx";
import VerdictBadge from "../components/VerdictBadge.jsx";
import { SkeletonText } from "../components/Skeleton.jsx";
import { RISK_LEVEL_STYLES, SAMPLE_PAYLOADS } from "../utils/constants.js";
import { analyzeThreat, ApiError } from "../services/api.js";
import { requestDashboardRefresh } from "../utils/dashboardRefresh.js";

const DEFAULT_JSON = JSON.stringify(SAMPLE_PAYLOADS[0].value, null, 2);

const INPUT_TYPE_OPTIONS = [
  { id: "network_flow", label: "Network Flow" },
  { id: "web_request", label: "Web Request" },
  { id: "suspicious_ip", label: "Suspicious IP" },
  { id: "suspicious_domain", label: "Suspicious Domain" },
  { id: "suspicious_url", label: "Suspicious URL" },
  { id: "dns_query", label: "DNS Query" },
];

const FORM_SCHEMA = {
  network_flow: [
    { key: "src_ip", label: "Source IP", type: "text" },
    { key: "dst_ip", label: "Destination IP", type: "text" },
    { key: "dst_port", label: "Destination port", type: "number" },
    { key: "protocol", label: "Protocol", type: "text" },
    { key: "flow_duration", label: "Flow duration (ms)", type: "number" },
    { key: "bytes_out", label: "Bytes out", type: "number" },
    { key: "packets", label: "Packets", type: "number" },
    {
      key: "indicator",
      label: "Indicator (optional)",
      type: "text",
      optional: true,
    },
  ],
  web_request: [
    { key: "method", label: "HTTP method", type: "text" },
    { key: "host", label: "Host", type: "text" },
    { key: "url", label: "URL / path", type: "text" },
    { key: "user_agent", label: "User-Agent", type: "text" },
    { key: "status_code", label: "Status code", type: "number" },
    { key: "bytes_out", label: "Bytes out", type: "number" },
    {
      key: "indicator",
      label: "Indicator (optional)",
      type: "text",
      optional: true,
    },
  ],
  suspicious_ip: [
    { key: "indicator", label: "Indicator (IP)", type: "text" },
    { key: "context", label: "Context", type: "text" },
    { key: "observed_count", label: "Observed count", type: "number" },
  ],
  suspicious_domain: [
    { key: "indicator", label: "Indicator (domain)", type: "text" },
    { key: "context", label: "Context", type: "text" },
  ],
  suspicious_url: [
    { key: "indicator", label: "Indicator", type: "text" },
    { key: "url", label: "Full URL", type: "text" },
    { key: "has_https", label: "HTTPS", type: "bool" },
    { key: "context", label: "Context", type: "text" },
  ],
  dns_query: [
    { key: "query", label: "Query (FQDN)", type: "text" },
    { key: "qtype", label: "Query type", type: "text" },
    { key: "src_ip", label: "Source IP", type: "text" },
    {
      key: "indicator",
      label: "Indicator (optional)",
      type: "text",
      optional: true,
    },
    {
      key: "context",
      label: "Context (optional)",
      type: "text",
      optional: true,
    },
  ],
};

const FORM_DEFAULTS = {
  network_flow: {
    src_ip: "10.0.12.44",
    dst_ip: "10.0.20.10",
    dst_port: "22",
    protocol: "TCP",
    flow_duration: "12000",
    bytes_out: "1800",
    packets: "90",
    indicator: "8.8.8.8",
  },
  web_request: {
    method: "GET",
    host: "shop.example.com",
    url: "/products?id=1 OR 1=1",
    user_agent: "sqlmap/1.7.2",
    status_code: "500",
    bytes_out: "1422",
    indicator: "shop.example.com",
  },
  suspicious_ip: {
    indicator: "8.8.8.8",
    context: "External IP observed in suspicious outbound connection",
    observed_count: "7",
  },
  suspicious_domain: {
    indicator: "secure-login-update.example-bank.com",
    context: "Lookalike domain observed in email thread",
  },
  suspicious_url: {
    indicator: "secure-login-update.example-bank.com",
    url: "http://secure-login-update.example-bank.com/login",
    has_https: "false",
    context: "User reported suspicious login page",
  },
  dns_query: {
    query: "cdn.assets.example.com",
    qtype: "A",
    src_ip: "10.0.12.44",
    indicator: "cdn.assets.example.com",
    context: "Normal asset lookup",
  },
};

function buildFormPayload(inputType, formValues) {
  const schema = FORM_SCHEMA[inputType];
  if (!schema) return { payload: null, error: "Unknown input type." };
  const features = {};

  for (const field of schema) {
    const raw = formValues[field.key];
    const str = raw == null ? "" : String(raw).trim();
    if (!field.optional && str === "") {
      return { payload: null, error: `${field.label} is required.` };
    }
    if (field.optional && str === "") continue;

    if (field.type === "number") {
      const n = Number(str);
      if (Number.isNaN(n)) {
        return {
          payload: null,
          error: `${field.label} must be a valid number.`,
        };
      }
      features[field.key] = n;
    } else if (field.type === "bool") {
      features[field.key] = str === "true";
    } else {
      features[field.key] = str;
    }
  }

  if (inputType === "suspicious_ip") features.indicator_type = "ip";
  if (inputType === "suspicious_domain") features.indicator_type = "domain";
  if (inputType === "suspicious_url") features.indicator_type = "url";

  return {
    payload: {
      source: "manual_demo",
      input_type: inputType,
      features,
    },
    error: null,
  };
}

function isGenericAttackLabel(attackType) {
  const t = String(attackType || "")
    .trim()
    .toLowerCase();
  return !t || t === "n/a" || t === "unclassified" || t === "unknown";
}

export default function Analyze() {
  const [mode, setMode] = useState("json");
  const [jsonText, setJsonText] = useState(DEFAULT_JSON);
  const [jsonError, setJsonError] = useState(null);
  const [inputType, setInputType] = useState("network_flow");
  const [formValues, setFormValues] = useState(() => ({
    ...FORM_DEFAULTS.network_flow,
  }));

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [response, setResponse] = useState(null);
  const navigate = useNavigate();

  useEffect(() => {
    setFormValues({ ...FORM_DEFAULTS[inputType] });
  }, [inputType]);

  const builtPayload = useMemo(() => {
    if (mode === "json") {
      try {
        const parsed = JSON.parse(jsonText);
        if (!parsed || typeof parsed !== "object")
          throw new Error("Root must be an object");
        if (!parsed.features || typeof parsed.features !== "object") {
          throw new Error('Payload must contain a "features" object.');
        }
        return { payload: parsed, error: null };
      } catch (e) {
        return { payload: null, error: e.message || "Invalid JSON" };
      }
    }
    return buildFormPayload(inputType, formValues);
  }, [mode, jsonText, inputType, formValues]);

  const disabled = loading || !!builtPayload.error;

  const handleSubmit = useCallback(
    async (e) => {
      e?.preventDefault?.();
      if (!builtPayload.payload) {
        setJsonError(builtPayload.error);
        return;
      }
      setLoading(true);
      setError(null);
      setResponse(null);
      try {
        const res = await analyzeThreat(builtPayload.payload);
        setResponse(res);
        requestDashboardRefresh();
      } catch (err) {
        const msg =
          err instanceof ApiError
            ? err.message
            : err?.message || "Unexpected error";
        setError({ message: msg, code: err?.code });
      } finally {
        setLoading(false);
      }
    },
    [builtPayload],
  );

  const loadSample = (sample) => {
    setMode("json");
    setJsonText(JSON.stringify(sample.value, null, 2));
    setJsonError(null);
  };

  const result = response?.full_result || null;
  const attackTypeForHint = response?.attack_type ?? result?.attack?.type ?? "";

  return (
    <div className="space-y-4">
      <header className="space-y-1">
        <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Threat Intake &amp; Analysis
        </h2>
        <p className="max-w-3xl text-xs leading-relaxed text-slate-600 dark:text-slate-400">
          Submit a network event, URL, domain, IP, or suspicious activity
          record. Sentinel classifies, enriches, scores risk, explains,
          recommends fixes, and saves the case.
        </p>
      </header>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,400px)_minmax(0,1fr)] lg:items-start">
        <div className="space-y-3">
          <Card className="!p-3">
            <details className="group">
              <summary className="flex cursor-pointer list-none items-center gap-2 text-sm font-medium text-slate-800 dark:text-slate-200 [&::-webkit-details-marker]:hidden">
                <MapPin className="h-4 w-4 shrink-0 text-accent-cyan" />
                Where threats come from
                <ChevronRight className="ml-auto h-4 w-4 shrink-0 text-slate-600 dark:text-slate-500 transition-transform group-open:rotate-90" />
              </summary>
              <p className="mt-2 border-t border-slate-200/90 dark:border-white/5 pt-2 text-[11px] text-slate-600 dark:text-slate-500">
                This page is the manual / demo intake point. Production systems
                also ingest logs, IOCs, and intel feeds automatically.
              </p>
              <ul className="mt-2 space-y-1.5 text-xs text-slate-600 dark:text-slate-400">
                <li>
                  <span className="text-slate-700 dark:text-slate-300">01</span>{" "}
                  Manual analyst submission (form/JSON)
                </li>
                <li>
                  <span className="text-slate-700 dark:text-slate-300">02</span>{" "}
                  Network &amp; security logs
                </li>
                <li>
                  <span className="text-slate-700 dark:text-slate-300">03</span>{" "}
                  URLs, domains, IPs (IOCs)
                </li>
                <li>
                  <span className="text-slate-700 dark:text-slate-300">04</span>{" "}
                  External TI (e.g. OTX)
                </li>
              </ul>
            </details>
          </Card>

          <Card className="!p-3">
            <CardHeader
              className="!mb-3"
              icon={FileJson}
              title="Submit record"
              subtitle="POST /api/analyze"
              action={
                <Badge className="border-emerald-600/25 bg-emerald-500/10 text-emerald-800 text-[10px] dark:border-emerald-500/30 dark:text-emerald-300">
                  LIVE
                </Badge>
              }
            />

            <div className="mb-3 inline-flex rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-200 dark:bg-base-850 p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setMode("json")}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition-colors ${
                  mode === "json"
                    ? "bg-white text-slate-900 shadow-sm dark:bg-white/10 dark:text-slate-100"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                }`}
              >
                <Code2 className="h-3.5 w-3.5" /> JSON
              </button>
              <button
                type="button"
                onClick={() => setMode("form")}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition-colors ${
                  mode === "form"
                    ? "bg-white text-slate-900 shadow-sm dark:bg-white/10 dark:text-slate-100"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                }`}
              >
                <Wand2 className="h-3.5 w-3.5" /> Form
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-3">
              {mode === "json" ? (
                <div>
                  <label className="label text-[11px]">
                    Payload (include source, input_type, features)
                  </label>
                  <textarea
                    spellCheck={false}
                    value={jsonText}
                    onChange={(e) => {
                      setJsonText(e.target.value);
                      setJsonError(null);
                    }}
                    rows={9}
                    className="input font-mono text-[11px] leading-relaxed"
                    placeholder='{ "source":"manual_demo","input_type":"network_flow","features":{...} }'
                  />
                  {(builtPayload.error || jsonError) && (
                    <div className="mt-1.5 flex items-start gap-2 rounded-md border border-rose-500/30 bg-rose-500/5 p-2 text-[11px] text-rose-300">
                      <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      <span>{jsonError || builtPayload.error}</span>
                    </div>
                  )}
                </div>
              ) : (
                <StructuredForm
                  inputType={inputType}
                  onInputTypeChange={setInputType}
                  formValues={formValues}
                  setFormValues={setFormValues}
                  error={builtPayload.error}
                />
              )}

              <div className="flex items-center justify-between gap-2">
                <div className="text-[10px] text-slate-600 dark:text-slate-500">
                  <code className="text-slate-600 dark:text-slate-400">
                    POST /api/analyze
                  </code>
                </div>
                <button
                  type="submit"
                  className="btn-primary shrink-0 px-3 py-1.5 text-xs"
                  disabled={disabled}
                >
                  {loading ? (
                    <>
                      <Spinner
                        size="sm"
                        className="border-base-950/60 border-t-base-950"
                      />
                      Analyzing…
                    </>
                  ) : (
                    <>
                      <Send className="h-3.5 w-3.5" />
                      Analyze
                    </>
                  )}
                </button>
              </div>
            </form>
          </Card>

          <Card className="!p-3">
            <CardHeader
              className="!mb-2"
              icon={Beaker}
              title="Sample scenarios"
              subtitle="Expand for detail · Load = live API"
            />
            <div className="space-y-1">
              {SAMPLE_PAYLOADS.map((s) => (
                <details
                  key={s.id || s.name}
                  className="group overflow-hidden rounded-md border border-slate-200/90 dark:border-white/5 bg-slate-100/90 dark:bg-base-850/50"
                >
                  <summary className="flex cursor-pointer list-none items-center gap-1.5 px-2 py-1.5 text-left [&::-webkit-details-marker]:hidden">
                    <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-600 dark:text-slate-500 transition group-open:rotate-90" />
                    <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                      {s.name}
                    </span>
                    <span className="min-w-0 truncate text-[10px] text-slate-600 dark:text-slate-500">
                      {s.description.length > 64
                        ? `${s.description.slice(0, 64)}…`
                        : s.description}
                    </span>
                  </summary>
                  <div className="space-y-2 border-t border-slate-200/90 dark:border-white/5 px-2 py-2 text-[11px] text-slate-600 dark:text-slate-400">
                    <p className="leading-snug">{s.description}</p>
                    <p>
                      <span className="font-medium text-slate-600 dark:text-slate-500">
                        Typical:{" "}
                      </span>
                      {s.expectedOutcome}
                    </p>
                    <p className="italic text-slate-600 dark:text-slate-500">
                      {s.mlNote}
                    </p>
                    <div className="flex justify-end">
                      <button
                        type="button"
                        onClick={() => loadSample(s)}
                        className="inline-flex items-center gap-1 rounded border border-accent-cyan/30 bg-accent-cyan/10 px-2 py-1 text-[11px] font-medium text-accent-cyan"
                      >
                        <Plus className="h-3 w-3" />
                        Load
                      </button>
                    </div>
                  </div>
                </details>
              ))}
            </div>
          </Card>

          <Card className="!p-3">
            <CardHeader
              className="!mb-2"
              icon={Radar}
              title="Roadmap: automated ingestion"
              subtitle="Planned — not implemented"
            />
            <ul className="list-inside list-disc space-y-0.5 text-[11px] text-slate-600 dark:text-slate-500">
              <li>OTX pulse polling</li>
              <li>SIEM / log upload</li>
              <li>Firewall / IDS alerts</li>
              <li>CSV batch import</li>
            </ul>
          </Card>
        </div>

        <div className="min-w-0 space-y-3 lg:sticky lg:top-20 lg:max-h-[calc(100vh-5rem)] lg:overflow-y-auto lg:self-start">
          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/5 p-3">
              <div className="flex items-start gap-2">
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-300" />
                <div>
                  <div className="text-xs font-semibold text-rose-200">
                    Analysis failed
                  </div>
                  <p className="mt-0.5 text-[11px] text-rose-300/90">
                    {error.message}
                  </p>
                  {error.code && (
                    <p className="mt-1 font-mono text-[9px] uppercase tracking-wider text-rose-400/80">
                      code: {error.code}
                    </p>
                  )}
                </div>
              </div>
            </div>
          )}

          {loading && <LoadingResults />}

          {!loading && !response && !error && <IdleResults />}

          {!loading && response && (
            <>
              <ResultSummaryCards response={response} result={result} />
              {isGenericAttackLabel(attackTypeForHint) && (
                <div className="flex gap-2 rounded-lg border border-sky-500/20 bg-sky-500/5 p-2.5">
                  <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-300" />
                  <div className="text-[11px] leading-snug text-slate-700 dark:text-slate-300">
                    <span className="font-semibold text-sky-200">
                      Why results may look similar:{" "}
                    </span>
                    UNSW-NB15 flow models need native flow statistics. Sparse
                    fields yield broad labels; use structured samples or full
                    flow features for sharper outputs.
                  </div>
                </div>
              )}
              {result ? (
                <ResultsPanel
                  result={result}
                  onCreateCase={() => navigate(`/cases/${response.id}`)}
                  fixesHint={
                    response?.recommended_fix
                      ? response.recommended_fix
                      : "Open the saved case to track fixes through investigation and closure."
                  }
                />
              ) : (
                <Card>
                  <p className="text-sm text-slate-600 dark:text-slate-400">
                    Analysis saved as <code>{response.id}</code> but the legacy
                    result panel could not be rendered.{" "}
                    <Link
                      to={`/cases/${response.id}`}
                      className="text-accent-cyan hover:underline"
                    >
                      Open the case
                    </Link>{" "}
                    for full details.
                  </p>
                </Card>
              )}
              <SavedBanner
                response={response}
                onOpen={() => navigate(`/cases/${response.id}`)}
              />
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function StructuredForm({
  inputType,
  onInputTypeChange,
  formValues,
  setFormValues,
  error,
}) {
  const schema = FORM_SCHEMA[inputType];

  const setField = (key, value) => {
    setFormValues((prev) => ({ ...prev, [key]: value }));
  };

  return (
    <div className="space-y-4">
      <div>
        <label className="label" htmlFor="intake-input-type">
          Input type
        </label>
        <select
          id="intake-input-type"
          className="input text-sm"
          value={inputType}
          onChange={(e) => onInputTypeChange(e.target.value)}
        >
          {INPUT_TYPE_OPTIONS.map((opt) => (
            <option key={opt.id} value={opt.id}>
              {opt.label}
            </option>
          ))}
        </select>
        <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-500">
          Fields map into a{" "}
          <code className="text-slate-600 dark:text-slate-400">features</code>{" "}
          object for the same API request as JSON mode.
        </p>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        {schema.map((field) => (
          <div
            key={field.key}
            className={
              field.type === "text" && field.key === "context"
                ? "sm:col-span-2"
                : ""
            }
          >
            <label className="label" htmlFor={`fld-${field.key}`}>
              {field.label}
            </label>
            {field.type === "bool" ? (
              <select
                id={`fld-${field.key}`}
                className="input text-sm"
                value={String(formValues[field.key] ?? "false")}
                onChange={(e) => setField(field.key, e.target.value)}
              >
                <option value="true">Yes (HTTPS / true)</option>
                <option value="false">No (HTTP / false)</option>
              </select>
            ) : (
              <input
                id={`fld-${field.key}`}
                className="input font-mono text-xs"
                value={formValues[field.key] ?? ""}
                onChange={(e) => setField(field.key, e.target.value)}
                placeholder={field.optional ? "Optional" : ""}
              />
            )}
          </div>
        ))}
      </div>

      {inputType === "suspicious_ip" && (
        <p className="text-[11px] text-slate-600 dark:text-slate-500">
          <code className="text-slate-600 dark:text-slate-400">
            indicator_type
          </code>{" "}
          is set to{" "}
          <code className="text-slate-600 dark:text-slate-400">ip</code>{" "}
          automatically in the payload.
        </p>
      )}
      {inputType === "suspicious_domain" && (
        <p className="text-[11px] text-slate-600 dark:text-slate-500">
          <code className="text-slate-600 dark:text-slate-400">
            indicator_type
          </code>{" "}
          is set to{" "}
          <code className="text-slate-600 dark:text-slate-400">domain</code>{" "}
          automatically.
        </p>
      )}
      {inputType === "suspicious_url" && (
        <p className="text-[11px] text-slate-600 dark:text-slate-500">
          <code className="text-slate-600 dark:text-slate-400">
            indicator_type
          </code>{" "}
          is set to{" "}
          <code className="text-slate-600 dark:text-slate-400">url</code>{" "}
          automatically.
        </p>
      )}

      {error && (
        <div className="flex items-start gap-2 rounded-md border border-rose-500/30 bg-rose-500/5 p-2 text-xs text-rose-300">
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{error}</span>
        </div>
      )}
    </div>
  );
}

function SummaryTile({ label, children, mono }) {
  return (
    <div className="rounded-md border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 px-2 py-1.5">
      <div className="text-[9px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-500">
        {label}
      </div>
      <div
        className={clsx(
          "mt-0.5 text-xs font-semibold text-slate-900 dark:text-slate-100",
          mono && "font-mono text-[11px] break-all",
        )}
      >
        {children}
      </div>
    </div>
  );
}

function ResultSummaryCards({ response, result }) {
  const verdict = response?.verdict ?? result?.prediction?.verdict ?? "—";
  const riskLevel = response?.risk_level ?? result?.analysis?.risk_level ?? "—";
  const riskScore = response?.risk_score ?? result?.analysis?.risk_score ?? "—";
  const attackType = response?.attack_type ?? result?.attack?.type ?? "—";
  const indicator =
    response?.indicator != null && String(response.indicator).trim() !== ""
      ? String(response.indicator)
      : "—";
  const otxRaw =
    response?.otx_reputation ?? result?.enrichment?.otx_reputation ?? "—";
  const otx = typeof otxRaw === "string" && otxRaw.trim() !== "" ? otxRaw : "—";
  const riskStyle =
    RISK_LEVEL_STYLES[riskLevel] || RISK_LEVEL_STYLES.Informational;
  const intake = result?.intake;

  return (
    <Card className="!p-3">
      <CardHeader
        className="!mb-2"
        icon={ListTree}
        title="Result summary"
        subtitle="Key fields (API response)"
      />
      <div className="grid grid-cols-2 gap-2 lg:grid-cols-4">
        <SummaryTile label="Verdict">
          {verdict === "MALICIOUS" || verdict === "BENIGN" ? (
            <VerdictBadge verdict={verdict} size="sm" />
          ) : (
            verdict
          )}
        </SummaryTile>
        <SummaryTile label="Risk level">
          <Badge className={clsx(riskStyle.badge, "text-[10px]")}>
            {riskLevel}
          </Badge>
        </SummaryTile>
        <SummaryTile label="Risk score" mono>
          {riskScore}
          {typeof riskScore === "number" ? " / 100" : ""}
        </SummaryTile>
        <SummaryTile label="Attack type" mono>
          {attackType}
        </SummaryTile>
        <SummaryTile label="Indicator" mono>
          {indicator}
        </SummaryTile>
        <SummaryTile label="OTX reputation" mono>
          {otx}
        </SummaryTile>
        <SummaryTile label="Saved case ID" mono>
          {response?.id ?? "—"}
        </SummaryTile>
        {intake?.input_type ? (
          <SummaryTile label="Input type" mono>
            {String(intake.input_type).replace(/_/g, " ")}
          </SummaryTile>
        ) : null}
      </div>
    </Card>
  );
}

function SavedBanner({ response, onOpen }) {
  const sent = response?.email_sent;
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3 sm:flex-row sm:items-center sm:justify-between">
      <div className="flex items-start gap-2">
        <div className="rounded border border-emerald-500/30 bg-emerald-500/10 p-1 text-emerald-300">
          <FileJson className="h-3.5 w-3.5" />
        </div>
        <div>
          <div className="text-xs font-semibold text-emerald-200">
            Saved to database
          </div>
          <div className="text-[11px] text-emerald-300/90">
            <code className="font-mono">{response.id}</code>
            {response?.verdict != null ? ` · ${response.verdict}` : ""}
            {response?.risk_score != null
              ? ` · ${response.risk_score}/100`
              : ""}
            {sent ? " · email sent" : ""}
          </div>
        </div>
      </div>
      <button
        type="button"
        onClick={onOpen}
        className="btn-primary shrink-0 self-start px-3 py-1.5 text-xs sm:self-auto"
      >
        Open case
      </button>
    </div>
  );
}

function IdleResults() {
  return (
    <div className="card flex min-h-[280px] flex-col items-center justify-center gap-2 p-6 text-center">
      <div className="relative">
        <div className="grid h-14 w-14 place-items-center rounded-2xl bg-gradient-to-br from-accent-cyan/20 to-accent-blue/20 ring-1 ring-inset ring-accent-cyan/20">
          <BookOpen className="h-6 w-6 text-accent-cyan" strokeWidth={2} />
        </div>
      </div>
      <div>
        <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
          Awaiting submission
        </div>
        <p className="mt-1 max-w-md text-xs leading-relaxed text-slate-600 dark:text-slate-400">
          Choose a sample scenario or build a payload (form or JSON), then click{" "}
          <span className="text-slate-800 dark:text-slate-200">Analyze</span>.
          Routing, model verdict, OTX enrichment, justification, and fixes
          appear here; every successful run creates a case in Supabase.
        </p>
      </div>
    </div>
  );
}

function LoadingResults() {
  return (
    <div className="space-y-6">
      <div className="card p-6">
        <div className="mb-4 flex items-center gap-3">
          <div className="h-9 w-9 skeleton rounded-lg" />
          <div className="flex-1 space-y-2">
            <div className="skeleton h-3 w-40" />
            <div className="skeleton h-2 w-64" />
          </div>
        </div>
        <SkeletonText lines={2} />
        <div className="mt-4 skeleton h-3 w-full" />
      </div>
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="card p-6">
          <SkeletonText lines={4} />
        </div>
        <div className="card p-6">
          <SkeletonText lines={4} />
        </div>
      </div>
      <div className="card p-6">
        <SkeletonText lines={5} />
      </div>
    </div>
  );
}
