import clsx from "clsx";
import {
  Activity,
  AlertTriangle,
  Brain,
  Crosshair,
  FileText,
  Gauge,
  Globe2,
  Radar,
  Route,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import Badge from "./Badge.jsx";
import Card, { CardHeader } from "./Card.jsx";
import ProgressBar from "./ProgressBar.jsx";
import RecommendedFixes from "./RecommendedFixes.jsx";
import RiskGauge from "./RiskGauge.jsx";
import VerdictBadge from "./VerdictBadge.jsx";
import {
  ACTION_STYLES,
  CONFIDENCE_STYLES,
  RISK_LEVEL_STYLES,
} from "../utils/constants.js";
import { formatPercent } from "../utils/formatters.js";

export default function ResultsPanel({
  result,
  showFixes = true,
  onCreateCase,
  fixesHint,
}) {
  if (!result) return null;
  const { routing, prediction, attack, enrichment, analysis, explanation } =
    result;
  const intake = result.intake;

  const intakePrimary =
    Boolean(intake?.analysis_mode) && intake?.analysis_mode !== "ml_flow";
  const attackTypeLabel =
    intakePrimary && intake?.attack_type_resolved
      ? String(intake.attack_type_resolved)
      : (attack?.type ?? "N/A");
  const routingModel =
    intakePrimary && intake?.model_used
      ? String(intake.model_used)
      : (routing?.selected_model ?? "unknown");

  const analysisModeLabel =
    intake?.analysis_mode === "ml_flow"
      ? "ML flow model (UNSW-NB15)"
      : intake?.analysis_mode === "rule_assisted"
        ? "Rule-assisted intake"
        : "—";

  const riskStyle =
    RISK_LEVEL_STYLES[analysis?.risk_level] || RISK_LEVEL_STYLES.Informational;
  const actionStyle =
    ACTION_STYLES[analysis?.recommended_action] || ACTION_STYLES["NO ACTION"];

  return (
    <div className="space-y-6">
      {intake &&
        (intake.input_type || intake.analysis_mode || intake.model_used) && (
          <Card className="!p-3">
            <CardHeader
              icon={Sparkles}
              title="Analysis context"
              subtitle="How this record was processed"
              className="!mb-2"
            />
            <dl className="grid gap-2 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-500">
                  Input type
                </dt>
                <dd className="font-mono text-slate-800 dark:text-slate-200">
                  {intake.input_type
                    ? String(intake.input_type).replace(/_/g, " ")
                    : "—"}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-500">
                  Analysis mode
                </dt>
                <dd className="text-slate-800 dark:text-slate-200">
                  {analysisModeLabel}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-500">
                  Model / engine
                </dt>
                <dd className="font-mono text-[11px] text-slate-800 dark:text-slate-200">
                  {intake.model_used ?? "—"}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-500">
                  Evidence basis
                </dt>
                <dd className="font-mono text-[11px] text-slate-800 dark:text-slate-200">
                  {intake.evidence_basis ?? "—"}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-500">
                  Flow feature completeness
                </dt>
                <dd className="text-slate-800 dark:text-slate-200">
                  {intake.feature_completeness != null
                    ? `${Math.round(Number(intake.feature_completeness) * 100)}% of trained columns`
                    : "—"}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-500">
                  Missing trained columns
                </dt>
                <dd className="text-slate-800 dark:text-slate-200">
                  {intake.missing_feature_count != null
                    ? String(intake.missing_feature_count)
                    : "—"}
                </dd>
              </div>
            </dl>
            {intake.analysis_mode === "rule_assisted" && (
              <p className="mt-3 rounded border border-amber-500/20 bg-amber-500/5 p-2 text-[11px] leading-snug text-amber-100/90">
                This record was not a full UNSW-NB15 flow vector, so Sentinel
                used intake rules and available threat intelligence instead of
                forcing a flow-model prediction.
              </p>
            )}
          </Card>
        )}

      <Card className="relative overflow-hidden">
        <div className="absolute inset-0 -z-0 bg-radial-fade opacity-60" />
        <div className="relative z-10">
          <CardHeader
            icon={Route}
            title="Routing Decision"
            subtitle="Which specialist handled this record and why"
            action={
              <Badge
                dot="bg-accent-cyan animate-pulseSoft"
                className="border-accent-cyan/30 bg-accent-cyan/10 text-accent-cyan"
              >
                ROUTER
              </Badge>
            }
          />
          <div className="grid gap-5 lg:grid-cols-[1.3fr_1fr]">
            <div>
              <div className="label">Selected Model</div>
              <div className="flex items-center gap-3">
                <Brain className="h-5 w-5 text-accent-violet" strokeWidth={2} />
                <code className="font-mono text-base font-semibold text-slate-900 dark:text-slate-100">
                  {routingModel}
                </code>
              </div>
              <div className="mt-4">
                <ProgressBar
                  value={routing?.confidence ?? 0}
                  label="Routing Confidence"
                  fillClass="bg-gradient-to-r from-accent-violet to-accent-cyan"
                  size="lg"
                />
              </div>
            </div>
            <div className="rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-4">
              <div className="label mb-2 flex items-center gap-1.5">
                <Sparkles className="h-3 w-3" /> Reason
              </div>
              <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                {routing?.reason || "No reason provided by the router."}
              </p>
            </div>
          </div>
        </div>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            icon={ShieldAlert}
            title="Prediction"
            subtitle="Specialist model verdict"
            action={<VerdictBadge verdict={prediction?.verdict} />}
          />
          <div className="space-y-4">
            <ProgressBar
              value={prediction?.probability ?? 0}
              label="Malicious probability"
              fillClass={
                prediction?.verdict === "MALICIOUS"
                  ? "bg-gradient-to-r from-rose-500 to-orange-400"
                  : "bg-gradient-to-r from-emerald-500 to-accent-cyan"
              }
              size="lg"
            />
            <div className="grid grid-cols-2 gap-4 rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-3">
              <div>
                <div className="label">Threshold</div>
                <div className="font-mono text-sm text-slate-800 dark:text-slate-200">
                  {formatPercent(prediction?.threshold ?? 0)}
                </div>
              </div>
              <div>
                <div className="label">Confidence</div>
                <Badge
                  className={clsx(
                    CONFIDENCE_STYLES[prediction?.confidence_level] ||
                      CONFIDENCE_STYLES.LOW,
                  )}
                >
                  {prediction?.confidence_level ?? "LOW"}
                </Badge>
              </div>
            </div>
          </div>
        </Card>

        <Card>
          <CardHeader
            icon={Crosshair}
            title="Attack Classification"
            subtitle="Attack family (if malicious)"
          />
          <div className="space-y-4">
            <div className="flex items-center gap-3 rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-3">
              <div
                className={clsx(
                  "rounded-md border p-2",
                  prediction?.verdict === "MALICIOUS"
                    ? "border-rose-500/30 bg-rose-500/10 text-rose-300"
                    : "border-slate-200 dark:border-white/10 bg-white/5 text-slate-600 dark:text-slate-400",
                )}
              >
                <AlertTriangle className="h-4 w-4" strokeWidth={2.2} />
              </div>
              <div>
                <div className="label">Attack Type</div>
                <div className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {attackTypeLabel}
                </div>
              </div>
            </div>
            <ProgressBar
              value={attack?.confidence ?? 0}
              label="Classifier confidence"
              fillClass="bg-gradient-to-r from-amber-400 to-rose-500"
            />
          </div>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-[1fr_1.1fr]">
        <Card>
          <CardHeader
            icon={Globe2}
            title="Threat Intelligence"
            subtitle="OTX enrichment"
            action={
              <Badge
                dot={enrichment?.available ? "bg-emerald-400" : "bg-slate-500"}
                className={clsx(
                  enrichment?.available
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    : "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300",
                )}
              >
                {enrichment?.available ? "AVAILABLE" : "UNAVAILABLE"}
              </Badge>
            }
          />
          <div className="rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-4">
            <div className="label mb-1.5 flex items-center gap-1.5">
              <Radar className="h-3 w-3" /> OTX Reputation
            </div>
            <p className="text-sm leading-relaxed text-slate-800 dark:text-slate-200">
              {enrichment?.otx_reputation || "No enrichment data available."}
            </p>
          </div>
        </Card>

        <Card>
          <CardHeader
            icon={Gauge}
            title="Risk Analysis"
            subtitle="Aggregated score and recommended action"
          />
          <div className="grid gap-4 md:grid-cols-[auto_1fr] md:items-center">
            <RiskGauge
              score={analysis?.risk_score ?? 0}
              level={analysis?.risk_level}
              size={200}
            />
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="label mb-0">Risk Level</span>
                <Badge className={riskStyle.badge}>
                  {analysis?.risk_level}
                </Badge>
              </div>
              <div className="flex items-center justify-between">
                <span className="label mb-0">Recommended Action</span>
                <Badge className={clsx("border", actionStyle)}>
                  {analysis?.recommended_action}
                </Badge>
              </div>
              <div className="rounded-md border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-3 text-xs text-slate-600 dark:text-slate-400">
                Score is derived from model probability, enrichment signals, and
                routing confidence. Actions follow the configured
                incident-response policy.
              </div>
            </div>
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader
          icon={FileText}
          title="Analyst Explanation"
          subtitle="Human-readable summary"
          action={
            <Badge className="border-accent-cyan/30 bg-accent-cyan/10 text-accent-cyan">
              <Activity className="h-3 w-3" strokeWidth={2.4} />
              AI
            </Badge>
          }
        />
        <div className="rounded-lg border border-slate-200/90 dark:border-white/5 bg-slate-100 dark:bg-base-850/60 p-5">
          <p className="text-sm leading-relaxed text-slate-800 dark:text-slate-200">
            {explanation || "No explanation was provided for this analysis."}
          </p>
        </div>
      </Card>

      {showFixes && (
        <RecommendedFixes
          result={result}
          onCreateCase={onCreateCase}
          actionHint={fixesHint}
        />
      )}
    </div>
  );
}
