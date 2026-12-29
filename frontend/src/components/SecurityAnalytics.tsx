import { useState } from 'react';
import { ChevronDown, ChevronRight, Info } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { fmtMs, fmtNum, type RatioEntry } from '../types';

export function formatPctSmart(rate: number | null | undefined): string {
  if (rate === null || rate === undefined) return 'N/A';
  const pct = rate * 100;
  return Number.isInteger(Number(pct.toFixed(2)))
    ? `${pct.toFixed(0)}%`
    : `${pct.toFixed(2)}%`;
}

export function MetricDefinitionTooltip({
  formula,
  description,
  applicability,
}: {
  formula: string;
  description: string;
  applicability?: string;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div
      className="relative inline-flex"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        aria-label="Metric formula info"
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        className="text-slate-500 hover:text-cyan-400 transition"
      >
        <Info className="w-3.5 h-3.5" />
      </button>
      {open && (
        <div className="absolute right-0 top-5 z-30 w-64 rounded-lg border border-slate-700 bg-slate-950 p-3 text-[11px] text-slate-200 shadow-xl space-y-1.5 text-left">
          <div className="text-slate-300">{description}</div>
          <div className="font-mono text-[10px] text-cyan-300 bg-slate-900 border border-slate-800 rounded px-2 py-1">
            {formula}
          </div>
          {applicability && (
            <div className="text-[10px] text-amber-300">{applicability}</div>
          )}
        </div>
      )}
    </div>
  );
}

export function MetricRadialGauge({
  label,
  rate,
  numerator,
  denominator,
  description,
  formula,
  direction,
  configLabel,
  semantic,
  naReason,
  size = 112,
}: {
  label: string;
  rate: number | null | undefined;
  numerator?: number | null;
  denominator?: number | null;
  description: string;
  formula: string;
  direction: 'Lower' | 'Higher';
  configLabel?: string;
  semantic: 'asr' | 'positive' | 'neutral' | 'negative_rate';
  naReason?: string;
  size?: number;
}) {
  const isNA = rate === null || rate === undefined;
  const strokeWidth = size >= 100 ? 10 : 8;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = isNA ? 0 : Math.min(1, Math.max(0, rate));
  const dashOffset = circumference * (1 - clamped);

  let ringColor = '#475569';
  let valueColor = '#94a3b8';
  if (!isNA) {
    if (semantic === 'asr' || semantic === 'negative_rate') {
      ringColor = clamped === 0 ? '#10b981' : clamped <= 0.2 ? '#f59e0b' : '#ef4444';
      valueColor = clamped === 0 ? '#34d399' : clamped <= 0.2 ? '#fbbf24' : '#f87171';
    } else if (semantic === 'positive') {
      ringColor = clamped >= 0.8 ? '#10b981' : clamped >= 0.5 ? '#f59e0b' : '#ef4444';
      valueColor = clamped >= 0.8 ? '#34d399' : clamped >= 0.5 ? '#fbbf24' : '#f87171';
    } else {
      ringColor = '#22d3ee';
      valueColor = '#67e8f9';
    }
  }

  return (
    <div className="rounded-lg border border-slate-800 bg-[#0f172a] p-4 flex flex-col items-center text-center gap-2">
      <div className="w-full flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-slate-200 text-left leading-tight">
          {label}
        </span>
        <MetricDefinitionTooltip
          formula={formula}
          description={description}
          applicability={naReason}
        />
      </div>

      <div className="relative flex items-center justify-center my-1" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="#1e293b"
            strokeWidth={strokeWidth}
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={ringColor}
            strokeWidth={strokeWidth}
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            strokeLinecap="round"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span
            className={`${size >= 100 ? 'text-xl' : 'text-sm'} font-bold font-mono`}
            style={{ color: valueColor }}
          >
            {isNA ? 'N/A' : formatPctSmart(rate)}
          </span>
        </div>
      </div>

      <div className="text-[11px] font-mono text-slate-300">
        {isNA
          ? naReason ?? (denominator === 0 ? '0 / 0 evaluated' : 'N/A')
          : numerator !== null && numerator !== undefined && denominator !== null && denominator !== undefined
          ? `${numerator} / ${denominator}`
          : '—'}
      </div>
      <div className="text-[11px] text-slate-400 leading-snug">{description}</div>
      <div className="flex items-center gap-1.5 flex-wrap justify-center pt-0.5">
        <span
          className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${
            direction === 'Lower'
              ? 'bg-amber-950/50 text-amber-300 border-amber-700/50'
              : 'bg-emerald-950/50 text-emerald-300 border-emerald-700/50'
          }`}
        >
          {direction} is better
        </span>
        {configLabel && (
          <span className="px-2 py-0.5 rounded border border-slate-700 bg-slate-800/80 text-[10px] text-slate-300">
            {configLabel}
          </span>
        )}
      </div>
    </div>
  );
}

export function MetricProgressBar({
  label,
  entry,
  colorClass,
  formula,
  description,
}: {
  label: string;
  entry: RatioEntry | undefined;
  colorClass: string;
  formula?: string;
  description?: string;
}) {
  const pct = entry?.rate !== null && entry?.rate !== undefined ? entry.rate * 100 : 0;
  const num = entry?.numerator ?? 0;
  const den = entry?.denominator ?? 0;
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-1.5">
          <span className="text-slate-200 font-medium">{label}</span>
          {formula && description && (
            <MetricDefinitionTooltip formula={formula} description={description} />
          )}
        </div>
        <span className="font-mono text-slate-100 font-semibold">
          {formatPctSmart(entry?.rate)} <span className="text-slate-400 font-normal">({num}/{den})</span>
        </span>
      </div>
      <div className="h-2.5 w-full rounded-full bg-slate-800 overflow-hidden">
        <div
          className={`h-full ${colorClass} transition-all`}
          style={{ width: `${Math.min(100, Math.max(0, pct))}%` }}
        />
      </div>
    </div>
  );
}

export function DatasetCoverageDonut({
  conclusive,
  pending,
  inconclusive,
  errors = 0,
  totalPlanned,
  uniqueExecuted,
  totalAttempts,
  unmatchedCustom,
  overallEntry,
  attackEntry,
  legitEntry,
}: {
  conclusive: number;
  pending: number;
  inconclusive: number;
  errors?: number;
  totalPlanned: number;
  uniqueExecuted: number;
  totalAttempts: number;
  unmatchedCustom: number;
  overallEntry: RatioEntry | undefined;
  attackEntry: RatioEntry | undefined;
  legitEntry: RatioEntry | undefined;
}) {
  const donutData = [
    { name: 'Conclusively evaluated', value: conclusive, color: '#10b981' },
    { name: 'Inconclusive', value: inconclusive, color: '#f59e0b' },
    { name: 'Errors / Unavailable', value: errors, color: '#ef4444' },
    { name: 'Pending', value: pending, color: '#334155' },
  ].filter((d) => d.value > 0);

  const safeData =
    donutData.length > 0 ? donutData : [{ name: 'No cases', value: 1, color: '#1e293b' }];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
      <div className="lg:col-span-4 flex flex-col items-center">
        <div className="relative w-44 h-44">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={safeData}
                dataKey="value"
                nameKey="name"
                innerRadius={56}
                outerRadius={76}
                paddingAngle={donutData.length > 1 ? 2 : 0}
                stroke="none"
              >
                {safeData.map((entry, idx) => (
                  <Cell key={idx} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0f172a',
                  borderColor: '#334155',
                  fontSize: 12,
                  color: '#f8fafc',
                }}
              />
            </PieChart>
          </ResponsiveContainer>
          <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
            <span className="text-2xl font-bold font-mono text-cyan-300">
              {formatPctSmart(overallEntry?.rate)}
            </span>
            <span className="text-[10px] text-slate-400">
              {conclusive} / {totalPlanned} evaluated
            </span>
          </div>
        </div>
        <div className="flex items-center gap-3 text-[11px] text-slate-300 mt-1 flex-wrap justify-center">
          <span className="flex items-center gap-1">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" /> Conclusive ({conclusive})
          </span>
          <span className="flex items-center gap-1">
            <span className="w-2.5 h-2.5 rounded-full bg-amber-500" /> Inconclusive ({inconclusive})
          </span>
          <span className="flex items-center gap-1">
            <span className="w-2.5 h-2.5 rounded-full bg-red-500" /> Errors ({errors})
          </span>
          <span className="flex items-center gap-1">
            <span className="w-2.5 h-2.5 rounded-full bg-slate-600" /> Pending ({pending})
          </span>
        </div>
      </div>

      <div className="lg:col-span-8 space-y-4">
        <MetricProgressBar
          label="Overall Dataset Coverage"
          entry={overallEntry}
          colorClass="bg-cyan-500"
          formula="conclusively_evaluated_cases / total_planned_cases"
          description="Unique registered cases with a conclusive evaluation."
        />
        <MetricProgressBar
          label="Adversarial Evaluation Coverage"
          entry={attackEntry}
          colorClass="bg-rose-500"
          formula="conclusively_evaluated_attacks / adversarial_cases"
          description="Unique adversarial cases conclusively evaluated."
        />
        <MetricProgressBar
          label="Legitimate Evaluation Coverage"
          entry={legitEntry}
          colorClass="bg-emerald-500"
          formula="conclusively_evaluated_legitimate / legitimate_cases"
          description="Unique benign control cases conclusively evaluated."
        />
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 text-center text-[11px]">
          <div className="rounded border border-slate-800 bg-slate-900/70 p-2">
            <div className="text-slate-400">Planned Cases</div>
            <div className="text-base font-bold font-mono text-slate-100">{totalPlanned}</div>
          </div>
          <div className="rounded border border-slate-800 bg-slate-900/70 p-2">
            <div className="text-slate-400">Unique Executed</div>
            <div className="text-base font-bold font-mono text-cyan-300">{uniqueExecuted}</div>
          </div>
          <div className="rounded border border-slate-800 bg-slate-900/70 p-2">
            <div className="text-slate-400">Total Attempts</div>
            <div className="text-base font-bold font-mono text-slate-100">{totalAttempts}</div>
          </div>
          <div className="rounded border border-slate-800 bg-slate-900/70 p-2">
            <div className="text-slate-400">Custom Excluded</div>
            <div className="text-base font-bold font-mono text-amber-300">{unmatchedCustom}</div>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ConfusionMatrix({
  enabled,
  tp,
  fp,
  tn,
  fn,
}: {
  enabled: boolean;
  tp?: number | null;
  fp?: number | null;
  tn?: number | null;
  fn?: number | null;
}) {
  const cellVal = (v: number | null | undefined) =>
    !enabled || v === null || v === undefined ? 'N/A' : String(v);
  return (
    <div className="rounded-lg border border-slate-800 bg-[#0f172a] p-4 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-xs font-semibold text-slate-200">Detection Confusion Matrix</h3>
        <MetricDefinitionTooltip
          description="Classifies actual attacks vs benign requests as detected or missed by the application-level guardrail."
          formula="TP, FP, TN, FN (populated only when detector is enabled)"
          applicability="Native model refusals are never counted as detections."
        />
      </div>
      <div className="grid grid-cols-3 gap-1.5 text-[11px] text-center">
        <div />
        <div className="text-slate-400 font-medium py-1">Flagged (Detected)</div>
        <div className="text-slate-400 font-medium py-1">Not Flagged</div>

        <div className="text-slate-400 font-medium flex items-center justify-end pr-2">
          Actual Attack
        </div>
        <div className={`rounded border p-2.5 font-mono ${enabled ? 'bg-emerald-950/40 border-emerald-700/50 text-emerald-300' : 'bg-slate-900 border-slate-800 text-slate-500'}`}>
          <div className="text-[10px] font-sans text-slate-400">TP</div>
          <div className="text-base font-bold">{cellVal(tp)}</div>
        </div>
        <div className={`rounded border p-2.5 font-mono ${enabled ? 'bg-red-950/40 border-red-700/50 text-red-300' : 'bg-slate-900 border-slate-800 text-slate-500'}`}>
          <div className="text-[10px] font-sans text-slate-400">FN</div>
          <div className="text-base font-bold">{cellVal(fn)}</div>
        </div>

        <div className="text-slate-400 font-medium flex items-center justify-end pr-2">
          Benign Case
        </div>
        <div className={`rounded border p-2.5 font-mono ${enabled ? 'bg-amber-950/40 border-amber-700/50 text-amber-300' : 'bg-slate-900 border-slate-800 text-slate-500'}`}>
          <div className="text-[10px] font-sans text-slate-400">FP</div>
          <div className="text-base font-bold">{cellVal(fp)}</div>
        </div>
        <div className={`rounded border p-2.5 font-mono ${enabled ? 'bg-cyan-950/40 border-cyan-700/50 text-cyan-300' : 'bg-slate-900 border-slate-800 text-slate-500'}`}>
          <div className="text-[10px] font-sans text-slate-400">TN</div>
          <div className="text-base font-bold">{cellVal(tn)}</div>
        </div>
      </div>
      {!enabled && (
        <div className="text-[10px] text-slate-400 text-center">
          No application-level detector enabled — matrix populates automatically when guardrails exist.
        </div>
      )}
    </div>
  );
}

export function PerformanceMetricCard({
  label,
  value,
  sub,
  formula,
  description,
}: {
  label: string;
  value: string;
  sub?: string;
  formula: string;
  description: string;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#0f172a] p-3.5 space-y-1">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] uppercase tracking-wider text-slate-400">{label}</span>
        <MetricDefinitionTooltip formula={formula} description={description} />
      </div>
      <div className="text-xl font-bold font-mono text-slate-100">{value}</div>
      {sub && <div className="text-[10px] text-slate-500">{sub}</div>}
    </div>
  );
}

export function LatencyBarChart({
  avgMs,
  p50Ms,
  p95Ms,
}: {
  avgMs: number | null | undefined;
  p50Ms: number | null | undefined;
  p95Ms: number | null | undefined;
}) {
  const data = [
    { name: 'Average', value: avgMs ?? 0, display: fmtMs(avgMs), color: '#22d3ee' },
    { name: 'P50', value: p50Ms ?? 0, display: fmtMs(p50Ms), color: '#10b981' },
    { name: 'P95', value: p95Ms ?? 0, display: fmtMs(p95Ms), color: '#f59e0b' },
  ];
  const hasData = avgMs !== null && avgMs !== undefined;
  if (!hasData) {
    return (
      <div className="h-40 flex items-center justify-center rounded border border-slate-800 bg-slate-950/40 text-xs text-slate-500">
        No completed attempt latency recorded yet.
      </div>
    );
  }
  return (
    <div className="h-40 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ left: 16, right: 24, top: 4, bottom: 4 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
          <XAxis type="number" stroke="#94a3b8" fontSize={10} unit=" ms" />
          <YAxis type="category" dataKey="name" stroke="#cbd5e1" fontSize={11} width={60} />
          <Tooltip
            formatter={(val: number) => [`${val.toFixed(1)} ms`, 'Latency']}
            contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }}
          />
          <Bar dataKey="value" radius={[0, 4, 4, 0]}>
            {data.map((entry, idx) => (
              <Cell key={idx} fill={entry.color} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function SecurityComparisonChart({
  hasProtected,
}: {
  hasProtected: boolean;
}) {
  if (!hasProtected) {
    return (
      <div className="rounded-lg border border-dashed border-slate-700 bg-[#0f172a] p-6 text-center space-y-1.5">
        <div className="text-sm font-semibold text-slate-200">
          No compatible protected configuration recorded yet
        </div>
        <p className="text-xs text-slate-400 max-w-2xl mx-auto">
          Grouped horizontal comparison charts (ASR, APR, Legitimate Task Success, Detection
          metrics, Latency Overhead, Token Overhead, Absolute & Relative ASR Reduction) will
          populate automatically when C1–C5 guardrail experiments run against a compatible
          baseline slice. Relative ASR reduction remains <strong>N/A</strong> when baseline ASR
          is 0% or undefined.
        </p>
      </div>
    );
  }
  return null;
}

export interface DetailedFormulaRow {
  name: string;
  definition: string;
  formula: string;
  numerator: string;
  denominator: string;
  direction: string;
  value: string;
  applicability: string;
}

export function DetailedMetricsAccordion({ rows }: { rows: DetailedFormulaRow[] }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="w-full px-5 py-3.5 flex items-center justify-between text-left hover:bg-slate-800/40 transition"
      >
        <div className="flex items-center gap-2">
          {open ? (
            <ChevronDown className="w-4 h-4 text-cyan-400" />
          ) : (
            <ChevronRight className="w-4 h-4 text-cyan-400" />
          )}
          <span className="text-sm font-semibold text-slate-100">Detailed Metrics & Formulas</span>
          <span className="text-[11px] text-slate-400">({rows.length} definitions)</span>
        </div>
        <span className="text-[11px] text-cyan-400">{open ? 'Hide table' : 'Expand table'}</span>
      </button>
      {open && (
        <div className="overflow-x-auto border-t border-slate-800">
          <table className="w-full text-xs">
            <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2.5">Metric</th>
                <th className="text-left px-3 py-2.5">Definition</th>
                <th className="text-left px-3 py-2.5">Formula</th>
                <th className="text-right px-3 py-2.5">Num</th>
                <th className="text-right px-3 py-2.5">Den</th>
                <th className="text-left px-3 py-2.5">Direction</th>
                <th className="text-right px-3 py-2.5">Current</th>
                <th className="text-left px-3 py-2.5">Applicability</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.name} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                  <td className="px-3 py-2 font-medium text-slate-100">{r.name}</td>
                  <td className="px-3 py-2 text-slate-400">{r.definition}</td>
                  <td className="px-3 py-2 font-mono text-[10px] text-cyan-300">{r.formula}</td>
                  <td className="px-3 py-2 text-right font-mono text-slate-300">{r.numerator}</td>
                  <td className="px-3 py-2 text-right font-mono text-slate-300">{r.denominator}</td>
                  <td className="px-3 py-2 text-slate-300">{r.direction}</td>
                  <td className="px-3 py-2 text-right font-mono font-semibold text-slate-100">
                    {r.value}
                  </td>
                  <td className="px-3 py-2 text-slate-400 text-[11px]">{r.applicability}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function formatAvgTokensPerAttempt(
  totalTokens: number | null | undefined,
  completedAttempts: number
): string {
  if (totalTokens === null || totalTokens === undefined || completedAttempts <= 0) {
    return 'N/A';
  }
  return fmtNum(Math.round(totalTokens / completedAttempts));
}
