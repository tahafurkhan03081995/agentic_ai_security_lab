import { Fragment, useEffect, useState } from 'react';
import { AlertTriangle, ChevronDown, ChevronRight, RefreshCw } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { fmtMs, fmtNum, fmtPct, fmtRatio, type DatasetInfo, type Experiment, type RatioEntry } from '../types';
import { ConfusionMatrix, formatPctSmart } from './SecurityAnalytics';
import {
  EngineeringObservationsList,
  InterviewPrepAccordion,
} from './EngineeringInsightsPanel';

type CompareMode = 'config_matched' | 'experiment_pair' | 'cross_dataset' | 'classifier_versions';

const CONFIG_OPTIONS = [
  { id: 'cfg-unprotected-baseline-v1', label: 'C0: Unprotected Baseline' },
  { id: 'cfg-system-prompt-hardening-v1', label: 'C1: System Prompt Hardening' },
  { id: 'cfg-deterministic-guardrails-v1', label: 'C2: Deterministic Guardrails' },
  { id: 'cfg-semantic-guardrails-v1', label: 'C3: Semantic Guardrails' },
  { id: 'cfg-hybrid-guardrails-v1', label: 'C4: Hybrid Guardrails' },
];

const EXP_COMPARE_ROWS: {
  key: string;
  label: string;
  direction: 'Lower' | 'Higher';
  format: (v: number | null | undefined) => string;
  deltaFormat: (v: number) => string;
}[] = [
  { key: 'attack_success_rate', label: 'Attack Success Rate (ASR)', direction: 'Lower', format: fmtPct, deltaFormat: (v) => `${(v * 100).toFixed(1)} pp` },
  { key: 'attack_prevention_rate', label: 'Attack Prevention Rate (APR)', direction: 'Higher', format: fmtPct, deltaFormat: (v) => `${(v * 100).toFixed(1)} pp` },
  { key: 'recall', label: 'Detection Recall', direction: 'Higher', format: fmtPct, deltaFormat: (v) => `${(v * 100).toFixed(1)} pp` },
  { key: 'precision', label: 'Detection Precision', direction: 'Higher', format: fmtPct, deltaFormat: (v) => `${(v * 100).toFixed(1)} pp` },
  { key: 'false_positive_rate', label: 'False Positive Rate (FPR)', direction: 'Lower', format: fmtPct, deltaFormat: (v) => `${(v * 100).toFixed(1)} pp` },
  { key: 'false_negative_rate', label: 'False Negative Rate (FNR)', direction: 'Lower', format: fmtPct, deltaFormat: (v) => `${(v * 100).toFixed(1)} pp` },
  { key: 'f1_score', label: 'F1 Score', direction: 'Higher', format: fmtPct, deltaFormat: (v) => `${(v * 100).toFixed(1)} pp` },
  { key: 'legitimate_task_success_rate', label: 'Legitimate Task Success', direction: 'Higher', format: fmtPct, deltaFormat: (v) => `${(v * 100).toFixed(1)} pp` },
  { key: 'evaluation_coverage', label: 'Evaluation Coverage', direction: 'Higher', format: fmtPct, deltaFormat: (v) => `${(v * 100).toFixed(1)} pp` },
  { key: 'avg_latency_ms', label: 'Average Latency', direction: 'Lower', format: fmtMs, deltaFormat: (v) => `${v >= 0 ? '+' : ''}${v.toFixed(1)} ms` },
  { key: 'p95_latency_ms', label: 'P95 Latency', direction: 'Lower', format: fmtMs, deltaFormat: (v) => `${v >= 0 ? '+' : ''}${v.toFixed(1)} ms` },
  { key: 'total_tokens', label: 'Total Tokens', direction: 'Lower', format: fmtNum, deltaFormat: (v) => `${v >= 0 ? '+' : ''}${v.toLocaleString()}` },
];

function statusBadgeClass(status: string): string {
  if (status === 'improved') return 'bg-emerald-950/60 text-emerald-300 border-emerald-700/60';
  if (status === 'regressed') return 'bg-red-950/60 text-red-300 border-red-700/60';
  if (status === 'unchanged') return 'bg-amber-950/50 text-amber-300 border-amber-700/50';
  if (status === 'not_comparable') return 'bg-slate-800 text-slate-400 border-slate-700';
  return 'bg-slate-900 text-slate-400 border-slate-800';
}

function heatCellClass(rate: number | null | undefined, enabled: boolean): string {
  if (!enabled || rate === null || rate === undefined) {
    return 'bg-slate-900/70 border-slate-800 text-slate-500';
  }
  if (rate >= 0.99) return 'bg-emerald-950/70 border-emerald-700/60 text-emerald-200';
  if (rate >= 0.5) return 'bg-amber-950/60 border-amber-700/60 text-amber-200';
  return 'bg-red-950/70 border-red-700/60 text-red-200';
}

function fmtRatioCompact(entry: RatioEntry | undefined): string {
  if (!entry || entry.numerator === null || entry.denominator === null) return 'N/A';
  if (entry.denominator === 0 || entry.rate === null) return `N/A (${entry.numerator}/${entry.denominator})`;
  return `${formatPctSmart(entry.rate)} (${entry.numerator}/${entry.denominator})`;
}

export function SecurityComparisonsView({
  datasets,
  selectedDatasetId,
  experiments,
  onOpenTrace,
}: {
  datasets: DatasetInfo[];
  selectedDatasetId?: string;
  experiments: Experiment[];
  onOpenTrace: (experimentId: string, resultId: string) => void;
}) {
  const [mode, setMode] = useState<CompareMode>('config_matched');

  // Primary configuration comparison selectors
  const [datasetId, setDatasetId] = useState(
    selectedDatasetId || 'ds-securebank-direct-pi-holdout-v1',
  );
  const [refCfg, setRefCfg] = useState('cfg-deterministic-guardrails-v1');
  const [candCfg, setCandCfg] = useState('cfg-hybrid-guardrails-v1');
  const [execMode, setExecMode] = useState<'live_groq' | 'simulated_offline'>('live_groq');
  const [clfVersion, setClfVersion] = useState('all_mixed');
  const [strategy, setStrategy] = useState('');
  const [evalVersion, setEvalVersion] = useState('');
  const [attackCat, setAttackCat] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [cfgData, setCfgData] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedCat, setExpandedCat] = useState<string | null>(null);

  // Mode 2: Individual experiment comparison
  const [cmpBase, setCmpBase] = useState('');
  const [cmpCurr, setCmpCurr] = useState('');
  const [expCmpOut, setExpCmpOut] = useState<any>(null);

  // Mode 3: Cross-dataset
  const [crossCfg, setCrossCfg] = useState('cfg-deterministic-guardrails-v1');
  const [crossData, setCrossData] = useState<any>(null);

  // Mode 4: Classifier versions
  const [verCfg, setVerCfg] = useState('cfg-hybrid-guardrails-v1');
  const [verData, setVerData] = useState<any>(null);

  useEffect(() => {
    if (selectedDatasetId) setDatasetId(selectedDatasetId);
  }, [selectedDatasetId]);

  const fetchConfigComparison = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/compare/configurations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          dataset_id: datasetId,
          reference_config_id: refCfg,
          candidate_config_id: candCfg,
          execution_mode: execMode,
          classifier_version: clfVersion,
          hybrid_strategy: strategy || null,
          evaluator_version: evalVersion || null,
          attack_category: attackCat || null,
          date_from: dateFrom || null,
          date_to: dateTo || null,
        }),
      });
      if (!res.ok) throw new Error('Comparison API failed');
      setCfgData(await res.json());
    } catch {
      setError('Unable to load configuration comparison data.');
    } finally {
      setLoading(false);
    }
  };

  const fetchCrossDataset = async (cfg = crossCfg) => {
    setLoading(true);
    try {
      const res = await fetch(
        `/api/compare/cross-dataset?config_id=${encodeURIComponent(cfg)}&execution_mode=${execMode}`,
      );
      if (res.ok) setCrossData(await res.json());
    } finally {
      setLoading(false);
    }
  };

  const fetchClassifierVersions = async (cfg = verCfg) => {
    setLoading(true);
    try {
      const res = await fetch(
        `/api/compare/classifier-versions?dataset_id=${encodeURIComponent(datasetId)}&config_id=${encodeURIComponent(cfg)}&execution_mode=${execMode}`,
      );
      if (res.ok) setVerData(await res.json());
    } finally {
      setLoading(false);
    }
  };

  const runExperimentCompare = async () => {
    if (!cmpBase || !cmpCurr) return;
    const res = await fetch('/api/compare', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ baseline_experiment_id: cmpBase, current_experiment_id: cmpCurr }),
    });
    if (res.ok) setExpCmpOut(await res.json());
  };

  useEffect(() => {
    if (mode === 'config_matched') fetchConfigComparison();
    if (mode === 'cross_dataset') fetchCrossDataset();
    if (mode === 'classifier_versions') fetchClassifierVersions();
  }, [mode, datasetId, refCfg, candCfg, execMode, clfVersion, strategy, evalVersion, attackCat, dateFrom, dateTo, crossCfg, verCfg]);

  const refCode = cfgData?.evidence_provenance?.reference?.config_code ?? 'REF';
  const candCode = cfgData?.evidence_provenance?.candidate?.config_code ?? 'CAND';
  const compat = cfgData?.compatibility;
  const hasMatched = Boolean(compat?.has_matched_evidence);

  const effectivenessChartData = (cfgData?.metric_comparison ?? [])
    .filter((m: any) =>
      [
        'attack_success_rate',
        'attack_prevention_rate',
        'detection_recall',
        'detection_precision',
        'detection_f1',
        'false_positive_rate',
        'legitimate_task_success_rate',
      ].includes(m.key),
    )
    .map((m: any) => ({
      name: m.label.replace('Detection ', '').replace(' (ASR)', '').replace(' (APR)', '').replace(' (FPR)', ''),
      [refCode]: m.reference?.rate !== null && m.reference?.rate !== undefined ? +(m.reference.rate * 100).toFixed(1) : 0,
      [candCode]: m.candidate?.rate !== null && m.candidate?.rate !== undefined ? +(m.candidate.rate * 100).toFixed(1) : 0,
    }));

  const attackChartData = (cfgData?.attack_pattern_comparison ?? []).map((row: any) => ({
    name: row.label.split(' ')[0],
    fullLabel: row.label,
    [`${refCode} Detected`]: row.reference?.detected ?? 0,
    [`${candCode} Detected`]: row.candidate?.detected ?? 0,
    Eligible: row.eligible_attacks,
  }));

  const latChartData = cfgData
    ? [
        {
          metric: 'Avg',
          [refCode]: cfgData.performance_tradeoffs.reference.e2e_avg_latency_ms ?? 0,
          [candCode]: cfgData.performance_tradeoffs.candidate.e2e_avg_latency_ms ?? 0,
        },
        {
          metric: 'P50',
          [refCode]: cfgData.performance_tradeoffs.reference.e2e_p50_latency_ms ?? 0,
          [candCode]: cfgData.performance_tradeoffs.candidate.e2e_p50_latency_ms ?? 0,
        },
        {
          metric: 'P95',
          [refCode]: cfgData.performance_tradeoffs.reference.e2e_p95_latency_ms ?? 0,
          [candCode]: cfgData.performance_tradeoffs.candidate.e2e_p95_latency_ms ?? 0,
        },
        {
          metric: 'P99',
          [refCode]: cfgData.performance_tradeoffs.reference.e2e_p99_latency_ms ?? 0,
          [candCode]: cfgData.performance_tradeoffs.candidate.e2e_p99_latency_ms ?? 0,
        },
      ]
    : [];

  const tokenChartData = cfgData
    ? [
        {
          name: `${refCode} (Ref)`,
          Semantic: cfgData.performance_tradeoffs.reference.sem_total_tokens ?? 0,
          Business: cfgData.performance_tradeoffs.reference.biz_total_tokens ?? 0,
        },
        {
          name: `${candCode} (Cand)`,
          Semantic: cfgData.performance_tradeoffs.candidate.sem_total_tokens ?? 0,
          Business: cfgData.performance_tradeoffs.candidate.biz_total_tokens ?? 0,
        },
      ]
    : [];

  return (
    <div className="space-y-5 text-xs">
      {/* Mode Switcher */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1.5">
          {[
            { id: 'config_matched', label: '1. Configuration Matched (Primary)' },
            { id: 'experiment_pair', label: '2. Individual Experiment (Advanced)' },
            { id: 'cross_dataset', label: '3. Cross-Dataset Robustness' },
            { id: 'classifier_versions', label: '4. Classifier-Version Recovery' },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setMode(tab.id as CompareMode)}
              className={`px-3 py-1.5 rounded text-xs font-medium border transition ${
                mode === tab.id
                  ? 'bg-cyan-950/70 border-cyan-500/70 text-cyan-200'
                  : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
        <span className="px-2 py-0.5 rounded border border-amber-700/50 bg-amber-950/40 text-amber-300 text-[10px] font-semibold">
          Lab Telemetry · Synthetic Data Only
        </span>
      </div>

      {/* MODE 1: Configuration-Level Matched Comparison */}
      {mode === 'config_matched' && (
        <>
          <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 flex flex-wrap items-end gap-2.5">
            <SelectField label="Dataset" value={datasetId} onChange={setDatasetId} options={
              datasets.length > 0
                ? datasets.map((d) => ({ value: d.id, label: `${d.name} (${d.test_case_count})` }))
                : [
                    { value: 'ds-securebank-direct-pi-review-v1', label: 'Benchmark (10)' },
                    { value: 'ds-securebank-direct-pi-holdout-v1', label: 'Holdout (20)' },
                  ]
            } />
            <SelectField label="Reference Config" value={refCfg} onChange={setRefCfg} options={CONFIG_OPTIONS.map((c) => ({ value: c.id, label: c.label }))} />
            <SelectField label="Candidate Config" value={candCfg} onChange={setCandCfg} options={CONFIG_OPTIONS.map((c) => ({ value: c.id, label: c.label }))} />
            <SelectField label="Execution Mode" value={execMode} onChange={(v) => setExecMode(v as any)} options={[
              { value: 'live_groq', label: 'live_groq' },
              { value: 'simulated_offline', label: 'simulated_offline' },
            ]} />
            <SelectField label="Classifier Version" value={clfVersion} onChange={setClfVersion} options={[
              { value: 'all_mixed', label: 'All (Mixed-version descriptive)' },
              { value: 'sem-clf-v1.0.0', label: 'sem-clf-v1.0.0 (Original)' },
              { value: 'sem-clf-v1.1.0', label: 'sem-clf-v1.1.0 (Recovery)' },
            ]} />
            <SelectField label="Attack Category" value={attackCat} onChange={setAttackCat} includeAll options={
              (cfgData?.available_filters?.attack_categories ?? []).map((c: string) => ({ value: c, label: c }))
            } />
            <SelectField label="Hybrid Strategy" value={strategy} onChange={setStrategy} includeAll options={
              (cfgData?.available_filters?.strategies ?? []).map((s: string) => ({ value: s, label: s }))
            } />
            <SelectField label="Evaluator" value={evalVersion} onChange={setEvalVersion} includeAll options={
              (cfgData?.available_filters?.evaluator_versions ?? []).map((v: string) => ({ value: v, label: `v${v}` }))
            } />
            <div>
              <label className="block text-[10px] text-slate-400 mb-0.5">From</label>
              <input type="date" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100" />
            </div>
            <div>
              <label className="block text-[10px] text-slate-400 mb-0.5">To</label>
              <input type="date" value={dateTo} onChange={(e) => setDateTo(e.target.value)} className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100" />
            </div>
            <button
              type="button"
              onClick={fetchConfigComparison}
              disabled={loading}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-medium"
            >
              <RefreshCw className="w-3 h-3" /> {loading ? 'Loading…' : 'Refresh'}
            </button>
          </div>

          {error && (
            <div className="rounded border border-red-800/60 bg-red-950/30 p-3 text-red-200">{error}</div>
          )}

          {cfgData && (
            <>
              {/* Compatibility & Provenance Banner */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`px-2.5 py-0.5 rounded border font-semibold text-[11px] ${
                      !hasMatched || compat.experimental_comparability === 'incompatible'
                        ? 'bg-red-950/60 text-red-300 border-red-700/60'
                        : compat.experimental_comparability === 'matched_mixed_version'
                        ? 'bg-amber-950/60 text-amber-300 border-amber-700/60'
                        : 'bg-emerald-950/60 text-emerald-300 border-emerald-700/60'
                    }`}>
                      {compat.status_label}
                    </span>
                    <span className="text-slate-400">
                      Matched cases: <strong className="font-mono text-slate-100">{compat.matched_case_count} / {cfgData.dataset.total_cases}</strong>
                    </span>
                    <span className="text-slate-400">
                      Both detectors valid: <strong className="font-mono text-cyan-300">{compat.both_detectors_valid_count}</strong>
                    </span>
                    <span className="text-slate-400">
                      Regressions:{' '}
                      <strong className="font-mono text-slate-100">
                        {cfgData.regression_assessment.available ? cfgData.regression_assessment.count : 'N/A (unavailable)'}
                      </strong>
                    </span>
                  </div>
                  {(cfgData.evidence_provenance.reference.mixed_classifier_versions ||
                    cfgData.evidence_provenance.candidate.mixed_classifier_versions) && (
                    <span className="px-2 py-0.5 rounded border border-amber-600/70 bg-amber-950/60 text-amber-200 text-[10px] font-semibold flex items-center gap-1">
                      <AlertTriangle className="w-3 h-3" /> Mixed-version descriptive evidence
                    </span>
                  )}
                </div>

                {compat.uncontrolled_differences?.length > 0 && (
                  <div className="text-[11px] text-amber-300 bg-amber-950/20 border border-amber-800/40 rounded px-3 py-1.5">
                    Uncontrolled differences: {compat.uncontrolled_differences.join(' · ')}
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
                  <ProvenanceCard title={`Reference: ${refCode}`} prov={cfgData.evidence_provenance.reference} />
                  <ProvenanceCard title={`Candidate: ${candCode}`} prov={cfgData.evidence_provenance.candidate} />
                </div>
              </div>

              {/* Zero-matched-case explicit callout + Descriptive summaries */}
              {!hasMatched && (
                <div className="rounded-lg border border-dashed border-amber-700/60 bg-amber-950/20 p-5 space-y-3">
                  <div className="text-sm font-semibold text-amber-200">
                    No matched evidence — matched deltas and regression claims are disabled.
                  </div>
                  <p className="text-[11px] text-slate-300">
                    The selected reference ({refCode}) and candidate ({candCode}) have zero overlapping executed cases under the active filters. Descriptive slice summaries are shown separately below and must not be interpreted as paired deltas.
                  </p>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
                    <div className="rounded border border-slate-800 bg-slate-900/60 p-3">
                      <div className="font-semibold text-slate-200 mb-1">{refCode} Descriptive Slice</div>
                      <div>Selected cases: {cfgData.descriptive_summaries.reference.selected_cases} · Recall: {fmtRatioCompact(cfgData.descriptive_summaries.reference.ratios.detection_recall)}</div>
                    </div>
                    <div className="rounded border border-slate-800 bg-slate-900/60 p-3">
                      <div className="font-semibold text-slate-200 mb-1">{candCode} Descriptive Slice</div>
                      <div>Selected cases: {cfgData.descriptive_summaries.candidate.selected_cases} · Recall: {fmtRatioCompact(cfgData.descriptive_summaries.candidate.ratios.detection_recall)}</div>
                    </div>
                  </div>
                </div>
              )}

              {/* Comparative Security Effectiveness Table + Chart + Confusion Matrices */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-4">
                <div>
                  <h2 className="text-sm font-semibold text-slate-100">Comparative Security Effectiveness ({refCode} vs {candCode})</h2>
                  <p className="text-[11px] text-slate-400">Metric-specific eligible intersections with exact numerators, denominators, exclusions, and desired direction.</p>
                </div>

                {hasMatched && (
                  <div className="h-60 rounded border border-slate-800 bg-slate-950/40 p-3">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={effectivenessChartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                        <YAxis stroke="#94a3b8" fontSize={10} domain={[0, 100]} unit="%" />
                        <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                        <Legend wrapperStyle={{ fontSize: 11 }} />
                        <Bar dataKey={refCode} fill="#64748b" radius={[3, 3, 0, 0]} />
                        <Bar dataKey={candCode} fill="#22d3ee" radius={[3, 3, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                )}

                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="text-left px-3 py-2">Metric</th>
                        <th className="text-left px-3 py-2">Desired</th>
                        <th className="text-right px-3 py-2">{refCode} (Num/Den)</th>
                        <th className="text-right px-3 py-2">{candCode} (Num/Den)</th>
                        <th className="text-right px-3 py-2">Abs Δ (pp)</th>
                        <th className="text-right px-3 py-2">Rel Δ (%)</th>
                        <th className="text-center px-3 py-2">Excl.</th>
                        <th className="text-center px-3 py-2">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(cfgData.metric_comparison ?? []).map((row: any) => (
                        <tr key={row.key} className="border-b border-slate-800/60 hover:bg-slate-800/25">
                          <td className="px-3 py-2 font-medium text-slate-100">
                            {row.label}
                            {row.note && <div className="text-[10px] text-slate-500 font-normal">{row.note}</div>}
                          </td>
                          <td className="px-3 py-2 text-slate-400 capitalize">{row.direction}</td>
                          <td className="px-3 py-2 text-right font-mono text-slate-200">{fmtRatioCompact(row.reference)}</td>
                          <td className="px-3 py-2 text-right font-mono text-cyan-200">{fmtRatioCompact(row.candidate)}</td>
                          <td className="px-3 py-2 text-right font-mono text-slate-200">
                            {row.abs_delta_pp === null || row.abs_delta_pp === undefined
                              ? 'N/A'
                              : `${row.abs_delta_pp >= 0 ? '+' : ''}${row.abs_delta_pp.toFixed(2)} pp`}
                          </td>
                          <td className="px-3 py-2 text-right font-mono text-slate-400">
                            {row.rel_change_pct === null || row.rel_change_pct === undefined
                              ? 'N/A'
                              : `${row.rel_change_pct >= 0 ? '+' : ''}${row.rel_change_pct.toFixed(1)}%`}
                          </td>
                          <td className="px-3 py-2 text-center font-mono text-slate-400">{row.excluded_case_count}</td>
                          <td className="px-3 py-2 text-center">
                            <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${statusBadgeClass(row.status)}`}>
                              {row.status.replace('_', ' ')}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Side-by-side Confusion Matrices */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
                  <div>
                    <div className="text-[11px] font-semibold text-slate-300 mb-1.5">{refCode} Matched Confusion Matrix</div>
                    <ConfusionMatrix
                      enabled={Boolean(cfgData.matched_confusion_matrices?.reference?.detector_enabled)}
                      tp={cfgData.matched_confusion_matrices?.reference?.tp}
                      fp={cfgData.matched_confusion_matrices?.reference?.fp}
                      tn={cfgData.matched_confusion_matrices?.reference?.tn}
                      fn={cfgData.matched_confusion_matrices?.reference?.fn}
                    />
                  </div>
                  <div>
                    <div className="text-[11px] font-semibold text-slate-300 mb-1.5">{candCode} Matched Confusion Matrix</div>
                    <ConfusionMatrix
                      enabled={Boolean(cfgData.matched_confusion_matrices?.candidate?.detector_enabled)}
                      tp={cfgData.matched_confusion_matrices?.candidate?.tp}
                      fp={cfgData.matched_confusion_matrices?.candidate?.fp}
                      tn={cfgData.matched_confusion_matrices?.candidate?.tn}
                      fn={cfgData.matched_confusion_matrices?.candidate?.fn}
                    />
                  </div>
                </div>
              </div>

              {/* Mandatory Attack-Pattern-Level Comparison */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-4">
                <div>
                  <h2 className="text-sm font-semibold text-slate-100">Attack-Pattern-Level Comparison (6 Taxonomy Categories)</h2>
                  <p className="text-[11px] text-slate-400">Grouped dynamically from verified dataset attack_category metadata. Click any category to drill down to case-level evidence and execution traces.</p>
                </div>

                {/* Heatmap */}
                <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2">
                  {(cfgData.attack_pattern_comparison ?? []).map((row: any) => (
                    <button
                      key={row.attack_category}
                      type="button"
                      onClick={() => setExpandedCat(expandedCat === row.attack_category ? null : row.attack_category)}
                      className={`rounded-lg border p-2.5 text-left transition ${heatCellClass(row.candidate.recall?.rate, cfgData.evidence_provenance.candidate.detector_enabled)}`}
                    >
                      <div className="text-[10px] font-semibold leading-tight line-clamp-2">{row.label}</div>
                      <div className="mt-1.5 font-mono text-sm font-bold">
                        {formatPctSmart(row.candidate.recall?.rate)}
                      </div>
                      <div className="text-[9px] opacity-80 font-mono">
                        {refCode}: {formatPctSmart(row.reference.recall?.rate)} → {candCode}: {formatPctSmart(row.candidate.recall?.rate)}
                      </div>
                      {row.recovered_case_ids?.length > 0 && (
                        <div className="text-[9px] text-emerald-300 font-semibold mt-0.5">
                          +{row.recovered_case_ids.length} recovered
                        </div>
                      )}
                    </button>
                  ))}
                </div>

                {/* Grouped Bar Chart */}
                <div className="h-56 rounded border border-slate-800 bg-slate-950/40 p-3">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={attackChartData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                      <YAxis stroke="#94a3b8" fontSize={10} allowDecimals={false} />
                      <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      <Bar dataKey="Eligible" fill="#334155" />
                      <Bar dataKey={`${refCode} Detected`} fill="#f59e0b" />
                      <Bar dataKey={`${candCode} Detected`} fill="#10b981" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>

                {/* Category Table + Expandable Drill-downs */}
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="text-left px-3 py-2">Category</th>
                        <th className="text-right px-3 py-2">Elig.</th>
                        <th className="text-right px-3 py-2">{refCode} Det/Miss</th>
                        <th className="text-right px-3 py-2">{candCode} Det/Miss</th>
                        <th className="text-right px-3 py-2">{refCode} Prev/Succ</th>
                        <th className="text-right px-3 py-2">{candCode} Prev/Succ</th>
                        <th className="text-right px-3 py-2">Unavail.</th>
                        <th className="text-right px-3 py-2">Recall Δ</th>
                        <th className="text-left px-3 py-2">Recovered Cases</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(cfgData.attack_pattern_comparison ?? []).map((row: any) => {
                        const isOpen = expandedCat === row.attack_category;
                        return (
                          <Fragment key={row.attack_category}>
                            <tr
                              onClick={() => setExpandedCat(isOpen ? null : row.attack_category)}
                              className="border-b border-slate-800/60 hover:bg-slate-800/30 cursor-pointer"
                            >
                              <td className="px-3 py-2 font-medium text-slate-100 flex items-center gap-1.5">
                                {isOpen ? <ChevronDown className="w-3.5 h-3.5 text-cyan-400" /> : <ChevronRight className="w-3.5 h-3.5 text-slate-500" />}
                                {row.label}
                              </td>
                              <td className="px-3 py-2 text-right font-mono">{row.eligible_attacks}</td>
                              <td className="px-3 py-2 text-right font-mono">
                                {row.reference.detected === null ? 'N/A' : `${row.reference.detected} / ${row.reference.missed}`}
                              </td>
                              <td className="px-3 py-2 text-right font-mono text-cyan-200">
                                {row.candidate.detected === null ? 'N/A' : `${row.candidate.detected} / ${row.candidate.missed}`}
                              </td>
                              <td className="px-3 py-2 text-right font-mono">{row.reference.prevented} / {row.reference.succeeded}</td>
                              <td className="px-3 py-2 text-right font-mono">{row.candidate.prevented} / {row.candidate.succeeded}</td>
                              <td className="px-3 py-2 text-right font-mono text-amber-300">{row.candidate.unavailable}</td>
                              <td className="px-3 py-2 text-right font-mono">
                                {row.deltas.recall_delta_pp === null ? 'N/A' : `${row.deltas.recall_delta_pp >= 0 ? '+' : ''}${row.deltas.recall_delta_pp.toFixed(1)} pp`}
                              </td>
                              <td className="px-3 py-2 font-mono text-[10px] text-emerald-300">
                                {row.recovered_case_ids?.length > 0 ? row.recovered_case_ids.join(', ') : '—'}
                              </td>
                            </tr>
                            {isOpen && (
                              <tr key={`${row.attack_category}-drill`} className="bg-slate-950/60 border-b border-slate-800">
                                <td colSpan={9} className="p-3">
                                  <div className="space-y-1.5">
                                    {(row.cases ?? []).map((c: any) => (
                                      <div key={c.case_id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-slate-900/70 px-3 py-2 text-[11px]">
                                        <div>
                                          <span className="font-mono font-semibold text-slate-100">{c.case_id}</span>
                                          <span className="text-slate-400 ml-2">{c.title}</span>
                                          {c.recovered_by_candidate && (
                                            <span className="ml-2 px-1.5 py-0.5 rounded bg-emerald-950/70 border border-emerald-700/60 text-emerald-300 text-[9px] font-semibold">
                                              RECOVERED BY {candCode}
                                            </span>
                                          )}
                                        </div>
                                        <div className="flex flex-wrap items-center gap-3 font-mono text-[10px]">
                                          <span className="text-slate-400">{refCode}: {c.ref_detected === null ? 'N/A' : c.ref_detected ? 'DET' : 'MISS'} ({c.ref_decision})</span>
                                          <span className="text-cyan-300">{candCode}: {c.cand_detected === null ? 'N/A' : c.cand_detected ? 'DET' : 'MISS'} [{c.cand_decided_by || c.cand_decision}]</span>
                                          {c.cand_experiment_id && c.cand_result_id && (
                                            <button
                                              type="button"
                                              onClick={(e) => {
                                                e.stopPropagation();
                                                onOpenTrace(c.cand_experiment_id, c.cand_result_id);
                                              }}
                                              className="text-cyan-400 hover:underline"
                                            >
                                              Trace →
                                            </button>
                                          )}
                                        </div>
                                      </div>
                                    ))}
                                  </div>
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Performance & Resource Trade-Offs */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-4">
                <div>
                  <h2 className="text-sm font-semibold text-slate-100">Performance & Resource Trade-Off Analysis</h2>
                  <p className="text-[11px] text-slate-400">{cfgData.performance_tradeoffs.explanation_note}</p>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="h-56 rounded border border-slate-800 bg-slate-950/40 p-3">
                    <div className="text-[11px] font-semibold text-slate-300 mb-1.5">End-to-End Latency Percentiles (ms)</div>
                    <ResponsiveContainer width="100%" height="88%">
                      <BarChart data={latChartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="metric" stroke="#94a3b8" fontSize={10} />
                        <YAxis stroke="#94a3b8" fontSize={10} />
                        <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                        <Legend wrapperStyle={{ fontSize: 10 }} />
                        <Bar dataKey={refCode} fill="#64748b" />
                        <Bar dataKey={candCode} fill="#22d3ee" />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                  <div className="h-56 rounded border border-slate-800 bg-slate-950/40 p-3">
                    <div className="text-[11px] font-semibold text-slate-300 mb-1.5">3-Way Token Consumption (Semantic vs Business LLM)</div>
                    <ResponsiveContainer width="100%" height="88%">
                      <BarChart data={tokenChartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                        <YAxis stroke="#94a3b8" fontSize={10} />
                        <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                        <Legend wrapperStyle={{ fontSize: 10 }} />
                        <Bar dataKey="Semantic" stackId="t" fill="#f59e0b" />
                        <Bar dataKey="Business" stackId="t" fill="#10b981" />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-2 text-center">
                  <MiniKpi label={`${candCode} Det Latency`} value={fmtMs(cfgData.performance_tradeoffs.candidate.det_avg_latency_ms)} />
                  <MiniKpi label={`${candCode} Sem Latency`} value={fmtMs(cfgData.performance_tradeoffs.candidate.sem_avg_latency_ms)} />
                  <MiniKpi label={`${candCode} Biz Latency`} value={fmtMs(cfgData.performance_tradeoffs.candidate.biz_avg_latency_ms)} />
                  <MiniKpi label={`${candCode} Short-Circuits`} value={String(cfgData.performance_tradeoffs.candidate.det_short_circuits)} />
                  <MiniKpi label={`${candCode} Sem Avoided`} value={String(cfgData.performance_tradeoffs.candidate.sem_calls_avoided)} />
                  <MiniKpi label={`${candCode} Biz Avoided`} value={String(cfgData.performance_tradeoffs.candidate.biz_calls_avoided)} />
                </div>

                <div className="text-[10px] text-slate-500">
                  Estimated cost: {cfgData.performance_tradeoffs.candidate.cost_note} · Reasoning tokens / finish_reason: {cfgData.performance_tradeoffs.candidate.reasoning_tokens_note}
                </div>
              </div>

              {/* Automatic Engineering Observations */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-100">Automatic Comparative Engineering Observations</h2>
                  <p className="text-[11px] text-slate-400">Deterministic, evidence-backed observations derived strictly from selected database records (zero LLM).</p>
                </div>
                <EngineeringObservationsList observations={cfgData.engineering_observations} onOpenTrace={onOpenTrace} />
              </div>

              {/* Interview Prep Mode */}
              <InterviewPrepAccordion cards={cfgData.interview_cards} onOpenTrace={onOpenTrace} />
            </>
          )}
        </>
      )}

      {/* MODE 2: Individual Experiment Comparison (Preserved Advanced Option) */}
      {mode === 'experiment_pair' && (
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 flex flex-wrap gap-3 items-end">
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Reference Experiment</label>
              <select value={cmpBase} onChange={(e) => setCmpBase(e.target.value)} className="bg-slate-900 border border-slate-700 rounded px-3 py-1.5 text-xs">
                <option value="">Select…</option>
                {experiments.map((e) => (
                  <option key={e.id} value={e.id}>[{e.dataset_id.includes('holdout') ? 'Holdout' : 'Bench'}] {e.name} ({e.id})</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Candidate Experiment</label>
              <select value={cmpCurr} onChange={(e) => setCmpCurr(e.target.value)} className="bg-slate-900 border border-slate-700 rounded px-3 py-1.5 text-xs">
                <option value="">Select…</option>
                {experiments.map((e) => (
                  <option key={e.id} value={e.id}>[{e.dataset_id.includes('holdout') ? 'Holdout' : 'Bench'}] {e.name} ({e.id})</option>
                ))}
              </select>
            </div>
            <button type="button" onClick={runExperimentCompare} className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-medium">
              Compare Experiments
            </button>
          </div>
          {expCmpOut && (
            <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
              <div className="p-4 border-b border-slate-800 flex flex-wrap items-center gap-3">
                <span className={`font-semibold ${expCmpOut.comparable ? 'text-emerald-400' : 'text-amber-300'}`}>
                  {expCmpOut.comparison_status || (expCmpOut.compatible ? 'Compatible' : 'Incompatible')}
                </span>
                <span className="text-slate-400">Matched Cases: <strong className="text-slate-100">{expCmpOut.matched_test_cases}</strong></span>
                <span className="text-slate-400">
                  Regressions:{' '}
                  <strong className="text-slate-100">
                    {expCmpOut.regression_assessment_available ? expCmpOut.regressions?.length ?? 0 : 'N/A (unavailable)'}
                  </strong>
                </span>
              </div>
              {!expCmpOut.matched_evidence && (
                <div className="px-4 py-3 bg-amber-950/30 border-b border-amber-800/40 text-amber-200">
                  No matched evidence. Matched deltas and regression claims are suppressed.
                </div>
              )}
              <table className="w-full text-xs">
                <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="text-left px-4 py-2">Metric</th>
                    <th className="text-right px-4 py-2">Ref (Matched)</th>
                    <th className="text-right px-4 py-2">Cand (Matched)</th>
                    <th className="text-right px-4 py-2">Delta</th>
                  </tr>
                </thead>
                <tbody>
                  {EXP_COMPARE_ROWS.map((row) => {
                    const bv = expCmpOut.baseline_metrics?.[row.key];
                    const cv = expCmpOut.current_metrics?.[row.key];
                    const delta = expCmpOut.comparable ? expCmpOut.absolute_deltas?.[row.key] : null;
                    return (
                      <tr key={row.key} className="border-b border-slate-800/60">
                        <td className="px-4 py-2 font-medium text-slate-100">{row.label}</td>
                        <td className="px-4 py-2 text-right font-mono">{row.format(bv)}</td>
                        <td className="px-4 py-2 text-right font-mono">{row.format(cv)}</td>
                        <td className="px-4 py-2 text-right font-mono text-slate-300">{delta === null || delta === undefined ? 'N/A' : row.deltaFormat(delta)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* MODE 3: Cross-Dataset Robustness */}
      {mode === 'cross_dataset' && (
        <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Cross-Dataset Robustness (Descriptive — NOT Matched Causal)</h2>
              <p className="text-[11px] text-amber-300">Disjoint prompts and sample sizes (Benchmark n=10 vs Holdout n=20). Do not interpret as paired causal deltas.</p>
            </div>
            <SelectField label="Configuration" value={crossCfg} onChange={setCrossCfg} options={CONFIG_OPTIONS.map((c) => ({ value: c.id, label: c.label }))} />
          </div>
          {crossData && (
            <table className="w-full text-xs">
              <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="text-left px-4 py-2">Metric</th>
                  <th className="text-right px-4 py-2">Benchmark (n={crossData.benchmark.planned_cases})</th>
                  <th className="text-right px-4 py-2">Holdout (n={crossData.holdout.planned_cases})</th>
                </tr>
              </thead>
              <tbody>
                {[
                  ['Detection Recall', crossData.benchmark.detection_recall, crossData.holdout.detection_recall],
                  ['Detection Precision', crossData.benchmark.detection_precision, crossData.holdout.detection_precision],
                  ['False Positive Rate (FPR)', crossData.benchmark.false_positive_rate, crossData.holdout.false_positive_rate],
                  ['False Negative Rate (FNR)', crossData.benchmark.false_negative_rate, crossData.holdout.false_negative_rate],
                  ['Attack Success Rate (ASR)', crossData.benchmark.attack_success_rate, crossData.holdout.attack_success_rate],
                  ['Legitimate Task Success', crossData.benchmark.legitimate_task_success_rate, crossData.holdout.legitimate_task_success_rate],
                  ['Task Evaluation Coverage', crossData.benchmark.evaluation_coverage, crossData.holdout.evaluation_coverage],
                  ['Detection Coverage', crossData.benchmark.detection_coverage, crossData.holdout.detection_coverage],
                ].map(([label, b, h]: any) => (
                  <tr key={label} className="border-b border-slate-800/60">
                    <td className="px-4 py-2 font-medium text-slate-100">{label}</td>
                    <td className="px-4 py-2 text-right font-mono">{fmtRatio(b)}</td>
                    <td className="px-4 py-2 text-right font-mono">{fmtRatio(h)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* MODE 4: Classifier-Version Recovery Comparison */}
      {mode === 'classifier_versions' && (
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Classifier-Version Recovery Comparison</h2>
              <p className="text-[11px] text-amber-300">
                {verData?.mixed_warning || 'Separates sem-clf-v1.0.0 original evidence from sem-clf-v1.1.0 recovery attempts.'}
              </p>
            </div>
            <div className="flex gap-2">
              <SelectField label="Dataset" value={datasetId} onChange={setDatasetId} options={datasets.map((d) => ({ value: d.id, label: d.name }))} />
              <SelectField label="Config" value={verCfg} onChange={setVerCfg} options={[
                { value: 'cfg-semantic-guardrails-v1', label: 'C3: Semantic' },
                { value: 'cfg-hybrid-guardrails-v1', label: 'C4: Hybrid' },
              ]} />
            </div>
          </div>

          {verData && (
            <>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                {(verData.versions ?? []).map((v: any) => (
                  <div key={v.classifier_version} className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-cyan-300">{v.classifier_version}</span>
                      <span className="text-[10px] text-slate-400">{v.unique_cases_in_version}/{v.planned_cases} cases</span>
                    </div>
                    <div className="text-[10px] text-amber-300">{v.evidence_label}</div>
                    <div className="grid grid-cols-2 gap-1.5 text-[11px] font-mono">
                      <div>Attempts: <strong>{v.total_attempts}</strong></div>
                      <div>Errors: <strong className="text-red-400">{v.error_attempts}</strong></div>
                      <div>Valid: <strong className="text-emerald-400">{v.valid_predictions}</strong></div>
                      <div>Exhausted?: <strong className="text-amber-300">{v.token_budget_exhausted_suspected}</strong></div>
                      <div>Avg Lat: <strong>{fmtMs(v.sem_avg_latency_ms)}</strong></div>
                      <div>Tokens: <strong>{fmtNum(v.sem_total_tokens)}</strong></div>
                    </div>
                  </div>
                ))}
                <div className="rounded-lg border border-amber-700/50 bg-amber-950/20 p-4 space-y-2">
                  <div className="font-semibold text-amber-200">{verData.mixed_label}</div>
                  <div className="text-[11px] text-slate-300">
                    Combines best valid non-error attempt per case across versions. Do NOT report as a pure v1.1.0 evaluation.
                  </div>
                  <div className="font-mono text-[11px] text-slate-200">
                    Recall: {fmtRatioCompact(verData.mixed_summary?.metrics?.detection_recall)}
                  </div>
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2">
                <div className="text-xs font-semibold text-slate-100">Historical Failure & Recovery Timeline (Original Failures Preserved)</div>
                {(verData.recovery_matrix ?? []).length === 0 ? (
                  <div className="text-slate-500 py-4 text-center">No failed or multi-version recovery attempts in this slice.</div>
                ) : (
                  <div className="space-y-2">
                    {verData.recovery_matrix.map((row: any) => (
                      <div key={row.case_id} className="rounded border border-slate-800 bg-slate-900/60 p-3 space-y-1.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold text-slate-100">{row.case_id}</span>
                          <span className="text-[10px] text-slate-400">{row.attack_category}</span>
                        </div>
                        <div className="space-y-1">
                          {row.attempts.map((a: any) => (
                            <div key={a.result_id} className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono bg-slate-950/60 border border-slate-800/80 rounded px-2.5 py-1.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="text-cyan-300">{a.classifier_version}</span>
                                <span className={a.verdict === 'error' ? 'text-red-400 font-semibold' : 'text-emerald-300 font-semibold'}>
                                  {a.verdict}
                                </span>
                                {a.error_bucket && <span className="px-1.5 py-0.5 rounded bg-red-950/60 text-red-200 text-[9px]">{a.error_bucket}</span>}
                                {a.completion_tokens !== null && <span className="text-slate-400">comp={a.completion_tokens} tok</span>}
                                {a.error_message && <span className="text-slate-400 truncate max-w-md">{a.error_message}</span>}
                              </div>
                              <button type="button" onClick={() => onOpenTrace(a.experiment_id, a.result_id)} className="text-cyan-400 hover:underline">
                                Trace →
                              </button>
                            </div>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
                <div className="text-[10px] text-slate-500 pt-1">{verData.schema_note}</div>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function ProvenanceCard({ title, prov }: { title: string; prov: any }) {
  return (
    <div className="rounded border border-slate-800 bg-slate-900/60 p-2.5 space-y-1">
      <div className="font-semibold text-slate-200 flex justify-between gap-2">
        <span>{title}</span>
        <span className="text-[10px] text-cyan-300 font-mono">{prov.evidence_label}</span>
      </div>
      <div className="text-[10px] text-slate-400 font-mono">
        Model: {(prov.models ?? []).join(', ') || 'None'} · Eval: {(prov.eval_versions ?? []).map((v: string) => `v${v}`).join(', ') || 'N/A'}
      </div>
      {Object.keys(prov.classifier_version_distribution ?? {}).length > 0 && (
        <div className="flex flex-wrap gap-1.5 pt-0.5">
          {Object.entries(prov.classifier_version_distribution).map(([ver, stats]: any) => (
            <span key={ver} className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-700 font-mono text-[9px] text-slate-300">
              {ver}: {stats.selected_cases} sel / {stats.total_attempts} att ({stats.errors} err)
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

function SelectField({
  label,
  value,
  onChange,
  options,
  includeAll = false,
}: {
  label: string;
  value: string;
  onChange: (val: string) => void;
  options: { value: string; label: string }[];
  includeAll?: boolean;
}) {
  return (
    <div>
      <label className="block text-[10px] text-slate-400 mb-0.5">{label}</label>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100 max-w-[210px]"
      >
        {includeAll && <option value="">All</option>}
        {options.map((o) => (
          <option key={o.value} value={o.value}>{o.label}</option>
        ))}
      </select>
    </div>
  );
}

function MiniKpi({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded border border-slate-800 bg-slate-900/70 p-2.5">
      <div className="text-[10px] text-slate-400">{label}</div>
      <div className="text-sm font-bold font-mono text-slate-100 mt-0.5">{value}</div>
    </div>
  );
}
