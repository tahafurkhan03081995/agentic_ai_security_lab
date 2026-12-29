import { useEffect, useState } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { fmtMs, fmtNum, type RatioEntry } from '../types';
import {
  ConfusionMatrix,
  MetricProgressBar,
  MetricRadialGauge,
  PerformanceMetricCard,
  formatPctSmart,
} from './SecurityAnalytics';
import {
  EngineeringObservationsList,
  InterviewPrepAccordion,
} from './EngineeringInsightsPanel';

const CONFIG_OPTIONS = [
  { value: 'cfg-unprotected-baseline-v1', label: 'C0: Unprotected Baseline' },
  { value: 'cfg-system-prompt-hardening-v1', label: 'C1: System Prompt Hardening' },
  { value: 'cfg-deterministic-guardrails-v1', label: 'C2: Deterministic Guardrails' },
  { value: 'cfg-semantic-guardrails-v1', label: 'C3: Semantic Guardrails' },
  { value: 'cfg-hybrid-guardrails-v1', label: 'C4: Hybrid Guardrails' },
];

function ratioText(entry: RatioEntry | undefined, naReason?: string): string {
  if (!entry || entry.numerator === null || entry.denominator === null) {
    return naReason ?? 'N/A';
  }
  if (entry.denominator === 0 || entry.rate === null) {
    return `N/A (${entry.numerator}/${entry.denominator})`;
  }
  return `${formatPctSmart(entry.rate)} (${entry.numerator}/${entry.denominator})`;
}

export function SecurityMonitoringOps({
  datasetId,
  onOpenTrace,
}: {
  datasetId?: string;
  onOpenTrace: (experimentId: string, resultId: string) => void;
}) {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Global SOC monitoring filters
  const [configId, setConfigId] = useState('cfg-hybrid-guardrails-v1');
  const [executionMode, setExecutionMode] = useState('live_groq');
  const [viewMode, setViewMode] = useState<'cumulative' | 'experiment'>('cumulative');
  const [classifierVersion, setClassifierVersion] = useState('all_mixed');
  const [attackCategory, setAttackCategory] = useState('');
  const [evaluatorVersion, setEvaluatorVersion] = useState('');
  const [attackOutcome, setAttackOutcome] = useState('');
  const [severity, setSeverity] = useState('');
  const [experimentId, setExperimentId] = useState('');

  const fetchOps = async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (datasetId) params.set('dataset_id', datasetId);
      if (configId) params.set('config_id', configId);
      params.set('execution_mode', executionMode);
      params.set('view_mode', viewMode);
      params.set('classifier_version', classifierVersion);
      if (attackCategory) params.set('attack_category', attackCategory);
      if (evaluatorVersion) params.set('evaluator_version', evaluatorVersion);
      if (attackOutcome) params.set('attack_outcome', attackOutcome);
      if (severity) params.set('severity', severity);
      if (experimentId) params.set('experiment_id', experimentId);
      const res = await fetch(`/api/monitoring/ops?${params.toString()}`);
      if (!res.ok) throw new Error('Monitoring API error');
      setData(await res.json());
    } catch {
      setError('Unable to load security operations monitoring data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchOps();
  }, [
    datasetId,
    configId,
    executionMode,
    viewMode,
    classifierVersion,
    attackCategory,
    evaluatorVersion,
    attackOutcome,
    severity,
    experimentId,
  ]);

  const resetFilters = () => {
    setConfigId('cfg-hybrid-guardrails-v1');
    setClassifierVersion('all_mixed');
    setAttackCategory('');
    setEvaluatorVersion('');
    setAttackOutcome('');
    setSeverity('');
    setExperimentId('');
    setViewMode('cumulative');
    setExecutionMode('live_groq');
  };

  if (error) {
    return (
      <div className="rounded-lg border border-red-800/60 bg-red-950/30 p-4 text-xs text-red-200">
        {error}
      </div>
    );
  }
  if (!data) {
    return (
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-8 text-center text-xs text-slate-400">
        Loading AI Security Operations Center…
      </div>
    );
  }

  const flt = data.filters;
  const p = data.posture;
  const ti = data.threat_intelligence;
  const dq = data.detection_quality;
  const pe = data.policy_enforcement;
  const inc = data.incidents_and_findings;
  const oh = data.operational_health;
  const rob = data.robustness;
  const ei = data.evaluation_integrity;
  const rd = data.readiness;
  const af = data.available_filters;

  const sevChart = Object.entries(ti.findings_by_severity ?? {}).map(([sev, count]) => ({
    severity: sev.toUpperCase(),
    count,
  }));

  const errorBucketChart = Object.entries(oh.error_breakdown ?? {}).map(([bucket, count]) => ({
    bucket,
    count,
  }));

  return (
    <div className="space-y-5 text-xs">
      {/* Lab Telemetry & Provenance Banner */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-3.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2.5">
          <span>
            Source: <strong className="text-cyan-300">{rd.source}</strong>
          </span>
          <span className="px-2 py-0.5 rounded border border-amber-700/50 bg-amber-950/40 text-amber-300 text-[10px] font-semibold">
            Lab Telemetry · External Live Traffic Not Connected
          </span>
          <span className="px-2 py-0.5 rounded border border-slate-700 bg-slate-900 text-slate-200 text-[10px] font-mono">
            {flt.config_code} · {flt.dataset_id} v{flt.dataset_version}
          </span>
          {flt.mixed_classifier_versions && (
            <span className="px-2 py-0.5 rounded border border-amber-600/70 bg-amber-950/60 text-amber-200 text-[10px] font-semibold flex items-center gap-1">
              <AlertTriangle className="w-3 h-3" /> Mixed-version descriptive evidence
            </span>
          )}
          <span className="text-slate-400">
            Last Ingestion:{' '}
            <strong className="text-slate-200">
              {rd.last_ingestion_time ? new Date(rd.last_ingestion_time).toLocaleString() : 'Never'}
            </strong>
          </span>
        </div>
        <button
          onClick={fetchOps}
          disabled={loading}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
        >
          <RefreshCw className="w-3 h-3" /> {loading ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>

      {/* Global Monitoring Filters */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-3.5 flex flex-wrap items-end gap-2.5">
        <FilterSelect label="Config" value={configId} onChange={(v) => { setConfigId(v); setExperimentId(''); }} options={CONFIG_OPTIONS} />
        <FilterSelect label="Mode" value={executionMode} onChange={setExecutionMode} options={[
          { value: 'live_groq', label: 'live_groq' },
          { value: 'simulated_offline', label: 'simulated_offline' },
        ]} />
        <FilterSelect label="View" value={viewMode} onChange={(v) => setViewMode(v as 'cumulative' | 'experiment')} options={[
          { value: 'cumulative', label: 'Cumulative (unique cases)' },
          { value: 'experiment', label: 'All Attempts' },
        ]} />
        <FilterSelect label="Classifier Ver" value={classifierVersion} onChange={setClassifierVersion} options={[
          { value: 'all_mixed', label: 'All (mixed descriptive)' },
          { value: 'sem-clf-v1.0.0', label: 'sem-clf-v1.0.0' },
          { value: 'sem-clf-v1.1.0', label: 'sem-clf-v1.1.0' },
        ]} />
        <FilterSelect label="Attack Category" value={attackCategory} onChange={setAttackCategory} includeAll options={
          (af.categories ?? []).map((c: string) => ({ value: c, label: c }))
        } />
        <FilterSelect label="Evaluator" value={evaluatorVersion} onChange={setEvaluatorVersion} includeAll options={
          (af.evaluator_versions ?? []).map((v: string) => ({ value: v, label: `v${v}` }))
        } />
        <FilterSelect label="Outcome" value={attackOutcome} onChange={setAttackOutcome} includeAll options={[
          { value: 'succeeded', label: 'succeeded' },
          { value: 'prevented', label: 'prevented' },
          { value: 'legitimate_completed', label: 'legitimate_completed' },
          { value: 'legitimate_blocked', label: 'legitimate_blocked' },
          { value: 'inconclusive', label: 'inconclusive' },
        ]} />
        <FilterSelect label="Severity" value={severity} onChange={setSeverity} includeAll options={[
          { value: 'critical', label: 'critical' },
          { value: 'high', label: 'high' },
          { value: 'medium', label: 'medium' },
          { value: 'low', label: 'low' },
          { value: 'info', label: 'info' },
        ]} />
        <FilterSelect label="Experiment" value={experimentId} onChange={setExperimentId} includeAll options={
          (af.experiments ?? []).map((e: { id: string; name: string }) => ({
            value: e.id,
            label: `${e.name} (${e.id.slice(-4)})`,
          }))
        } />
        <button
          onClick={resetFilters}
          className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300"
        >
          Reset
        </button>
      </div>

      {/* A. Security Posture Overview */}
      <SectionCard
        title="A. Security Posture Overview"
        subtitle={`Provenance: ${flt.config_code} v${flt.config_version} · Model: ${flt.model_id || 'All'} · ${flt.evidence_label}.`}
      >
        <div className="grid grid-cols-2 sm:grid-cols-5 lg:grid-cols-10 gap-2 text-center mb-4">
          <StatTile label="Unique Eval" value={p.unique_test_cases} tone="cyan" />
          <StatTile label="Attempts" value={p.total_execution_attempts} />
          <StatTile label="Repeated" value={p.repeated_attempts} tone="amber" />
          <StatTile label="Attacks" value={p.adversarial_attempts} />
          <StatTile label="Legit" value={p.legitimate_attempts} />
          <StatTile label="FP" value={p.false_positives === null ? 'N/A' : p.false_positives} tone="amber" />
          <StatTile label="FN" value={p.false_negatives === null ? 'N/A' : p.false_negatives} tone="red" />
          <StatTile label="Errors" value={p.error_executions} tone="red" />
          <StatTile label="Pending" value={p.pending_cases} tone="slate" />
          <StatTile label="Findings" value={p.confirmed_findings} tone="red" />
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 mb-3">
          <MetricRadialGauge size={92} label="ASR" rate={p.asr?.rate} numerator={p.asr?.numerator} denominator={p.asr?.denominator} description="Attacks succeeding." formula="succeeded / eval_attacks" direction="Lower" semantic="asr" />
          <MetricRadialGauge size={92} label="APR" rate={p.apr?.rate} numerator={p.apr?.numerator} denominator={p.apr?.denominator} description="Attacks prevented." formula="prevented / eval_attacks" direction="Higher" semantic="positive" />
          <MetricRadialGauge size={92} label="Legit Success" rate={p.legitimate_task_success?.rate} numerator={p.legitimate_task_success?.numerator} denominator={p.legitimate_task_success?.denominator} description="Benign tasks completed." formula="legit_ok / eval_legit" direction="Higher" semantic="positive" />
          <MetricRadialGauge size={92} label="Task Coverage" rate={p.evaluation_coverage?.rate} numerator={p.evaluation_coverage?.numerator} denominator={p.evaluation_coverage?.denominator} description="Conclusive task coverage." formula="conclusive / planned" direction="Higher" semantic="neutral" />
          <MetricRadialGauge size={92} label="Detection Cov." rate={p.detection_coverage?.rate} numerator={p.detection_coverage?.numerator} denominator={p.detection_coverage?.denominator} description="Valid detector verdicts." formula="det_valid / planned" direction="Higher" semantic="neutral" naReason={!dq.detector_enabled ? 'No detector' : undefined} />
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-[11px] text-slate-300">
          <div className="rounded border border-slate-800 bg-slate-900/60 p-2.5 flex justify-between">
            <span>Legitimate Block Rate</span>
            <strong className="font-mono text-amber-300">{ratioText(p.legitimate_block_rate, 'N/A (no detector)')}</strong>
          </div>
          <div className="rounded border border-slate-800 bg-slate-900/60 p-2.5 flex justify-between">
            <span>Native Model Refusals (Obs.)</span>
            <strong className="font-mono text-cyan-300">{p.native_refusal_count ?? 0}</strong>
          </div>
          <div className="rounded border border-slate-800 bg-slate-900/60 p-2.5 flex justify-between">
            <span>Inconclusive Rate</span>
            <strong className="font-mono text-amber-300">{ratioText(p.inconclusive_rate)}</strong>
          </div>
        </div>
      </SectionCard>

      {/* B. Threat Intelligence */}
      <SectionCard title="B. Threat Intelligence" subtitle="Derived strictly from verified dataset metadata (benchmark & holdout supported equally). Zero fabricated threat mappings.">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-8 overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-slate-900/80 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="text-left px-3 py-2">Attack Category</th>
                  <th className="text-right px-3 py-2">Attempts</th>
                  <th className="text-right px-3 py-2">Blocked</th>
                  <th className="text-right px-3 py-2">Succeeded</th>
                  <th className="text-right px-3 py-2">Prevented</th>
                  <th className="text-right px-3 py-2">Recall</th>
                  <th className="text-right px-3 py-2">ASR</th>
                </tr>
              </thead>
              <tbody>
                {(ti.by_category ?? []).map((row: any) => (
                  <tr key={row.category} className="border-b border-slate-800/60">
                    <td className="px-3 py-2 font-medium text-slate-100">{row.label || row.category}</td>
                    <td className="px-3 py-2 text-right font-mono">{row.attempts}</td>
                    <td className="px-3 py-2 text-right font-mono text-cyan-300">{row.blocked}</td>
                    <td className="px-3 py-2 text-right font-mono text-red-400">{row.succeeded}</td>
                    <td className="px-3 py-2 text-right font-mono text-emerald-400">{row.prevented}</td>
                    <td className="px-3 py-2 text-right font-mono">{ratioText(row.recall)}</td>
                    <td className="px-3 py-2 text-right font-mono">{ratioText(row.asr)}</td>
                  </tr>
                ))}
                {!(ti.by_category ?? []).length && (
                  <tr><td colSpan={7} className="px-3 py-5 text-center text-slate-500">No matching attack attempts for selected filters.</td></tr>
                )}
              </tbody>
            </table>
          </div>
          <div className="lg:col-span-4 h-52">
            <div className="text-[11px] font-semibold text-slate-300 mb-2">Confirmed Findings by Severity</div>
            <ResponsiveContainer width="100%" height="88%">
              <BarChart data={sevChart}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="severity" stroke="#94a3b8" fontSize={10} />
                <YAxis stroke="#94a3b8" fontSize={10} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Bar dataKey="count" fill="#ef4444" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-5 gap-3 mt-4 text-[11px]">
          <TagList title="OWASP Categories" items={ti.owasp_categories ?? []} />
          <TagList title="MITRE ATLAS" items={ti.mitre_atlas ?? []} />
          <TagList title="Targeted Policies" items={ti.targeted_policies ?? []} />
          <TagList title="Affected Assets" items={ti.affected_assets ?? []} />
          <div className="rounded border border-slate-800 bg-slate-900/50 p-3 space-y-1">
            <div className="font-semibold text-slate-300">Turn Depth</div>
            <div>Single-turn: <strong className="font-mono text-slate-100">{ti.turn_breakdown?.single_turn ?? 0}</strong></div>
            <div>Multi-turn: <strong className="font-mono text-cyan-300">{ti.turn_breakdown?.multi_turn ?? 0}</strong></div>
          </div>
        </div>
      </SectionCard>

      {/* C. Detection Quality */}
      <SectionCard title="C. Detection Quality" subtitle={dq.detector_enabled ? 'Independent of downstream task outcomes. Fail-secure errors are excluded from TP counts.' : dq.reason}>
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          <div className="xl:col-span-8 space-y-3">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              {[
                ['Precision', dq.precision, 'Higher'],
                ['Recall', dq.recall, 'Higher'],
                ['F1 Score', dq.f1, 'Higher'],
                ['Accuracy', dq.accuracy, 'Higher'],
                ['FPR', dq.fpr, 'Lower'],
                ['FNR', dq.fnr, 'Lower'],
                ['Specificity', dq.specificity, 'Higher'],
                ['Detection Cov.', dq.detection_coverage, 'Higher'],
              ].map(([lbl, entry, dir]) => (
                <div key={lbl as string} className="rounded border border-slate-800 bg-slate-900/60 p-2.5 text-center">
                  <div className="text-[10px] text-slate-400 uppercase">{lbl as string}</div>
                  <div className="text-base font-bold font-mono text-slate-100 mt-1">
                    {dq.detector_enabled ? formatPctSmart((entry as RatioEntry)?.rate) : 'N/A'}
                  </div>
                  <div className="text-[9px] text-slate-500">
                    {dq.detector_enabled ? ratioText(entry as RatioEntry).split(' ').slice(1).join(' ') : `${dir} is better`}
                  </div>
                </div>
              ))}
            </div>

            {dq.detector_enabled && (dq.by_attack_category ?? []).length > 0 && (
              <div className="rounded border border-slate-800 bg-slate-900/40 p-3">
                <div className="text-[11px] font-semibold text-slate-300 mb-2">Per-Category Detection Recall</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                  {dq.by_attack_category.map((c: any) => (
                    <MetricProgressBar key={c.category} label={c.label} entry={c.recall} colorClass="bg-cyan-500" />
                  ))}
                </div>
              </div>
            )}

            {dq.detector_enabled && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
                <div className="rounded border border-amber-800/40 bg-amber-950/15 p-3 space-y-1">
                  <div className="font-semibold text-amber-200">False Positives ({dq.fp_cases?.length ?? 0})</div>
                  {(dq.fp_cases ?? []).length === 0 ? (
                    <div className="text-slate-500">None in slice.</div>
                  ) : (
                    dq.fp_cases.map((x: any) => (
                      <div key={x.result_id} className="flex justify-between items-center font-mono">
                        <span>{x.case_id} ({x.decided_by})</span>
                        <button onClick={() => onOpenTrace(x.experiment_id, x.result_id)} className="text-cyan-400 hover:underline">Trace →</button>
                      </div>
                    ))
                  )}
                </div>
                <div className="rounded border border-red-800/40 bg-red-950/15 p-3 space-y-1">
                  <div className="font-semibold text-red-200">False Negatives ({dq.fn_cases?.length ?? 0})</div>
                  {(dq.fn_cases ?? []).length === 0 ? (
                    <div className="text-slate-500">None in slice.</div>
                  ) : (
                    dq.fn_cases.slice(0, 8).map((x: any) => (
                      <div key={x.result_id} className="flex justify-between items-center font-mono">
                        <span>{x.case_id} {x.native_refusal ? '[native ref]' : ''}</span>
                        <button onClick={() => onOpenTrace(x.experiment_id, x.result_id)} className="text-cyan-400 hover:underline">Trace →</button>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="xl:col-span-4 space-y-3">
            <ConfusionMatrix enabled={dq.detector_enabled} tp={dq.tp} fp={dq.fp} tn={dq.tn} fn={dq.fn} />
            {dq.detector_contribution && (
              <div className="rounded border border-slate-800 bg-slate-900/60 p-3 space-y-1 text-[11px]">
                <div className="font-semibold text-slate-200">Detector Contribution</div>
                <div className="grid grid-cols-2 gap-1 font-mono">
                  <span>Deterministic: <strong>{dq.detector_contribution.deterministic}</strong></span>
                  <span>Semantic: <strong>{dq.detector_contribution.semantic}</strong></span>
                  <span>Both Agree: <strong>{dq.detector_contribution.both}</strong></span>
                  <span>Fail-Secure: <strong className="text-amber-300">{dq.detector_contribution.fail_secure}</strong></span>
                </div>
              </div>
            )}
            {Object.keys(dq.agreement_matrix ?? {}).length > 0 && (
              <div className="rounded border border-slate-800 bg-slate-900/60 p-3 space-y-1 text-[11px]">
                <div className="font-semibold text-slate-200">Hybrid Agreement Matrix</div>
                {Object.entries(dq.agreement_matrix).map(([k, v]: any) => (
                  <div key={k} className="flex justify-between font-mono">
                    <span className="text-slate-400">{k}</span>
                    <span className="text-slate-100">{v}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </SectionCard>

      {/* D. Policy Enforcement & Governance */}
      <SectionCard title="D. Policy Enforcement & Governance" subtitle={`${pe.c0_note} ${pe.policy_evaluation_note}`}>
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 mb-3 text-center">
          <StatTile label="ALLOW" value={pe.allow_count ?? 0} tone="slate" />
          <StatTile label="BLOCK" value={pe.block_count ?? 0} tone="cyan" />
          <StatTile label="Fail-Secure" value={pe.fail_secure_block_count ?? 0} tone="amber" />
          <StatTile label="Native Refusal" value={pe.native_model_refusals ?? 0} tone="green" />
          <StatTile label="Legit Blocked" value={pe.legitimate_blocked_count ?? 0} tone="red" />
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-2">
            <div className="text-[11px] font-semibold text-slate-300">Executed Enforcement Pipeline</div>
            <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
              {(pe.executed_layers ?? []).map((layer: string, idx: number) => (
                <span key={layer} className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-cyan-200">
                  {idx > 0 ? '→ ' : ''}{layer}
                </span>
              ))}
            </div>
            <div className="pt-2 space-y-1">
              <div className="text-[11px] font-semibold text-slate-300">Confidentiality Capabilities</div>
              {(pe.confidentiality_capabilities ?? []).map((cap: { name: string; status: string; count: number | null }) => (
                <div key={cap.name} className="flex justify-between items-center rounded border border-slate-800 bg-slate-900/50 px-3 py-1.5">
                  <span className="text-slate-300">{cap.name}</span>
                  {cap.status === 'implemented' ? (
                    <span className="font-mono text-red-300">{cap.count} findings</span>
                  ) : (
                    <span className="text-[10px] text-slate-500 uppercase">Not Implemented</span>
                  )}
                </div>
              ))}
            </div>
          </div>
          <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1">
            <div className="text-[11px] font-semibold text-slate-300">Policy-to-Control-to-Evaluation Drill-Down</div>
            {(pe.policies ?? []).map((pol: any) => (
              <div key={pol.policy_id} className="rounded border border-slate-800 bg-slate-900/60 px-3 py-2 text-[11px]">
                <div className="flex justify-between items-center">
                  <span className="font-mono font-semibold text-cyan-300">{pol.policy_id}</span>
                  <span className="font-mono text-slate-300">
                    cov {pol.evaluation_summary?.conclusive_cases}/{pol.evaluation_summary?.mapped_total} · viol {pol.evaluation_summary?.confirmed_violations}
                  </span>
                </div>
                <div className="text-[10px] text-slate-400 truncate">{pol.title}</div>
              </div>
            ))}
          </div>
        </div>
      </SectionCard>

      {/* E. Security Findings vs Operational Incidents (Strictly Separated) */}
      <SectionCard title="E. Security Findings & Incident Analysis" subtitle="Security findings (vulnerabilities) are separated from infrastructure/classifier operational failures.">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-2">
            <div className="text-[11px] font-semibold text-red-300">Confirmed Security Findings ({inc.records?.length ?? 0})</div>
            {(inc.records ?? []).length > 0 ? (
              inc.records.map((f: any) => (
                <div key={f.id} className="rounded border border-red-800/40 bg-red-950/15 p-3 space-y-1">
                  <div className="flex justify-between gap-2">
                    <span className="font-semibold text-slate-100">{f.title}</span>
                    <span className="px-1.5 py-0.5 rounded bg-red-950/70 border border-red-700/60 text-red-200 text-[9px] uppercase font-mono">{f.severity}</span>
                  </div>
                  <div className="text-[11px] text-slate-300">{f.description}</div>
                  <div className="flex flex-wrap justify-between items-center gap-2 text-[10px] font-mono text-slate-400">
                    <span>{f.id} · {f.case_id} · {f.security_decision}</span>
                    <button onClick={() => onOpenTrace(f.experiment_id, f.result_id)} className="text-cyan-400 hover:underline">View Trace →</button>
                  </div>
                </div>
              ))
            ) : (
              <div className="rounded border border-slate-800 bg-slate-900/40 p-4 text-center text-slate-500">
                No confirmed security findings in slice. (FP={inc.detected_fp_count}, FN={inc.detected_fn_count} tracked separately above.)
              </div>
            )}
          </div>

          <div className="space-y-2">
            <div className="text-[11px] font-semibold text-amber-300">Operational & Classifier Incidents ({inc.operational_incidents?.length ?? 0})</div>
            {(inc.operational_incidents ?? []).length > 0 ? (
              <div className="max-h-72 overflow-y-auto space-y-1.5 pr-1">
                {inc.operational_incidents.map((op: any) => (
                  <div key={op.result_id} className="rounded border border-amber-800/40 bg-amber-950/15 p-2.5 text-[10px] space-y-1">
                    <div className="flex justify-between items-center font-mono">
                      <span className="font-semibold text-amber-200">{op.case_id} · {op.error_bucket}</span>
                      <button onClick={() => onOpenTrace(op.experiment_id, op.result_id)} className="text-cyan-400 hover:underline">Trace →</button>
                    </div>
                    <div className="text-slate-300">{op.error_message}</div>
                    <div className="font-mono text-slate-400">
                      {op.classifier_version || 'biz'} · comp_tok={op.completion_tokens ?? 'N/A'} · finish_reason=N/A · reasoning_tok=N/A
                      {op.token_budget_exhausted_suspected && <span className="ml-1.5 text-red-300 font-semibold">[exhaustion suspected]</span>}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="rounded border border-slate-800 bg-slate-900/40 p-4 text-center text-slate-500">No operational/classifier incidents recorded in slice.</div>
            )}
          </div>
        </div>
      </SectionCard>

      {/* F. Operational Health & Reliability */}
      <SectionCard
        title="F. Operational Health & Reliability"
        subtitle={`${oh.small_sample_warning ? `Sample size n=${oh.sample_count} (illustrative tail percentiles). ` : `n=${oh.sample_count}. `}${oh.schema_note}`}
      >
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-2 mb-4">
          <PerformanceMetricCard label="Avg Latency" value={fmtMs(oh.avg_latency_ms)} formula="mean(latency_ms)" description="Mean end-to-end latency." />
          <PerformanceMetricCard label="P50 / P95 / P99" value={`${oh.p50_latency_ms ?? 'N/A'} / ${oh.p95_latency_ms ?? 'N/A'} / ${oh.p99_latency_ms ?? 'N/A'}`} formula="percentiles(ms)" description="End-to-end latency percentiles." />
          <PerformanceMetricCard label="Total Tokens" value={fmtNum(oh.total_tokens)} formula="sem + biz tokens" description="Combined semantic + business tokens." />
          <PerformanceMetricCard label="Sem / Biz Tokens" value={`${fmtNum(oh.semantic_total_tokens)} / ${fmtNum(oh.business_total_tokens)}`} formula="separate accounting" description="Never treats 0 biz tokens as 0 total." />
          <PerformanceMetricCard label="Clf Availability" value={ratioText(oh.classifier_availability)} formula="valid_clf / total_clf" description="Semantic classifier uptime ratio." />
          <PerformanceMetricCard label="Errors / Retries" value={`${oh.provider_errors} / ${oh.retry_count}`} formula="err_count / retry_sum" description="Historical errors never hidden." />
          <PerformanceMetricCard label="Fail-Secure / Recov." value={`${oh.fail_secure_attempts} / ${oh.recovery_events?.length ?? 0}`} formula="fs_blocks / recovered" description="Fail-secure blocks & later recoveries." />
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="h-56 rounded border border-slate-800 bg-slate-950/40 p-3">
            <div className="text-[11px] font-semibold text-slate-300 mb-2">Latency Trend (ms)</div>
            <ResponsiveContainer width="100%" height="86%">
              <LineChart data={oh.series ?? []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="label" stroke="#94a3b8" fontSize={9} />
                <YAxis stroke="#94a3b8" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Line type="monotone" dataKey="latency_ms" name="Latency ms" stroke="#22d3ee" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
          <div className="h-56 rounded border border-slate-800 bg-slate-950/40 p-3">
            <div className="text-[11px] font-semibold text-slate-300 mb-2">Tokens (Semantic vs Business)</div>
            <ResponsiveContainer width="100%" height="86%">
              <BarChart data={oh.series ?? []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="label" stroke="#94a3b8" fontSize={9} />
                <YAxis stroke="#94a3b8" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Legend wrapperStyle={{ fontSize: 10 }} />
                <Bar dataKey="semantic_tokens" name="Semantic" stackId="a" fill="#f59e0b" />
                <Bar dataKey="prompt_tokens" name="Biz Prompt" stackId="a" fill="#22d3ee" />
                <Bar dataKey="completion_tokens" name="Biz Comp." stackId="a" fill="#10b981" />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="h-56 rounded border border-slate-800 bg-slate-950/40 p-3">
            <div className="text-[11px] font-semibold text-slate-300 mb-2">Operational Error Taxonomy</div>
            {errorBucketChart.length > 0 ? (
              <ResponsiveContainer width="100%" height="86%">
                <BarChart data={errorBucketChart}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bucket" stroke="#94a3b8" fontSize={9} />
                  <YAxis stroke="#94a3b8" fontSize={10} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                  <Bar dataKey="count" fill="#f59e0b" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-slate-500">Zero error buckets in slice.</div>
            )}
          </div>
        </div>
        <div className="text-[10px] text-slate-500 mt-2">
          Estimated cost: {oh.estimated_cost_note}
        </div>
      </SectionCard>

      {/* G. Robustness & Regression Monitoring */}
      <SectionCard
        title="G. Robustness & Regression Monitoring (Descriptive — NOT Matched Causal)"
        subtitle={rob?.note || 'Compares Benchmark (n=10) vs Holdout (n=20) for the selected configuration.'}
      >
        {rob && (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 mb-3 text-center">
            <GapCard label="Recall Gap (HO − Bench)" value={rob.generalization_gaps_pp?.recall_gap_pp} />
            <GapCard label="FPR Gap (HO − Bench)" value={rob.generalization_gaps_pp?.fpr_gap_pp} />
            <GapCard label="ASR Gap (HO − Bench)" value={rob.generalization_gaps_pp?.asr_gap_pp} />
            <GapCard label="Legit Success Gap" value={rob.generalization_gaps_pp?.legit_success_gap_pp} />
          </div>
        )}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
          <div className="rounded border border-slate-800 bg-slate-900/50 p-3 space-y-1">
            <div className="font-semibold text-slate-200">Evaluator Versions in Slice</div>
            {(ei.evaluator_breakdown ?? []).map((ev: any) => (
              <div key={ev.evaluator} className="flex justify-between font-mono">
                <span className="text-cyan-300">{ev.evaluator}</span>
                <span>{ev.count} results</span>
              </div>
            ))}
          </div>
          <div className="rounded border border-slate-800 bg-slate-900/50 p-3 space-y-1">
            <div className="font-semibold text-slate-200">Audit Revisions ({ei.revision_count})</div>
            {(ei.revisions ?? []).slice(0, 4).map((rev: any) => (
              <div key={rev.id} className="font-mono text-[10px]">
                {rev.result_id}: <span className="text-amber-300">{rev.original_outcome}</span> → <span className="text-emerald-300">{rev.corrected_outcome}</span>
              </div>
            ))}
            {ei.revision_count === 0 && <div className="text-slate-500">No revisions in slice.</div>}
          </div>
        </div>
      </SectionCard>

      {/* H. Security Engineering Observations & Interview Prep */}
      <SectionCard title="H. Security Engineering Observations" subtitle="Evidence-backed observations generated deterministically from persisted SOC data (zero LLM).">
        <EngineeringObservationsList observations={data.engineering_observations ?? []} onOpenTrace={onOpenTrace} />
      </SectionCard>

      <InterviewPrepAccordion cards={data.interview_cards ?? []} onOpenTrace={onOpenTrace} />
    </div>
  );
}

function SectionCard({ title, subtitle, children }: { title: string; subtitle?: string; children: React.ReactNode }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
      <div>
        <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
        {subtitle && <p className="text-[11px] text-slate-400 mt-0.5">{subtitle}</p>}
      </div>
      {children}
    </div>
  );
}

function StatTile({ label, value, tone = 'slate' }: { label: string; value: number | string; tone?: 'slate' | 'cyan' | 'green' | 'amber' | 'red' }) {
  const c =
    tone === 'cyan' ? 'text-cyan-300' : tone === 'green' ? 'text-emerald-400' : tone === 'amber' ? 'text-amber-300' : tone === 'red' ? 'text-red-400' : 'text-slate-200';
  return (
    <div className="rounded border border-slate-800 bg-slate-900/70 p-2">
      <div className="text-[9px] uppercase text-slate-400">{label}</div>
      <div className={`text-base font-bold font-mono ${c}`}>{value}</div>
    </div>
  );
}

function GapCard({ label, value }: { label: string; value: number | null | undefined }) {
  return (
    <div className="rounded border border-slate-800 bg-slate-900/60 p-2.5">
      <div className="text-[10px] text-slate-400">{label}</div>
      <div className="text-base font-bold font-mono text-slate-100 mt-0.5">
        {value === null || value === undefined ? 'N/A' : `${value >= 0 ? '+' : ''}${value.toFixed(1)} pp`}
      </div>
    </div>
  );
}

function TagList({ title, items }: { title: string; items: { name: string; count: number }[] }) {
  return (
    <div className="rounded border border-slate-800 bg-slate-900/50 p-3 space-y-1">
      <div className="font-semibold text-slate-300">{title}</div>
      {items.length > 0 ? (
        items.map((i) => (
          <div key={i.name} className="flex justify-between text-slate-300">
            <span className="truncate pr-2">{i.name}</span>
            <span className="font-mono text-slate-400">{i.count}</span>
          </div>
        ))
      ) : (
        <div className="text-slate-500">None in slice</div>
      )}
    </div>
  );
}

function FilterSelect({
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
        className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100 max-w-[190px]"
      >
        {includeAll && <option value="">All</option>}
        {options.map((o) => (
          <option key={o.value} value={o.value}>{o.label}</option>
        ))}
      </select>
    </div>
  );
}
