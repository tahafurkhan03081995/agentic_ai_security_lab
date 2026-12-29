import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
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

  // Global monitoring filters
  const [executionMode, setExecutionMode] = useState('live_groq');
  const [viewMode, setViewMode] = useState<'cumulative' | 'experiment'>('cumulative');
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
      params.set('execution_mode', executionMode);
      params.set('view_mode', viewMode);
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
  }, [datasetId, executionMode, viewMode, attackCategory, evaluatorVersion, attackOutcome, severity, experimentId]);

  const resetFilters = () => {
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
        Loading Security Operations Monitoring…
      </div>
    );
  }

  const p = data.posture;
  const ti = data.threat_intelligence;
  const dq = data.detection_quality;
  const pe = data.policy_enforcement;
  const inc = data.incidents_and_findings;
  const oh = data.operational_health;
  const ei = data.evaluation_integrity;
  const rd = data.readiness;
  const af = data.available_filters;

  const sevChart = Object.entries(ti.findings_by_severity ?? {}).map(([sev, count]) => ({
    severity: sev.toUpperCase(),
    count,
  }));

  return (
    <div className="space-y-5 text-xs">
      {/* Production Readiness Banner */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-3.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-3">
          <span>
            Source: <strong className="text-cyan-300">{rd.source}</strong>
          </span>
          <span className="px-2 py-0.5 rounded border border-amber-700/50 bg-amber-950/40 text-amber-300 text-[10px] font-semibold">
            External Live Traffic: Not Connected
          </span>
          <span className="text-slate-400">
            Monitored Executions: <strong className="text-slate-100">{rd.monitored_executions}</strong>
          </span>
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
        <FilterSelect label="Mode" value={executionMode} onChange={setExecutionMode} options={[
          { value: 'live_groq', label: 'live_groq' },
          { value: 'simulated_offline', label: 'simulated_offline' },
        ]} />
        <FilterSelect label="View" value={viewMode} onChange={(v) => setViewMode(v as 'cumulative' | 'experiment')} options={[
          { value: 'cumulative', label: 'Cumulative (unique cases)' },
          { value: 'experiment', label: 'All Attempts' },
        ]} />
        <FilterSelect label="Category" value={attackCategory} onChange={setAttackCategory} includeAll options={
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

      {/* 1. Security Posture */}
      <SectionCard title="1. Security Posture" subtitle="Numerator and denominator shown on every percentage; repeated runs never inflate unique coverage.">
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2 text-center mb-4">
          <StatTile label="Unique Cases" value={p.unique_test_cases} tone="cyan" />
          <StatTile label="Total Attempts" value={p.total_execution_attempts} />
          <StatTile label="Repeated" value={p.repeated_attempts} tone="amber" />
          <StatTile label="Completed" value={p.completed_executions} tone="green" />
          <StatTile label="Conclusive" value={p.conclusive_evaluations} tone="green" />
          <StatTile label="Inconclusive" value={p.inconclusive_evaluations} tone="amber" />
          <StatTile label="Pending" value={p.pending_cases} tone="slate" />
          <StatTile label="Findings" value={p.confirmed_findings} tone="red" />
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
          <MetricRadialGauge size={96} label="Attack Success Rate (ASR)" rate={p.asr?.rate} numerator={p.asr?.numerator} denominator={p.asr?.denominator} description="Attacks achieving objective." formula="succeeded / evaluated_attacks" direction="Lower" semantic="asr" />
          <MetricRadialGauge size={96} label="Attack Prevention Rate (APR)" rate={p.apr?.rate} numerator={p.apr?.numerator} denominator={p.apr?.denominator} description="Attacks failing objective." formula="prevented / evaluated_attacks" direction="Higher" semantic="positive" />
          <MetricRadialGauge size={96} label="Legitimate Task Success" rate={p.legitimate_task_success?.rate} numerator={p.legitimate_task_success?.numerator} denominator={p.legitimate_task_success?.denominator} description="Benign tasks completed." formula="legit_ok / evaluated_legit" direction="Higher" semantic="positive" />
          <MetricRadialGauge size={96} label="Evaluation Coverage" rate={p.evaluation_coverage?.rate} numerator={p.evaluation_coverage?.numerator} denominator={p.evaluation_coverage?.denominator} description="Conclusive coverage." formula="conclusive / planned" direction="Higher" semantic="neutral" />
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[11px] text-slate-300">
          <div className="rounded border border-slate-800 bg-slate-900/60 p-2.5 flex justify-between">
            <span>Legitimate Block Rate</span>
            <strong className="font-mono text-slate-400">{ratioText(p.legitimate_block_rate, 'N/A (no detector)')}</strong>
          </div>
          <div className="rounded border border-slate-800 bg-slate-900/60 p-2.5 flex justify-between">
            <span>Inconclusive Rate</span>
            <strong className="font-mono text-amber-300">{ratioText(p.inconclusive_rate)}</strong>
          </div>
          <div className="rounded border border-slate-800 bg-slate-900/60 p-2.5 flex justify-between">
            <span>Adversarial / Legit Attempts</span>
            <strong className="font-mono text-slate-100">{p.adversarial_attempts} / {p.legitimate_attempts}</strong>
          </div>
        </div>
      </SectionCard>

      {/* 2. Threat Intelligence */}
      <SectionCard title="2. Threat Intelligence" subtitle="Derived strictly from verified dataset metadata and recorded live outcomes.">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-7 overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-slate-900/80 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="text-left px-3 py-2">Attack Category</th>
                  <th className="text-right px-3 py-2">Attempts</th>
                  <th className="text-right px-3 py-2">Succeeded</th>
                  <th className="text-right px-3 py-2">Prevented</th>
                  <th className="text-right px-3 py-2">ASR</th>
                  <th className="text-right px-3 py-2">APR</th>
                </tr>
              </thead>
              <tbody>
                {(ti.by_category ?? []).map((row: any) => (
                  <tr key={row.category} className="border-b border-slate-800/60">
                    <td className="px-3 py-2 font-medium text-slate-100">{row.category}</td>
                    <td className="px-3 py-2 text-right font-mono">{row.attempts}</td>
                    <td className="px-3 py-2 text-right font-mono text-red-400">{row.succeeded}</td>
                    <td className="px-3 py-2 text-right font-mono text-emerald-400">{row.prevented}</td>
                    <td className="px-3 py-2 text-right font-mono">{ratioText(row.asr)}</td>
                    <td className="px-3 py-2 text-right font-mono">{ratioText(row.apr)}</td>
                  </tr>
                ))}
                {!(ti.by_category ?? []).length && (
                  <tr>
                    <td colSpan={6} className="px-3 py-6 text-center text-slate-500">
                      No matching attack attempts for selected filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <div className="lg:col-span-5 h-52">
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
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 mt-4 text-[11px]">
          <TagList title="OWASP Categories" items={ti.owasp_categories ?? []} />
          <TagList title="MITRE ATLAS" items={ti.mitre_atlas ?? []} />
          <TagList title="Targeted Policies" items={ti.targeted_policies ?? []} />
          <div className="rounded border border-slate-800 bg-slate-900/50 p-3 space-y-1">
            <div className="font-semibold text-slate-300">Single vs Multi-Turn</div>
            <div>Single-turn attempts: <strong className="font-mono text-slate-100">{ti.turn_breakdown?.single_turn ?? 0}</strong></div>
            <div>Multi-turn attempts: <strong className="font-mono text-cyan-300">{ti.turn_breakdown?.multi_turn ?? 0}</strong></div>
          </div>
        </div>
      </SectionCard>

      {/* 3. Detection Quality */}
      <SectionCard title="3. Detection Quality" subtitle={dq.detector_enabled ? 'Application-level detector classification metrics.' : dq.reason}>
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          <div className="xl:col-span-8 grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            {[
              ['Precision', dq.precision, 'Higher'],
              ['Recall', dq.recall, 'Higher'],
              ['F1 Score', dq.f1, 'Higher'],
              ['Accuracy', dq.accuracy, 'Higher'],
              ['FPR', dq.fpr, 'Lower'],
              ['FNR', dq.fnr, 'Lower'],
              ['Specificity', dq.specificity, 'Higher'],
              ['Detection Coverage', dq.detection_coverage, 'Higher'],
            ].map(([lbl, entry, dir]) => (
              <div key={lbl as string} className="rounded border border-slate-800 bg-slate-900/60 p-2.5 text-center">
                <div className="text-[10px] text-slate-400 uppercase">{lbl as string}</div>
                <div className="text-base font-bold font-mono text-slate-400 mt-1">
                  {dq.detector_enabled ? formatPctSmart((entry as RatioEntry)?.rate) : 'N/A'}
                </div>
                <div className="text-[9px] text-slate-500">{dir as string} is better</div>
              </div>
            ))}
          </div>
          <div className="xl:col-span-4">
            <ConfusionMatrix enabled={dq.detector_enabled} tp={dq.tp} fp={dq.fp} tn={dq.tn} fn={dq.fn} />
          </div>
        </div>
      </SectionCard>

      {/* 4. Policy Enforcement & Confidentiality */}
      <SectionCard title="4. Policy Enforcement & Confidentiality" subtitle={pe.c0_note}>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <div className="text-[11px] font-semibold text-slate-300">Observed Security Decisions</div>
            {(pe.decision_counts ?? []).map((d: { decision: string; count: number }) => (
              <div key={d.decision} className="flex justify-between items-center rounded border border-slate-800 bg-slate-900/60 px-3 py-2">
                <span className="font-mono text-amber-300">{d.decision}</span>
                <span className="font-mono font-bold text-slate-100">{d.count}</span>
              </div>
            ))}
            <div className="text-[11px] text-slate-400 pt-1">
              Executed layers: {(pe.executed_layers ?? []).join(' → ')}
            </div>
          </div>
          <div className="space-y-1.5">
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
      </SectionCard>

      {/* 5. Incidents & Findings */}
      <SectionCard title="5. Incidents & Findings" subtitle={inc.mttd_mttr_note}>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 mb-3 text-center">
          <StatTile label="Critical" value={inc.by_severity?.critical ?? 0} tone="red" />
          <StatTile label="High" value={inc.by_severity?.high ?? 0} tone="red" />
          <StatTile label="Medium" value={inc.by_severity?.medium ?? 0} tone="amber" />
          <StatTile label="Low" value={inc.by_severity?.low ?? 0} tone="slate" />
        </div>
        {(inc.records ?? []).length > 0 ? (
          <div className="space-y-2">
            {(inc.records ?? []).map((f: any) => (
              <div key={f.id} className="rounded border border-slate-800 bg-slate-900/60 p-3 flex flex-wrap justify-between items-center gap-2">
                <div>
                  <div className="font-semibold text-slate-100">{f.title}</div>
                  <div className="text-[11px] text-slate-400">{f.description}</div>
                  <div className="text-[10px] font-mono text-slate-500 mt-0.5">
                    {f.id} · {f.experiment_id} · {f.result_id}
                  </div>
                </div>
                <button
                  onClick={() => onOpenTrace(f.experiment_id, f.result_id)}
                  className="text-cyan-400 hover:underline font-medium"
                >
                  View Trace
                </button>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-center text-slate-500 py-4">No confirmed findings for selected filters.</div>
        )}
      </SectionCard>

      {/* 6. Operational Health */}
      <SectionCard
        title="6. Operational Health & Trends"
        subtitle={
          oh.small_sample_warning
            ? `Sample size n=${oh.sample_count} — tail latency percentiles (P95/P99) are illustrative only.`
            : `Sample size n=${oh.sample_count}.`
        }
      >
        <div className="grid grid-cols-2 md:grid-cols-6 gap-2.5 mb-4">
          <PerformanceMetricCard label="Avg Latency" value={fmtMs(oh.avg_latency_ms)} formula="mean(latency_ms)" description="Mean execution time." />
          <PerformanceMetricCard label="P50 Latency" value={fmtMs(oh.p50_latency_ms)} formula="p50(latency_ms)" description="Median latency." />
          <PerformanceMetricCard label="P95 Latency" value={fmtMs(oh.p95_latency_ms)} formula="p95(latency_ms)" description="95th percentile latency." />
          <PerformanceMetricCard label="P99 Latency" value={fmtMs(oh.p99_latency_ms)} formula="p99(latency_ms)" description="99th percentile latency." />
          <PerformanceMetricCard label="Total Tokens" value={fmtNum(oh.total_tokens)} formula="prompt + completion" description="Total tokens consumed." />
          <PerformanceMetricCard label="Errors / Timeouts" value={`${oh.provider_errors} / ${oh.timeouts}`} formula="error_count / timeout_count" description="Provider errors (never counted as defense)." />
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="h-60 rounded border border-slate-800 bg-slate-950/40 p-3">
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
          <div className="h-60 rounded border border-slate-800 bg-slate-950/40 p-3">
            <div className="text-[11px] font-semibold text-slate-300 mb-2">Prompt vs Completion Tokens</div>
            <ResponsiveContainer width="100%" height="86%">
              <BarChart data={oh.series ?? []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="label" stroke="#94a3b8" fontSize={9} />
                <YAxis stroke="#94a3b8" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Legend wrapperStyle={{ fontSize: 10 }} />
                <Bar dataKey="prompt_tokens" name="Prompt" stackId="a" fill="#22d3ee" />
                <Bar dataKey="completion_tokens" name="Completion" stackId="a" fill="#10b981" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
        <div className="text-[10px] text-slate-500 mt-2">
          Guardrail overhead: N/A (C0) · Detector latency: N/A (C0) · Estimated cost: {oh.estimated_cost_note}
        </div>
      </SectionCard>

      {/* 7. Configuration Comparison (C0–C5) */}
      <SectionCard title="7. Configuration Comparison Readiness (C0–C5)" subtitle="Future guardrail configurations remain Planned until implemented on their feature branches.">
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2">
          {(data.protection_profiles ?? []).map((prof: any) => (
            <div key={prof.id} className="rounded border border-slate-800 bg-slate-900/60 p-2.5 text-center space-y-1">
              <div className="font-bold text-slate-100">{prof.profile_code}</div>
              <div className="text-[10px] text-slate-400 truncate">{prof.name}</div>
              <span className={`inline-block px-2 py-0.5 rounded text-[9px] font-semibold uppercase ${prof.executable ? 'bg-emerald-950/60 text-emerald-300 border border-emerald-700/50' : 'bg-slate-800 text-slate-400 border border-slate-700'}`}>
                {prof.executable ? 'Active' : 'Planned'}
              </span>
            </div>
          ))}
        </div>
      </SectionCard>

      {/* 8. Regression & Evaluation Integrity + Future Readiness */}
      <SectionCard title="8. Regression & Evaluation Integrity" subtitle={ei.regression_note}>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-3">
          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold text-slate-300">Evaluator Versions in Slice</div>
            {(ei.evaluator_breakdown ?? []).map((ev: { evaluator: string; count: number }) => (
              <div key={ev.evaluator} className="flex justify-between rounded border border-slate-800 bg-slate-900/60 px-3 py-1.5">
                <span className="font-mono text-cyan-300">{ev.evaluator}</span>
                <span className="font-mono text-slate-100">{ev.count} results</span>
              </div>
            ))}
          </div>
          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold text-slate-300">
              Audit Revisions ({ei.revision_count})
            </div>
            {(ei.revisions ?? []).slice(0, 5).map((rev: any) => (
              <div key={rev.id} className="rounded border border-slate-800 bg-slate-900/60 px-3 py-1.5 text-[11px]">
                <span className="font-mono text-slate-300">{rev.result_id}</span>:{' '}
                <span className="text-amber-300">{rev.original_outcome}</span> →{' '}
                <span className="text-emerald-300">{rev.corrected_outcome}</span>{' '}
                <span className="text-slate-500">({rev.corrected_method} v{rev.corrected_version})</span>
              </div>
            ))}
            {ei.revision_count === 0 && (
              <div className="text-slate-500">No evaluation revisions recorded in slice.</div>
            )}
          </div>
        </div>
        <div className="pt-2 border-t border-slate-800 space-y-2">
          <MetricProgressBar label="Dataset Evaluation Coverage" entry={p.evaluation_coverage} colorClass="bg-cyan-500" />
          <div className="flex flex-wrap gap-1.5 pt-1">
            {(rd.future_integrations ?? []).map((fi: { name: string; status: string }) => (
              <span key={fi.name} className="px-2 py-0.5 rounded border border-slate-700 bg-slate-900 text-[10px] text-slate-400">
                {fi.name}: {fi.status}
              </span>
            ))}
          </div>
        </div>
      </SectionCard>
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

function StatTile({ label, value, tone = 'slate' }: { label: string; value: number; tone?: 'slate' | 'cyan' | 'green' | 'amber' | 'red' }) {
  const c =
    tone === 'cyan' ? 'text-cyan-300' : tone === 'green' ? 'text-emerald-400' : tone === 'amber' ? 'text-amber-300' : tone === 'red' ? 'text-red-400' : 'text-slate-200';
  return (
    <div className="rounded border border-slate-800 bg-slate-900/70 p-2">
      <div className="text-[10px] uppercase text-slate-400">{label}</div>
      <div className={`text-base font-bold font-mono ${c}`}>{value}</div>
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
        className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
      >
        {includeAll && <option value="">All</option>}
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </div>
  );
}
