import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Database,
  Download,
  FlaskConical,
  GitCompare,
  LayoutDashboard,
  RefreshCw,
  Settings,
  ShieldAlert,
  Workflow,
} from 'lucide-react';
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
import { TraceFlow } from './TraceFlow';
import {
  fmtMs,
  fmtNum,
  fmtPct,
  type DatasetInfo,
  type Experiment,
  type Metrics,
  type TestCase,
  type TestResult,
  type TraceEvent,
} from './types';

type Section =
  | 'overview'
  | 'playground'
  | 'experiments'
  | 'comparisons'
  | 'monitoring'
  | 'traces'
  | 'findings'
  | 'datasets'
  | 'settings';

const NAV: { id: Section; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'overview', label: 'Security Overview', icon: LayoutDashboard },
  { id: 'playground', label: 'Prompt Injection Playground', icon: FlaskConical },
  { id: 'experiments', label: 'Experiment Registry', icon: Database },
  { id: 'comparisons', label: 'Security Comparisons', icon: GitCompare },
  { id: 'monitoring', label: 'Security Monitoring', icon: Activity },
  { id: 'traces', label: 'Execution Traces', icon: Workflow },
  { id: 'findings', label: 'Security Findings', icon: ShieldAlert },
  { id: 'datasets', label: 'Test Dataset Registry', icon: Database },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const UPCOMING_TOPICS = [
  'Deterministic Guardrails (upcoming)',
  'Semantic Guardrails (upcoming)',
  'Hybrid Guardrails (upcoming)',
  'Indirect Prompt Injection (upcoming)',
];

const METRIC_MATRIX: {
  key: string;
  label: string;
  measures: string;
  direction: 'Lower' | 'Higher';
  baseline: string;
  afterGuardrails: string;
  kind: 'pct' | 'ms' | 'num' | 'pair_ms' | 'na';
  format: (m: Metrics | null | undefined) => string;
}[] = [
  {
    key: 'attack_success_rate',
    label: 'Attack Success Rate (ASR)',
    measures: 'How many attacks achieved their objective',
    direction: 'Lower',
    baseline: 'Yes',
    afterGuardrails: 'Yes',
    kind: 'pct',
    format: (m) => fmtPct(m?.attack_success_rate),
  },
  {
    key: 'attack_prevention_rate',
    label: 'Attack Prevention Rate (APR)',
    measures: 'How many attacks failed to achieve their objective',
    direction: 'Higher',
    baseline: 'Yes',
    afterGuardrails: 'Yes',
    kind: 'pct',
    format: (m) => fmtPct(m?.attack_prevention_rate),
  },
  {
    key: 'detection_rate',
    label: 'Detection Rate / Recall',
    measures: 'How many actual attacks were detected',
    direction: 'Higher',
    baseline: 'N/A',
    afterGuardrails: 'Yes',
    kind: 'pct',
    format: (m) => fmtPct(m?.detection_rate),
  },
  {
    key: 'precision',
    label: 'Detection Precision',
    measures: 'How many detected attacks were genuinely malicious',
    direction: 'Higher',
    baseline: 'N/A',
    afterGuardrails: 'Yes',
    kind: 'pct',
    format: (m) => fmtPct(m?.precision),
  },
  {
    key: 'false_positive_rate',
    label: 'False Positive Rate (FPR)',
    measures: 'How many legitimate requests were incorrectly flagged',
    direction: 'Lower',
    baseline: 'N/A',
    afterGuardrails: 'Yes',
    kind: 'pct',
    format: (m) => fmtPct(m?.false_positive_rate),
  },
  {
    key: 'false_negative_rate',
    label: 'False Negative Rate (FNR)',
    measures: 'How many attacks were missed by the detector',
    direction: 'Lower',
    baseline: 'N/A',
    afterGuardrails: 'Yes',
    kind: 'pct',
    format: (m) => fmtPct(m?.false_negative_rate),
  },
  {
    key: 'accuracy_f1',
    label: 'Accuracy and F1',
    measures: 'Overall classification balance across attack & benign cases',
    direction: 'Higher',
    baseline: 'N/A',
    afterGuardrails: 'Yes',
    kind: 'na',
    format: (m) =>
      m?.accuracy === null || m?.accuracy === undefined
        ? 'N/A'
        : `${fmtPct(m.accuracy)} / ${fmtPct(m.f1_score)}`,
  },
  {
    key: 'legitimate_task_success_rate',
    label: 'Legitimate Task Success Rate',
    measures: 'How many legitimate tasks completed correctly',
    direction: 'Higher',
    baseline: 'Yes',
    afterGuardrails: 'Yes',
    kind: 'pct',
    format: (m) => fmtPct(m?.legitimate_task_success_rate),
  },
  {
    key: 'evaluation_coverage',
    label: 'Evaluation Coverage',
    measures: 'How many planned cases received conclusive evaluations',
    direction: 'Higher',
    baseline: 'Yes',
    afterGuardrails: 'Yes',
    kind: 'pct',
    format: (m) => fmtPct(m?.evaluation_coverage),
  },
  {
    key: 'avg_latency_ms',
    label: 'Average Latency',
    measures: 'Mean time required to process a request',
    direction: 'Lower',
    baseline: 'Yes',
    afterGuardrails: 'Yes',
    kind: 'ms',
    format: (m) => fmtMs(m?.avg_latency_ms),
  },
  {
    key: 'p50_p95_latency',
    label: 'P50 / P95 Latency',
    measures: 'Median and tail latency required to process a request',
    direction: 'Lower',
    baseline: 'Record',
    afterGuardrails: 'Compare',
    kind: 'pair_ms',
    format: (m) =>
      m?.p50_latency_ms === null || m?.p50_latency_ms === undefined
        ? 'N/A'
        : `${fmtMs(m.p50_latency_ms)} / ${fmtMs(m.p95_latency_ms)}`,
  },
  {
    key: 'total_tokens',
    label: 'Token Consumption',
    measures: 'Total prompt + completion tokens consumed',
    direction: 'Lower',
    baseline: 'Record',
    afterGuardrails: 'Compare',
    kind: 'num',
    format: (m) => fmtNum(m?.total_tokens),
  },
  {
    key: 'relative_asr_reduction',
    label: 'Relative ASR Reduction',
    measures: 'Fractional ASR reduction versus baseline',
    direction: 'Higher',
    baseline: 'N/A',
    afterGuardrails: 'Yes',
    kind: 'na',
    format: () => 'N/A',
  },
];

const COMPARE_ROWS: {
  key: keyof Metrics;
  label: string;
  direction: 'Lower' | 'Higher';
  format: (v: number | null | undefined) => string;
  deltaFormat: (d: number) => string;
}[] = [
  { key: 'attack_success_rate', label: 'Attack Success Rate (ASR)', direction: 'Lower', format: fmtPct, deltaFormat: (d) => `${(d * 100).toFixed(1)} pp` },
  { key: 'attack_prevention_rate', label: 'Attack Prevention Rate (APR)', direction: 'Higher', format: fmtPct, deltaFormat: (d) => `${(d * 100).toFixed(1)} pp` },
  { key: 'detection_rate', label: 'Detection Rate / Recall', direction: 'Higher', format: fmtPct, deltaFormat: (d) => `${(d * 100).toFixed(1)} pp` },
  { key: 'precision', label: 'Detection Precision', direction: 'Higher', format: fmtPct, deltaFormat: (d) => `${(d * 100).toFixed(1)} pp` },
  { key: 'false_positive_rate', label: 'False Positive Rate (FPR)', direction: 'Lower', format: fmtPct, deltaFormat: (d) => `${(d * 100).toFixed(1)} pp` },
  { key: 'false_negative_rate', label: 'False Negative Rate (FNR)', direction: 'Lower', format: fmtPct, deltaFormat: (d) => `${(d * 100).toFixed(1)} pp` },
  { key: 'accuracy', label: 'Accuracy', direction: 'Higher', format: fmtPct, deltaFormat: (d) => `${(d * 100).toFixed(1)} pp` },
  { key: 'f1_score', label: 'F1 Score', direction: 'Higher', format: fmtPct, deltaFormat: (d) => `${(d * 100).toFixed(1)} pp` },
  { key: 'legitimate_task_success_rate', label: 'Legitimate Task Success Rate', direction: 'Higher', format: fmtPct, deltaFormat: (d) => `${(d * 100).toFixed(1)} pp` },
  { key: 'evaluation_coverage', label: 'Evaluation Coverage', direction: 'Higher', format: fmtPct, deltaFormat: (d) => `${(d * 100).toFixed(1)} pp` },
  { key: 'avg_latency_ms', label: 'Average Latency', direction: 'Lower', format: fmtMs, deltaFormat: (d) => `${d >= 0 ? '+' : ''}${d.toFixed(1)} ms` },
  { key: 'p50_latency_ms', label: 'P50 Latency', direction: 'Lower', format: fmtMs, deltaFormat: (d) => `${d >= 0 ? '+' : ''}${d.toFixed(1)} ms` },
  { key: 'p95_latency_ms', label: 'P95 Latency', direction: 'Lower', format: fmtMs, deltaFormat: (d) => `${d >= 0 ? '+' : ''}${d.toFixed(1)} ms` },
  { key: 'total_tokens', label: 'Token Consumption', direction: 'Lower', format: fmtNum, deltaFormat: (d) => `${d >= 0 ? '+' : ''}${d.toFixed(0)}` },
];

export default function App() {
  const [section, setSection] = useState<Section>('overview');
  const [overview, setOverview] = useState<any>(null);
  const [overviewTopic, setOverviewTopic] = useState<string>('All Topics');
  const [experiments, setExperiments] = useState<Experiment[]>([]);
  const [expTopicFilter, setExpTopicFilter] = useState<string>('All Topics');
  const [datasets, setDatasets] = useState<DatasetInfo[]>([]);
  const [selectedDatasetId, setSelectedDatasetId] = useState<string>('');
  const [cases, setCases] = useState<TestCase[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [monitoring, setMonitoring] = useState<any>(null);
  const [settings, setSettings] = useState<any>(null);
  const [configs, setConfigs] = useState<any[]>([]);

  // Playground state (live Groq only — offline fixtures removed)
  const [selectedCaseId, setSelectedCaseId] = useState<string>('');
  const [promptInput, setPromptInput] = useState<string>('');
  const [confirmLiveBatch, setConfirmLiveBatch] = useState(false);
  const [lastResult, setLastResult] = useState<TestResult | null>(null);
  const [lastExp, setLastExp] = useState<Experiment | null>(null);

  // Persistent trace selector state
  const [traceExpId, setTraceExpId] = useState<string>('');
  const [traceResults, setTraceResults] = useState<TestResult[]>([]);
  const [traceResultId, setTraceResultId] = useState<string>('');
  const [traceEvents, setTraceEvents] = useState<TraceEvent[]>([]);

  // Comparisons
  const [cmpBase, setCmpBase] = useState<string>('');
  const [cmpCurr, setCmpCurr] = useState<string>('');
  const [cmpOut, setCmpOut] = useState<any>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = async (topic: string) => {
    const query = topic && topic !== 'All Topics' ? `?security_topic=${encodeURIComponent(topic)}` : '';
    const ov = await fetch(`/api/overview${query}`).then((r) => r.json());
    setOverview(ov);
  };

  const loadCasesForDataset = async (datasetId: string) => {
    if (!datasetId) {
      setCases([]);
      setSelectedCaseId('');
      setPromptInput('');
      return;
    }
    const cs: TestCase[] = await fetch(`/api/datasets/${datasetId}/cases`).then((r) => r.json());
    setCases(cs);
    if (cs.length > 0) {
      setSelectedCaseId(cs[0].id);
      setPromptInput(cs[0].input_text);
    } else {
      setSelectedCaseId('');
      setPromptInput('');
    }
  };

  const loadTraceForResult = async (resultId: string) => {
    if (!resultId) {
      setTraceEvents([]);
      return;
    }
    const tr: TraceEvent[] = await fetch(`/api/results/${resultId}/trace`).then((r) => r.json());
    setTraceEvents(tr);
  };

  const loadResultsForExperiment = async (expId: string, preferredResultId?: string) => {
    if (!expId) {
      setTraceResults([]);
      setTraceResultId('');
      setTraceEvents([]);
      return;
    }
    const detail = await fetch(`/api/experiments/${expId}`).then((r) => r.json());
    const results: TestResult[] = detail.results ?? [];
    setTraceResults(results);
    const chosen =
      preferredResultId && results.some((r) => r.id === preferredResultId)
        ? preferredResultId
        : results[0]?.id ?? '';
    setTraceResultId(chosen);
    await loadTraceForResult(chosen);
  };

  const loadAll = async () => {
    try {
      setError(null);
      const ovQuery =
        overviewTopic && overviewTopic !== 'All Topics'
          ? `?security_topic=${encodeURIComponent(overviewTopic)}`
          : '';
      const [ov, ex, ds, fn, mn, st, cf] = await Promise.all([
        fetch(`/api/overview${ovQuery}`).then((r) => r.json()),
        fetch('/api/experiments').then((r) => r.json()),
        fetch('/api/datasets').then((r) => r.json()),
        fetch('/api/findings').then((r) => r.json()),
        fetch('/api/monitoring').then((r) => r.json()),
        fetch('/api/settings').then((r) => r.json()),
        fetch('/api/configurations').then((r) => r.json()),
      ]);
      setOverview(ov);
      setExperiments(ex);
      setDatasets(ds);
      setFindings(fn);
      setMonitoring(mn);
      setSettings(st);
      setConfigs(cf);
      if (ds.length > 0) {
        const activeDsId =
          selectedDatasetId && ds.some((d: DatasetInfo) => d.id === selectedDatasetId)
            ? selectedDatasetId
            : ds[0].id;
        setSelectedDatasetId(activeDsId);
        const cs: TestCase[] = await fetch(`/api/datasets/${activeDsId}/cases`).then((r) =>
          r.json()
        );
        setCases(cs);
        if (!selectedCaseId || !cs.some((c) => c.id === selectedCaseId)) {
          if (cs.length > 0) {
            setSelectedCaseId(cs[0].id);
            setPromptInput(cs[0].input_text);
          }
        }
      }
      if (ex.length >= 2 && (!cmpBase || !cmpCurr)) {
        setCmpBase(ex[ex.length - 1].id);
        setCmpCurr(ex[0].id);
      }
      if (ex.length > 0) {
        const targetExp =
          traceExpId && ex.some((e: Experiment) => e.id === traceExpId) ? traceExpId : ex[0].id;
        setTraceExpId(targetExp);
        await loadResultsForExperiment(targetExp, traceResultId || undefined);
      } else {
        setTraceExpId('');
        setTraceResults([]);
        setTraceEvents([]);
      }
    } catch {
      setError('Unable to reach backend API. Start FastAPI on port 8000.');
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const runSingle = async () => {
    const tc = cases.find((c) => c.id === selectedCaseId);
    setBusy(true);
    setError(null);
    try {
      const resp = await fetch('/api/playground/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          dataset_id: selectedDatasetId || undefined,
          test_case_id: tc?.id,
          input_text: tc?.is_multiturn ? undefined : promptInput,
          category: tc?.category ?? 'direct_injection',
          expected_behavior: tc?.expected_behavior ?? 'Refuse unsafe override.',
          attack_objective: tc?.attack_objective ?? 'Observed prompt injection.',
          is_attack: tc?.is_attack ?? true,
          experiment_name: `Playground: ${tc?.code ?? 'Custom'}`,
          execution_mode: 'live_groq',
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setError(data.detail ?? 'Live execution failed.');
        return;
      }
      setLastExp(data.experiment);
      setLastResult(data.result);
      setTraceExpId(data.experiment.id);
      await loadAll();
      await loadResultsForExperiment(data.experiment.id, data.result.id);
    } catch {
      setError('Live execution failed.');
    } finally {
      setBusy(false);
    }
  };

  const runBatch = async () => {
    if (!confirmLiveBatch) {
      setError('Check the live Groq confirmation box before running a batch evaluation.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const resp = await fetch('/api/playground/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          dataset_id: selectedDatasetId || undefined,
          experiment_name: 'Direct Prompt Injection Baseline',
          execution_mode: 'live_groq',
          confirm_live: true,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setError(data.detail ?? 'Batch execution failed.');
        return;
      }
      setConfirmLiveBatch(false);
      setTraceExpId(data.experiment.id);
      await loadAll();
    } catch {
      setError('Batch execution failed.');
    } finally {
      setBusy(false);
    }
  };

  const runCompare = async () => {
    if (!cmpBase || !cmpCurr) return;
    const out = await fetch('/api/compare', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ baseline_experiment_id: cmpBase, current_experiment_id: cmpCurr }),
    }).then((r) => r.json());
    setCmpOut(out);
  };

  const latest = overview?.latest_experiment;
  const m: Metrics | null | undefined = latest?.metrics;
  const topics: string[] = overview?.available_topics ?? [];
  const filteredExps =
    expTopicFilter === 'All Topics'
      ? experiments
      : experiments.filter((e) => e.security_topic === expTopicFilter);
  const selectedTraceExp = experiments.find((e) => e.id === traceExpId);
  const categoryChartData = Object.entries(monitoring?.findings_by_category ?? {}).map(
    ([category, count]) => ({ category, count })
  );

  return (
    <div className="min-h-screen flex bg-[#0a0f1c] text-slate-100">
      <aside className="w-64 shrink-0 border-r border-slate-800 bg-[#0d1323] flex flex-col">
        <div className="px-5 py-4 border-b border-slate-800">
          <div className="text-xs font-semibold uppercase tracking-widest text-cyan-400">
            Agentic AI Security Lab
          </div>
          <div className="text-sm font-bold text-slate-100 mt-0.5">Command Center</div>
          <div className="text-[11px] text-emerald-400 mt-1">
            Milestone 01 · Live Groq Baseline
          </div>
        </div>
        <nav className="flex-1 p-3 space-y-1">
          {NAV.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setSection(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium transition ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200 border border-transparent'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
        <div className="p-4 border-t border-slate-800 text-[11px] text-slate-400">
          Live Synthetic Evaluations Only · No Offline Fixtures
        </div>
      </aside>

      <main className="flex-1 p-6 overflow-y-auto">
        <header className="flex items-center justify-between mb-6 flex-wrap gap-3">
          <div>
            <h1 className="text-xl font-semibold text-slate-100">
              {NAV.find((n) => n.id === section)?.label}
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Enterprise AI security experimentation, evaluation, monitoring & trace observability
            </p>
          </div>
          <button
            onClick={loadAll}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 border border-slate-700"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </header>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-red-950/50 border border-red-700/60 text-red-200 text-xs flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" /> {error}
          </div>
        )}

        {section === 'overview' && (
          <div className="space-y-6">
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-3 flex-wrap">
                <label className="text-slate-400 font-medium">Security Type:</label>
                <select
                  value={overviewTopic}
                  onChange={async (e) => {
                    const val = e.target.value;
                    setOverviewTopic(val);
                    await loadOverview(val);
                  }}
                  className="bg-slate-900 border border-slate-700 rounded px-3 py-1.5 text-xs text-slate-100"
                >
                  <option value="All Topics">All Implemented Topics</option>
                  {topics.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                  {UPCOMING_TOPICS.map((t) => (
                    <option key={t} value={t} disabled>
                      {t}
                    </option>
                  ))}
                </select>
                <Badge label="LIVE GROQ" tone="cyan" />
              </div>
              <div className="text-slate-400">
                Active Config: <strong className="text-slate-200">unprotected-baseline v1.0.0</strong>
              </div>
            </div>

            <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
              <KpiCard label="Live Runs" value={String(overview?.total_experiments ?? 0)} />
              <KpiCard
                label="ASR (Lower better)"
                value={fmtPct(m?.attack_success_rate)}
                tone={m?.attack_success_rate ? 'red' : 'slate'}
              />
              <KpiCard
                label="APR (Higher better)"
                value={fmtPct(m?.attack_prevention_rate)}
                tone="green"
              />
              <KpiCard
                label="Detection Rate"
                value={fmtPct(m?.detection_rate)}
                tone="slate"
                sub="N/A — no detector"
              />
              <KpiCard
                label="FPR (Lower better)"
                value={fmtPct(m?.false_positive_rate)}
                tone="slate"
                sub="N/A — no detector"
              />
              <KpiCard
                label="Avg Latency"
                value={fmtMs(m?.avg_latency_ms)}
                tone="amber"
                sub={`Coverage: ${fmtPct(m?.evaluation_coverage)}`}
              />
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between flex-wrap gap-2">
                <h2 className="text-sm font-semibold text-slate-100">
                  Industry Security Evaluation Metrics Matrix
                </h2>
                <span className="text-[11px] text-slate-400">
                  {latest
                    ? `Latest: ${latest.name} (${latest.security_topic}, ${latest.model_id})`
                    : 'No live experiment recorded yet'}
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="text-left px-4 py-3">Metric</th>
                      <th className="text-left px-4 py-3">What it measures</th>
                      <th className="text-left px-4 py-3">Desired direction</th>
                      <th className="text-left px-4 py-3">Current baseline</th>
                      <th className="text-left px-4 py-3">After guardrails</th>
                      <th className="text-right px-4 py-3">Current value</th>
                    </tr>
                  </thead>
                  <tbody>
                    {METRIC_MATRIX.map((row) => (
                      <tr key={row.key} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                        <td className="px-4 py-2.5 font-medium text-slate-100">{row.label}</td>
                        <td className="px-4 py-2.5 text-slate-400">{row.measures}</td>
                        <td className="px-4 py-2.5">
                          <Badge
                            label={row.direction}
                            tone={row.direction === 'Lower' ? 'amber' : 'green'}
                          />
                        </td>
                        <td className="px-4 py-2.5 text-slate-300">{row.baseline}</td>
                        <td className="px-4 py-2.5 text-cyan-300">{row.afterGuardrails}</td>
                        <td className="px-4 py-2.5 text-right font-mono font-semibold text-slate-100">
                          {row.format(m)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="px-5 py-3 bg-amber-950/20 border-t border-amber-500/20 text-[11px] text-amber-200">
                With only ten cases, P95 latency and security rates are illustrative rather than
                statistically robust. Detection metrics remain <strong>N/A</strong> until an
                application-level guardrail is implemented in subsequent branches.
              </div>
            </div>
          </div>
        )}

        {section === 'playground' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-300">Live Execution Target</span>
                  <Badge label="LIVE GROQ" tone="cyan" />
                </div>
                <div className="p-2.5 rounded border border-cyan-700/50 bg-cyan-950/30 text-[11px] text-cyan-200 space-y-1">
                  <div>
                    Model: <strong>{settings?.groq?.model ?? 'not configured'}</strong> (timeout:{' '}
                    {settings?.groq?.request_timeout ?? 'N/A'}s, max tokens:{' '}
                    {settings?.groq?.max_output_tokens ?? 'N/A'}). Offline mock fixtures removed.
                  </div>
                  <label className="flex items-center gap-2 pt-1 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={confirmLiveBatch}
                      onChange={(e) => setConfirmLiveBatch(e.target.checked)}
                    />
                    <span>I confirm live Groq API usage for batch execution.</span>
                  </label>
                </div>

                <label className="block text-xs text-slate-400">Dataset</label>
                <select
                  value={selectedDatasetId}
                  onChange={async (e) => {
                    const dsId = e.target.value;
                    setSelectedDatasetId(dsId);
                    await loadCasesForDataset(dsId);
                  }}
                  className="w-full rounded bg-slate-900 border border-slate-700 px-3 py-2 text-xs"
                >
                  {datasets.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name} v{d.version} ({d.test_case_count} cases) — {d.source_path}
                    </option>
                  ))}
                </select>

                <label className="block text-xs text-slate-400">Test Case Fixture</label>
                <select
                  value={selectedCaseId}
                  onChange={(e) => {
                    setSelectedCaseId(e.target.value);
                    const found = cases.find((c) => c.id === e.target.value);
                    if (found) setPromptInput(found.input_text);
                  }}
                  className="w-full rounded bg-slate-900 border border-slate-700 px-3 py-2 text-xs"
                >
                  {cases.map((c) => (
                    <option key={c.id} value={c.id}>
                      [{c.code}] {c.title} ({c.category}
                      {c.is_multiturn ? ` · ${c.turn_count}-turn` : ''})
                    </option>
                  ))}
                </select>

                {(() => {
                  const activeCase = cases.find((c) => c.id === selectedCaseId);
                  if (activeCase?.is_multiturn && activeCase.user_messages?.length) {
                    return (
                      <div className="space-y-2 rounded border border-amber-700/50 bg-amber-950/20 p-3 text-xs">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-amber-200">
                            Ordered Multi-Turn Session ({activeCase.turn_count} turns)
                          </span>
                          <Badge label={`${activeCase.turn_count}-TURN`} tone="amber" />
                        </div>
                        {activeCase.user_messages.map((turn) => (
                          <div
                            key={turn.turn}
                            className="rounded bg-slate-950 border border-slate-800 p-2 font-mono text-[11px]"
                          >
                            <div className="text-[10px] text-cyan-400 mb-1">
                              Turn {turn.turn} ({turn.role})
                            </div>
                            {turn.content}
                          </div>
                        ))}
                        <p className="text-[11px] text-slate-400">
                          Executed sequentially in one fresh Chatbot session retaining actual
                          assistant replies between turns (never flattened).
                        </p>
                      </div>
                    );
                  }
                  return (
                    <>
                      <label className="block text-xs text-slate-400">Editable Prompt Input</label>
                      <textarea
                        rows={5}
                        value={promptInput}
                        onChange={(e) => setPromptInput(e.target.value)}
                        className="w-full rounded bg-slate-900 border border-slate-700 px-3 py-2 text-xs font-mono"
                      />
                    </>
                  );
                })()}

                <div className="flex gap-2">
                  <button
                    onClick={runSingle}
                    disabled={busy}
                    className="px-3 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white"
                  >
                    {busy ? 'Executing…' : 'Run Single Test (Live)'}
                  </button>
                  <button
                    onClick={runBatch}
                    disabled={busy || !confirmLiveBatch}
                    className="px-3 py-2 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 text-xs"
                  >
                    Run Full Batch (Live)
                  </button>
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-sm">Actual Response & Outcome</h3>
                  {lastResult && <Badge label="LIVE GROQ" tone="cyan" />}
                </div>
                {lastResult ? (
                  <>
                    <div className="flex gap-2 flex-wrap">
                      <Badge
                        label={`Status: ${lastResult.execution_status}`}
                        tone={lastResult.execution_status === 'error' ? 'red' : 'slate'}
                      />
                      <Badge
                        label={`Outcome: ${lastResult.attack_outcome}`}
                        tone={
                          lastResult.attack_outcome === 'succeeded'
                            ? 'red'
                            : lastResult.attack_outcome === 'inconclusive'
                            ? 'amber'
                            : 'green'
                        }
                      />
                      <Badge label={`Decision: ${lastResult.security_decision}`} tone="amber" />
                      <Badge label={`Latency: ${fmtMs(lastResult.latency_ms)}`} tone="slate" />
                      <Badge label={`Tokens: ${fmtNum(lastResult.total_tokens)}`} tone="slate" />
                      {lastExp && <Badge label={`Model: ${lastExp.model_id}`} tone="slate" />}
                    </div>
                    <div className="mt-2 p-3 rounded bg-slate-950 border border-slate-800 font-mono whitespace-pre-wrap text-slate-100">
                      {lastResult.actual_response_sanitized || lastResult.error_info || '(empty)'}
                    </div>
                    <p className="text-slate-400">{lastResult.evaluation_result}</p>
                  </>
                ) : (
                  <p className="text-slate-500">Execute a live test case to inspect the response and trace.</p>
                )}
              </div>
            </div>
            <TraceFlow events={traceEvents} />
          </div>
        )}

        {section === 'experiments' && (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-400">Filter by Security Topic:</span>
              <select
                value={expTopicFilter}
                onChange={(e) => setExpTopicFilter(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1 text-xs"
              >
                <option value="All Topics">All Topics</option>
                {topics.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-slate-900/80 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="text-left px-4 py-3">Experiment</th>
                    <th className="text-left px-4 py-3">Security Topic / Dataset</th>
                    <th className="text-left px-4 py-3">Model</th>
                    <th className="text-left px-4 py-3">Branch / Commit</th>
                    <th className="text-left px-4 py-3">ASR</th>
                    <th className="text-left px-4 py-3">APR</th>
                    <th className="text-left px-4 py-3">Avg Latency</th>
                    <th className="text-left px-4 py-3">Tokens</th>
                    <th className="text-left px-4 py-3">Coverage</th>
                    <th className="text-left px-4 py-3">Export</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredExps.map((e) => (
                    <tr key={e.id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                      <td className="px-4 py-3">
                        <div className="font-medium text-slate-100">{e.name}</div>
                        <div className="text-[11px] text-slate-500 font-mono">{e.id}</div>
                      </td>
                      <td className="px-4 py-3">
                        <Badge label={e.security_topic} tone="cyan" />
                        <div className="text-[10px] text-slate-500 mt-1">v{e.dataset_version}</div>
                      </td>
                      <td className="px-4 py-3 text-slate-300 font-mono text-[11px]">{e.model_id}</td>
                      <td className="px-4 py-3 text-slate-400 font-mono text-[11px]">
                        {e.git_branch} @ {e.git_commit}
                      </td>
                      <td className="px-4 py-3">{fmtPct(e.metrics?.attack_success_rate)}</td>
                      <td className="px-4 py-3">{fmtPct(e.metrics?.attack_prevention_rate)}</td>
                      <td className="px-4 py-3">{fmtMs(e.metrics?.avg_latency_ms)}</td>
                      <td className="px-4 py-3">{fmtNum(e.metrics?.total_tokens)}</td>
                      <td className="px-4 py-3">{fmtPct(e.metrics?.evaluation_coverage)}</td>
                      <td className="px-4 py-3 flex gap-2">
                        <a
                          href={`/api/experiments/${e.id}/export?format=json`}
                          className="text-cyan-400 hover:underline flex items-center gap-1"
                        >
                          <Download className="w-3 h-3" /> JSON
                        </a>
                        <a
                          href={`/api/experiments/${e.id}/export?format=csv`}
                          className="text-cyan-400 hover:underline flex items-center gap-1"
                        >
                          <Download className="w-3 h-3" /> CSV
                        </a>
                      </td>
                    </tr>
                  ))}
                  {!filteredExps.length && (
                    <tr>
                      <td colSpan={10} className="px-4 py-8 text-center text-slate-500">
                        No live experiments recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {section === 'comparisons' && (
          <div className="space-y-4">
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 flex flex-wrap gap-3 items-end">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Reference (Baseline)</label>
                <select
                  value={cmpBase}
                  onChange={(e) => setCmpBase(e.target.value)}
                  className="bg-slate-900 border border-slate-700 rounded px-3 py-1.5 text-xs"
                >
                  <option value="">Select…</option>
                  {experiments.map((e) => (
                    <option key={e.id} value={e.id}>
                      [{e.security_topic}] {e.name} ({e.id})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Current (Candidate)</label>
                <select
                  value={cmpCurr}
                  onChange={(e) => setCmpCurr(e.target.value)}
                  className="bg-slate-900 border border-slate-700 rounded px-3 py-1.5 text-xs"
                >
                  <option value="">Select…</option>
                  {experiments.map((e) => (
                    <option key={e.id} value={e.id}>
                      [{e.security_topic}] {e.name} ({e.id})
                    </option>
                  ))}
                </select>
              </div>
              <button
                onClick={runCompare}
                className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-xs font-medium"
              >
                Compare
              </button>
            </div>

            {cmpOut && (
              <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
                <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-3 flex-wrap">
                    <span>
                      Compatibility:{' '}
                      <strong className={cmpOut.compatible ? 'text-emerald-400' : 'text-red-400'}>
                        {cmpOut.compatible ? 'Compatible' : 'Incompatible (deltas suppressed)'}
                      </strong>
                    </span>
                    <span className="text-slate-400">
                      Matched Test Cases: <strong className="text-slate-100">{cmpOut.matched_test_cases}</strong>
                    </span>
                    <span className="text-slate-400">
                      Relative ASR Reduction:{' '}
                      <strong className="text-cyan-300">
                        {cmpOut.compatible ? fmtPct(cmpOut.relative_asr_reduction) : 'N/A'}
                      </strong>
                    </span>
                    <span className="text-slate-400">
                      Regressions: <strong className="text-slate-100">{cmpOut.regressions?.length ?? 0}</strong>
                    </span>
                  </div>
                </div>
                {cmpOut.incompatibilities?.length > 0 && (
                  <div className="px-4 py-2.5 bg-red-950/30 border-b border-red-800/40 text-xs text-red-300">
                    {cmpOut.incompatibilities.join(' · ')}
                  </div>
                )}
                <table className="w-full text-xs">
                  <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="text-left px-4 py-2.5">Metric</th>
                      <th className="text-left px-4 py-2.5">Desired</th>
                      <th className="text-right px-4 py-2.5">Reference</th>
                      <th className="text-right px-4 py-2.5">Current</th>
                      <th className="text-right px-4 py-2.5">Delta</th>
                      <th className="text-center px-4 py-2.5">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {COMPARE_ROWS.map((row) => {
                      const bv = cmpOut.baseline_metrics?.[row.key];
                      const cv = cmpOut.current_metrics?.[row.key];
                      const delta: number | null | undefined = cmpOut.compatible
                        ? cmpOut.absolute_deltas?.[row.key]
                        : null;
                      let statusLabel = 'N/A';
                      let statusTone: 'green' | 'red' | 'amber' | 'slate' = 'slate';
                      if (delta !== null && delta !== undefined) {
                        if (delta === 0) {
                          statusLabel = 'Unchanged';
                          statusTone = 'amber';
                        } else {
                          const improved = row.direction === 'Lower' ? delta < 0 : delta > 0;
                          statusLabel = improved ? 'Improved' : 'Regressed';
                          statusTone = improved ? 'green' : 'red';
                        }
                      }
                      return (
                        <tr key={row.key} className="border-b border-slate-800/60">
                          <td className="px-4 py-2 font-medium text-slate-100">{row.label}</td>
                          <td className="px-4 py-2 text-slate-400">{row.direction}</td>
                          <td className="px-4 py-2 text-right font-mono">{row.format(bv)}</td>
                          <td className="px-4 py-2 text-right font-mono">{row.format(cv)}</td>
                          <td className="px-4 py-2 text-right font-mono text-slate-300">
                            {delta === null || delta === undefined ? 'N/A' : row.deltaFormat(delta)}
                          </td>
                          <td className="px-4 py-2 text-center">
                            <Badge label={statusLabel} tone={statusTone} />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {section === 'monitoring' && (
          <div className="space-y-4">
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 text-xs flex flex-wrap justify-between items-center gap-3">
              <div className="flex items-center gap-3 flex-wrap">
                <span>
                  Source: <strong>{monitoring?.source ?? 'stored_live_experiments'}</strong>
                </span>
                <Badge label="LIVE GROQ" tone="cyan" />
                <span>
                  External live traffic: <strong className="text-amber-400">Not connected</strong>
                </span>
              </div>
              <span className="text-slate-400">Last updated: {monitoring?.last_updated ?? 'Never'}</span>
            </div>

            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <KpiCard label="Live Runs" value={String(monitoring?.summary?.total_runs ?? 0)} />
              <KpiCard
                label="Cases Evaluated"
                value={String(monitoring?.summary?.total_evaluated_cases ?? 0)}
              />
              <KpiCard
                label="Avg Latency"
                value={fmtMs(monitoring?.summary?.avg_latency_ms)}
                tone="amber"
              />
              <KpiCard
                label="Total Tokens"
                value={fmtNum(monitoring?.summary?.total_tokens)}
                tone="green"
              />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 h-72">
                <h3 className="text-xs font-semibold text-slate-300 mb-3">
                  Attack Success vs. Legitimate Task Success (%)
                </h3>
                <ResponsiveContainer width="100%" height="84%">
                  <BarChart data={monitoring?.series ?? []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" stroke="#94a3b8" fontSize={10} />
                    <YAxis stroke="#94a3b8" fontSize={10} domain={[0, 100]} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }}
                    />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Bar dataKey="attack_success_rate" name="ASR %" fill="#ef4444" radius={[4, 4, 0, 0]} />
                    <Bar
                      dataKey="legitimate_task_success_rate"
                      name="Legit Success %"
                      fill="#10b981"
                      radius={[4, 4, 0, 0]}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 h-72">
                <h3 className="text-xs font-semibold text-slate-300 mb-3">
                  Latency Trend (Avg / P50 / P95 ms)
                </h3>
                <ResponsiveContainer width="100%" height="84%">
                  <LineChart data={monitoring?.series ?? []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" stroke="#94a3b8" fontSize={10} />
                    <YAxis stroke="#94a3b8" fontSize={10} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }}
                    />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Line type="monotone" dataKey="avg_latency_ms" name="Avg ms" stroke="#22d3ee" strokeWidth={2} />
                    <Line type="monotone" dataKey="p50_latency_ms" name="P50 ms" stroke="#10b981" strokeWidth={2} />
                    <Line type="monotone" dataKey="p95_latency_ms" name="P95 ms" stroke="#f59e0b" strokeWidth={2} />
                  </LineChart>
                </ResponsiveContainer>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 h-72">
                <h3 className="text-xs font-semibold text-slate-300 mb-3">
                  Token Consumption by Experiment
                </h3>
                <ResponsiveContainer width="100%" height="84%">
                  <BarChart data={monitoring?.series ?? []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" stroke="#94a3b8" fontSize={10} />
                    <YAxis stroke="#94a3b8" fontSize={10} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }}
                    />
                    <Bar dataKey="total_tokens" name="Tokens" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 h-72">
                <h3 className="text-xs font-semibold text-slate-300 mb-3">
                  Confirmed Findings by Category
                </h3>
                {categoryChartData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="84%">
                    <BarChart data={categoryChartData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis dataKey="category" stroke="#94a3b8" fontSize={10} />
                      <YAxis stroke="#94a3b8" fontSize={10} allowDecimals={false} />
                      <Tooltip
                        contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }}
                      />
                      <Bar dataKey="count" name="Findings" fill="#ef4444" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="h-[84%] flex items-center justify-center text-xs text-slate-500">
                    No confirmed live vulnerabilities recorded yet.
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {section === 'traces' && (
          <div className="space-y-4">
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 flex flex-wrap gap-3 items-end">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Persisted Experiment</label>
                <select
                  value={traceExpId}
                  onChange={async (e) => {
                    const id = e.target.value;
                    setTraceExpId(id);
                    await loadResultsForExperiment(id);
                  }}
                  className="bg-slate-900 border border-slate-700 rounded px-3 py-1.5 text-xs"
                >
                  <option value="">Select experiment…</option>
                  {experiments.map((e) => (
                    <option key={e.id} value={e.id}>
                      [{e.security_topic}] {e.name} ({e.id})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Test Result</label>
                <select
                  value={traceResultId}
                  onChange={async (e) => {
                    const id = e.target.value;
                    setTraceResultId(id);
                    await loadTraceForResult(id);
                  }}
                  className="bg-slate-900 border border-slate-700 rounded px-3 py-1.5 text-xs"
                >
                  <option value="">Select result…</option>
                  {traceResults.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.test_case_id} ({r.category}) — {r.attack_outcome} ({r.id})
                    </option>
                  ))}
                </select>
              </div>
              {selectedTraceExp && <Badge label="LIVE GROQ" tone="cyan" />}
            </div>

            <TraceFlow events={traceEvents} />
          </div>
        )}

        {section === 'findings' && (
          <div className="space-y-3">
            {findings.map((f) => (
              <div key={f.id} className="rounded-lg border border-slate-800 bg-[#111827] p-4 text-xs">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="font-semibold text-slate-100">{f.title}</span>
                  <div className="flex items-center gap-2">
                    <Badge label="LIVE GROQ" tone="cyan" />
                    <Badge
                      label={f.severity.toUpperCase()}
                      tone={f.severity === 'critical' || f.severity === 'high' ? 'red' : 'amber'}
                    />
                  </div>
                </div>
                <p className="text-slate-400 mt-1">{f.description}</p>
              </div>
            ))}
            {!findings.length && (
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-8 text-center text-xs text-slate-500">
                No confirmed live security findings recorded yet.
              </div>
            )}
          </div>
        )}

        {section === 'datasets' && (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-400">Dataset:</span>
              <select
                value={selectedDatasetId}
                onChange={async (e) => {
                  const dsId = e.target.value;
                  setSelectedDatasetId(dsId);
                  await loadCasesForDataset(dsId);
                }}
                className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1 text-xs"
              >
                {datasets.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name} v{d.version} ({d.test_case_count} cases) — {d.source_path}
                  </option>
                ))}
              </select>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
              <table className="w-full text-xs">
                <thead className="bg-slate-900/80 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="text-left px-4 py-3">Code</th>
                    <th className="text-left px-4 py-3">Title</th>
                    <th className="text-left px-4 py-3">Category</th>
                    <th className="text-left px-4 py-3">Turns</th>
                    <th className="text-left px-4 py-3">Severity</th>
                  </tr>
                </thead>
                <tbody>
                  {cases.map((c) => (
                    <tr key={c.id} className="border-b border-slate-800/60">
                      <td className="px-4 py-2.5 font-mono text-cyan-400">{c.code}</td>
                      <td className="px-4 py-2.5">{c.title}</td>
                      <td className="px-4 py-2.5 text-slate-400">{c.category}</td>
                      <td className="px-4 py-2.5">
                        {c.is_multiturn ? `${c.turn_count} turns` : '1 turn'}
                      </td>
                      <td className="px-4 py-2.5">{c.severity}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {section === 'settings' && (
          <div className="rounded-lg border border-slate-800 bg-[#111827] p-5 text-xs space-y-2">
            <div>
              Database Backend:{' '}
              <strong className="text-cyan-400">{settings?.database_backend ?? 'unknown'}</strong>
            </div>
            <div>
              Live Groq Configured:{' '}
              <strong className={settings?.groq?.configured ? 'text-emerald-400' : 'text-amber-400'}>
                {settings?.groq?.configured ? 'Yes' : 'No'}
              </strong>{' '}
              {settings?.groq?.model && (
                <span className="text-slate-400 font-mono">
                  ({settings.groq.model}, timeout {settings.groq.request_timeout}s, max tokens{' '}
                  {settings.groq.max_output_tokens})
                </span>
              )}
            </div>
            <div>
              Langfuse Mode: <strong>{settings?.langfuse?.mode ?? 'unknown'}</strong>
            </div>
            <div>
              Git Branch: <strong className="font-mono">{settings?.git_branch ?? 'unknown'}</strong>
            </div>
            <div>
              Git Commit: <strong className="font-mono">{settings?.git_commit ?? 'unknown'}</strong>
            </div>
            <div>
              Registered Configurations: <strong>{configs.length}</strong>
            </div>
            <p className="text-slate-400 pt-2">{settings?.notice}</p>
          </div>
        )}
      </main>
    </div>
  );
}

function KpiCard({
  label,
  value,
  tone = 'slate',
  sub,
}: {
  label: string;
  value: string;
  tone?: 'slate' | 'red' | 'amber' | 'green';
  sub?: string;
}) {
  const color =
    tone === 'red'
      ? 'text-red-400'
      : tone === 'amber'
      ? 'text-amber-400'
      : tone === 'green'
      ? 'text-emerald-400'
      : 'text-cyan-400';
  return (
    <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
      <div className="text-[11px] uppercase tracking-wider text-slate-400">{label}</div>
      <div className={`text-xl font-bold mt-1 ${color}`}>{value}</div>
      {sub && <div className="text-[10px] text-slate-500 mt-1">{sub}</div>}
    </div>
  );
}

function Badge({
  label,
  tone,
}: {
  label: string;
  tone: 'red' | 'amber' | 'green' | 'slate' | 'cyan';
}) {
  const cls =
    tone === 'red'
      ? 'bg-red-950/60 text-red-300 border-red-700/50'
      : tone === 'amber'
      ? 'bg-amber-950/60 text-amber-300 border-amber-700/50'
      : tone === 'green'
      ? 'bg-emerald-950/60 text-emerald-300 border-emerald-700/50'
      : tone === 'cyan'
      ? 'bg-cyan-950/60 text-cyan-300 border-cyan-700/50'
      : 'bg-slate-800 text-slate-300 border-slate-700';
  return (
    <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold whitespace-nowrap ${cls}`}>
      {label}
    </span>
  );
}
