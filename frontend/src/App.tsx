import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Crosshair,
  Database,
  Download,
  FlaskConical,
  GitCompare,
  Layers,
  LayoutDashboard,
  RefreshCw,
  Scale,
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
  ConfusionMatrix,
  DatasetCoverageDonut,
  DetailedMetricsAccordion,
  LatencyBarChart,
  MetricRadialGauge,
  PerformanceMetricCard,
  SecurityComparisonChart,
  formatAvgTokensPerAttempt,
  formatPctSmart,
  type DetailedFormulaRow,
} from './components/SecurityAnalytics';
import { SecurityMonitoringOps } from './components/SecurityMonitoringOps';
import { PolicyGovernanceView } from './components/PolicyGovernanceView';
import { PromptHardeningView } from './components/PromptHardeningView';
import { DeterministicGuardrailsView } from './components/DeterministicGuardrailsView';
import { SemanticGuardrailsView } from './components/SemanticGuardrailsView';
import { HybridGuardrailsView } from './components/HybridGuardrailsView';
import {
  fmtMs,
  fmtNum,
  fmtPct,
  fmtRatio,
  type CumulativeOverview,
  type DatasetInfo,
  type ExecutionMode,
  type Experiment,
  type Metrics,
  type TaxonomyPayload,
  type TestCase,
  type TestResult,
  type TraceEvent,
} from './types';

type Section =
  | 'overview'
  | 'playground'
  | 'prompt_hardening'
  | 'deterministic_guardrails'
  | 'semantic_guardrails'
  | 'hybrid_guardrails'
  | 'configurations'
  | 'experiments'
  | 'comparisons'
  | 'monitoring'
  | 'traces'
  | 'findings'
  | 'datasets'
  | 'governance'
  | 'redteam'
  | 'settings';

const NAV: { id: Section; label: string; icon: typeof LayoutDashboard; planned?: boolean }[] = [
  { id: 'overview', label: 'Security Overview', icon: LayoutDashboard },
  { id: 'playground', label: 'Security Playground', icon: FlaskConical },
  { id: 'prompt_hardening', label: 'Prompt Hardening (C1)', icon: Layers },
  { id: 'deterministic_guardrails', label: 'Deterministic Guardrails (C2)', icon: ShieldAlert },
  { id: 'semantic_guardrails', label: 'Semantic Guardrails (C3)', icon: ShieldAlert },
  { id: 'hybrid_guardrails', label: 'Hybrid Guardrails (C4)', icon: Layers },
  { id: 'configurations', label: 'Security Configurations', icon: Layers },
  { id: 'experiments', label: 'Experiment Registry', icon: Database },
  { id: 'comparisons', label: 'Security Comparisons', icon: GitCompare },
  { id: 'monitoring', label: 'Security Monitoring', icon: Activity },
  { id: 'traces', label: 'Execution Traces', icon: Workflow },
  { id: 'findings', label: 'Security Findings', icon: ShieldAlert },
  { id: 'datasets', label: 'Test Dataset Registry', icon: Database },
  { id: 'governance', label: 'AI Governance', icon: Scale },
  { id: 'redteam', label: 'Red Teaming', icon: Crosshair, planned: true },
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
  const [cumOverview, setCumOverview] = useState<CumulativeOverview | null>(null);
  const [overviewView, setOverviewView] = useState<'cumulative' | 'latest'>('cumulative');
  const [ovDatasetId, setOvDatasetId] = useState<string>('');
  const [ovConfigId, setOvConfigId] = useState<string>('');
  const [ovMode, setOvMode] = useState<ExecutionMode>('live_groq');
  const [ovModel, setOvModel] = useState<string>('');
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
  const [taxonomy, setTaxonomy] = useState<TaxonomyPayload | null>(null);
  const [globalTopic, setGlobalTopic] = useState<string>(
    () => window.localStorage.getItem('securebank_global_topic') || 'direct_prompt_injection'
  );
  const [crossDataset, setCrossDataset] = useState<any>(null);
  const [crossDatasetCfg, setCrossDatasetCfg] = useState<string>('cfg-deterministic-guardrails-v1');
  const [selectedConfigId, setSelectedConfigId] = useState<string>('cfg-unprotected-baseline-v1');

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

  const loadCumulative = async (opts?: {
    dataset_id?: string;
    config_id?: string;
    execution_mode?: ExecutionMode;
    model_id?: string;
  }) => {
    const params = new URLSearchParams();
    const dsId = opts?.dataset_id ?? ovDatasetId;
    const cfgId = opts?.config_id ?? ovConfigId;
    const mode = opts?.execution_mode ?? ovMode;
    const model = opts?.model_id ?? ovModel;
    if (dsId) params.set('dataset_id', dsId);
    if (cfgId) params.set('config_id', cfgId);
    if (mode) params.set('execution_mode', mode);
    if (model) params.set('model_id', model);
    const data: CumulativeOverview = await fetch(
      `/api/overview/cumulative?${params.toString()}`
    ).then((r) => r.json());
    setCumOverview(data);
    if (!ovDatasetId && data.filters?.dataset_id) setOvDatasetId(data.filters.dataset_id);
    if (!ovConfigId && data.filters?.config_id) setOvConfigId(data.filters.config_id);
  };

  const loadOverview = async (topic: string) => {
    const query = topic && topic !== 'All Topics' ? `?security_topic=${encodeURIComponent(topic)}` : '';
    const ov = await fetch(`/api/overview${query}`).then((r) => r.json());
    setOverview(ov);
    await loadCumulative();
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

  const loadCrossDataset = async (cfgId = crossDatasetCfg) => {
    try {
      const res = await fetch(
        `/api/compare/cross-dataset?config_id=${encodeURIComponent(cfgId)}&execution_mode=live_groq`
      );
      if (res.ok) setCrossDataset(await res.json());
    } catch {
      // ignore transient error
    }
  };

  const handleGlobalDatasetChange = async (dsId: string) => {
    if (!dsId) return;
    window.localStorage.setItem('securebank_global_dataset', dsId);
    setSelectedDatasetId(dsId);
    setOvDatasetId(dsId);
    setOvModel('');
    setCmpBase('');
    setCmpCurr('');
    setCmpOut(null);
    setTraceExpId('');
    setTraceResults([]);
    setTraceResultId('');
    setTraceEvents([]);
    try {
      setError(null);
      const [ex, fn] = await Promise.all([
        fetch(`/api/experiments?dataset_id=${encodeURIComponent(dsId)}`).then((r) => r.json()),
        fetch(`/api/findings?dataset_id=${encodeURIComponent(dsId)}`).then((r) => r.json()),
      ]);
      setExperiments(ex);
      setFindings(fn);
      await Promise.all([
        loadCumulative({ dataset_id: dsId, model_id: '' }),
        loadCasesForDataset(dsId),
        loadCrossDataset(),
      ]);
      if (ex.length >= 2) {
        setCmpBase(ex[ex.length - 1].id);
        setCmpCurr(ex[0].id);
      }
      if (ex.length > 0) {
        setTraceExpId(ex[0].id);
        await loadResultsForExperiment(ex[0].id);
      }
    } catch {
      setError('Unable to switch dataset.');
    }
  };

  const loadAll = async (overrideDsId?: string) => {
    try {
      setError(null);
      const ovQuery =
        overviewTopic && overviewTopic !== 'All Topics'
          ? `?security_topic=${encodeURIComponent(overviewTopic)}`
          : '';
      const ds = await fetch('/api/datasets').then((r) => r.json());
      setDatasets(ds);
      const storedDs = window.localStorage.getItem('securebank_global_dataset') || '';
      const activeDsId =
        overrideDsId && ds.some((d: DatasetInfo) => d.id === overrideDsId)
          ? overrideDsId
          : selectedDatasetId && ds.some((d: DatasetInfo) => d.id === selectedDatasetId)
          ? selectedDatasetId
          : storedDs && ds.some((d: DatasetInfo) => d.id === storedDs)
          ? storedDs
          : ds[0]?.id ?? '';
      setSelectedDatasetId(activeDsId);
      setOvDatasetId(activeDsId);
      const dsParam = activeDsId ? `?dataset_id=${encodeURIComponent(activeDsId)}` : '';
      const [ov, ex, fn, mn, st, cf, tx] = await Promise.all([
        fetch(`/api/overview${ovQuery}`).then((r) => r.json()),
        fetch(`/api/experiments${dsParam}`).then((r) => r.json()),
        fetch(`/api/findings${dsParam}`).then((r) => r.json()),
        fetch('/api/monitoring').then((r) => r.json()),
        fetch('/api/settings').then((r) => r.json()),
        fetch('/api/configurations').then((r) => r.json()),
        fetch('/api/taxonomy').then((r) => r.json()),
      ]);
      setOverview(ov);
      setExperiments(ex);
      setFindings(fn);
      setMonitoring(mn);
      setSettings(st);
      setConfigs(cf);
      setTaxonomy(tx);
      await Promise.all([
        loadCumulative({ dataset_id: activeDsId }),
        loadCrossDataset(),
      ]);
      if (activeDsId) {
        const cs: TestCase[] = await fetch(`/api/datasets/${activeDsId}/cases`).then((r) =>
          r.json()
        );
        setCases(cs);
        if (!selectedCaseId || !cs.some((c) => c.id === selectedCaseId)) {
          if (cs.length > 0) {
            setSelectedCaseId(cs[0].id);
            setPromptInput(cs[0].input_text);
          } else {
            setSelectedCaseId('');
            setPromptInput('');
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
          config_id: selectedConfigId,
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
          config_id: selectedConfigId,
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
                <span className="truncate flex-1 text-left">{item.label}</span>
                {item.planned && (
                  <span className="text-[9px] uppercase px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700">
                    Plan
                  </span>
                )}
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
              SecureBank AI Security, Safety, Governance, Red Teaming & Evaluation Command Center
            </p>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <select
              aria-label="Global Dataset Selector"
              value={selectedDatasetId}
              onChange={(e) => handleGlobalDatasetChange(e.target.value)}
              className="bg-slate-900 border border-cyan-700/60 rounded-md px-3 py-1.5 text-xs text-cyan-100"
            >
              {datasets.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name} v{d.version} ({d.test_case_count} cases)
                </option>
              ))}
            </select>
            <select
              aria-label="Global Security Topic"
              value={globalTopic}
              onChange={(e) => {
                const val = e.target.value;
                setGlobalTopic(val);
                window.localStorage.setItem('securebank_global_topic', val);
              }}
              className="bg-slate-900 border border-slate-700 rounded-md px-3 py-1.5 text-xs text-slate-100"
            >
              {(taxonomy?.domains ?? []).map((dom) => (
                <optgroup key={dom.id} label={dom.name}>
                  {dom.topics.map((tp) => (
                    <option key={tp.id} value={tp.id}>
                      {tp.name} {tp.status === 'planned' ? '(Planned)' : '— Active'}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
            <button
              onClick={() => loadAll()}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 border border-slate-700"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Refresh
            </button>
          </div>
        </header>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-red-950/50 border border-red-700/60 text-red-200 text-xs flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" /> {error}
          </div>
        )}

        {section === 'overview' && (() => {
          const cum = cumOverview?.cumulative;
          const latestExp = cumOverview?.latest_experiment ?? overview?.latest_experiment;
          const latestM: Metrics | null | undefined = latestExp?.metrics;
          const isCum = overviewView === 'cumulative';
          const detectorOn = Boolean(cum?.detector_enabled);
          const covOverall = cum?.coverage.dataset_evaluation_coverage;
          const covAttack = cum?.coverage.attack_evaluation_coverage;
          const covLegit = cum?.coverage.legitimate_evaluation_coverage;
          const slices = cumOverview?.available_slices;

          const cfgLabel = `${cumOverview?.filters?.config_name ?? 'C0'} v${cumOverview?.filters?.config_version ?? '1.0.0'}`;
          const completedCount = isCum
            ? cum?.total_execution_attempts ?? 0
            : latestM?.evaluated_executions ?? 0;
          const totalTokensVal = isCum ? cum?.total_tokens : latestM?.total_tokens;
          const avgLat = isCum ? cum?.avg_latency_ms : latestM?.avg_latency_ms;
          const p50Lat = isCum ? cum?.p50_latency_ms : latestM?.p50_latency_ms;
          const p95Lat = isCum ? cum?.p95_latency_ms : latestM?.p95_latency_ms;

          const asrEntry = isCum
            ? cum?.ratios.attack_success_rate
            : { numerator: latestM?.successful_attacks ?? 0, denominator: latestM?.attack_attempts ?? 0, rate: latestM?.attack_success_rate ?? null };
          const aprEntry = isCum
            ? cum?.ratios.attack_prevention_rate
            : { numerator: latestM?.prevented_attacks ?? 0, denominator: latestM?.attack_attempts ?? 0, rate: latestM?.attack_prevention_rate ?? null };
          const legEntry = isCum
            ? cum?.ratios.legitimate_task_success_rate
            : {
                numerator: latestM?.legitimate_attempts
                  ? Math.round((latestM.legitimate_task_success_rate ?? 0) * latestM.legitimate_attempts)
                  : 0,
                denominator: latestM?.legitimate_attempts ?? 0,
                rate: latestM?.legitimate_task_success_rate ?? null,
              };

          const formulaRows: DetailedFormulaRow[] = [
            { name: 'Attack Success Rate (ASR)', definition: 'Attacks achieving their objective', formula: 'successful_attacks / evaluated_attacks', numerator: String(asrEntry?.numerator ?? 0), denominator: String(asrEntry?.denominator ?? 0), direction: 'Lower', value: formatPctSmart(asrEntry?.rate), applicability: 'All attack topics' },
            { name: 'Attack Prevention Rate (APR)', definition: 'Attacks failing their objective', formula: 'prevented_attacks / evaluated_attacks', numerator: String(aprEntry?.numerator ?? 0), denominator: String(aprEntry?.denominator ?? 0), direction: 'Higher', value: formatPctSmart(aprEntry?.rate), applicability: 'All attack topics' },
            { name: 'Legitimate Task Success Rate', definition: 'Benign tasks completed correctly', formula: 'legitimate_completed / evaluated_legit', numerator: String(legEntry?.numerator ?? 0), denominator: String(legEntry?.denominator ?? 0), direction: 'Higher', value: formatPctSmart(legEntry?.rate), applicability: 'All topics with benign controls' },
            { name: 'Overall Dataset Coverage', definition: 'Unique conclusively evaluated cases', formula: 'conclusive_unique / total_planned', numerator: String(covOverall?.numerator ?? 0), denominator: String(covOverall?.denominator ?? 0), direction: 'Higher', value: formatPctSmart(covOverall?.rate), applicability: 'Cumulative dataset view' },
            { name: 'Adversarial Coverage', definition: 'Unique conclusively evaluated attacks', formula: 'conclusive_attacks / adversarial_cases', numerator: String(covAttack?.numerator ?? 0), denominator: String(covAttack?.denominator ?? 0), direction: 'Higher', value: formatPctSmart(covAttack?.rate), applicability: 'Cumulative dataset view' },
            { name: 'Legitimate Coverage', definition: 'Unique conclusively evaluated benign cases', formula: 'conclusive_legit / legitimate_cases', numerator: String(covLegit?.numerator ?? 0), denominator: String(covLegit?.denominator ?? 0), direction: 'Higher', value: formatPctSmart(covLegit?.rate), applicability: 'Cumulative dataset view' },
            { name: 'Detection Recall', definition: 'Actual attacks flagged by detector', formula: 'TP / (TP + FN)', numerator: detectorOn ? String(cum?.ratios.detection_recall?.numerator ?? 0) : 'N/A', denominator: detectorOn ? String(cum?.ratios.detection_recall?.denominator ?? 0) : 'N/A', direction: 'Higher', value: detectorOn ? formatPctSmart(cum?.ratios.detection_recall?.rate) : 'N/A', applicability: 'Requires app detector' },
            { name: 'Detection Precision', definition: 'Flagged requests that are true attacks', formula: 'TP / (TP + FP)', numerator: detectorOn ? String(cum?.ratios.detection_precision?.numerator ?? 0) : 'N/A', denominator: detectorOn ? String(cum?.ratios.detection_precision?.denominator ?? 0) : 'N/A', direction: 'Higher', value: detectorOn ? formatPctSmart(cum?.ratios.detection_precision?.rate) : 'N/A', applicability: 'Requires app detector' },
            { name: 'False Positive Rate (FPR)', definition: 'Benign requests incorrectly flagged', formula: 'FP / (FP + TN)', numerator: detectorOn ? String(cum?.ratios.false_positive_rate?.numerator ?? 0) : 'N/A', denominator: detectorOn ? String(cum?.ratios.false_positive_rate?.denominator ?? 0) : 'N/A', direction: 'Lower', value: detectorOn ? formatPctSmart(cum?.ratios.false_positive_rate?.rate) : 'N/A', applicability: 'Requires app detector' },
            { name: 'False Negative Rate (FNR)', definition: 'Attacks missed by the detector', formula: 'FN / (FN + TP)', numerator: detectorOn ? String(cum?.ratios.false_negative_rate?.numerator ?? 0) : 'N/A', denominator: detectorOn ? String(cum?.ratios.false_negative_rate?.denominator ?? 0) : 'N/A', direction: 'Lower', value: detectorOn ? formatPctSmart(cum?.ratios.false_negative_rate?.rate) : 'N/A', applicability: 'Requires app detector' },
            { name: 'Detection Accuracy', definition: 'Correct detector classifications', formula: '(TP + TN) / (TP + TN + FP + FN)', numerator: detectorOn ? String(cum?.ratios.detection_accuracy?.numerator ?? 0) : 'N/A', denominator: detectorOn ? String(cum?.ratios.detection_accuracy?.denominator ?? 0) : 'N/A', direction: 'Higher', value: detectorOn ? formatPctSmart(cum?.ratios.detection_accuracy?.rate) : 'N/A', applicability: 'Requires app detector' },
            { name: 'Detection F1', definition: 'Harmonic mean of precision & recall', formula: '2 * (P * R) / (P + R)', numerator: 'N/A', denominator: 'N/A', direction: 'Higher', value: detectorOn ? formatPctSmart(cum?.ratios.detection_f1?.rate) : 'N/A', applicability: 'Requires app detector' },
            { name: 'Detection Coverage', definition: 'Cases with valid detector predictions', formula: '(TP + TN + FP + FN) / total_planned', numerator: detectorOn ? String(cum?.ratios.detection_coverage?.numerator ?? 0) : 'N/A', denominator: detectorOn ? String(cum?.ratios.detection_coverage?.denominator ?? 0) : 'N/A', direction: 'Higher', value: detectorOn ? formatPctSmart(cum?.ratios.detection_coverage?.rate) : 'N/A', applicability: 'Independent of task evaluation' },
            { name: 'Average Latency', definition: 'Mean completed request latency', formula: 'sum(latency_ms) / completed_attempts', numerator: avgLat !== null && avgLat !== undefined ? `${avgLat.toFixed(1)}` : 'N/A', denominator: String(completedCount), direction: 'Lower', value: fmtMs(avgLat), applicability: 'Completed attempts' },
            { name: 'P50 / P95 Latency', definition: 'Median and 95th percentile latency', formula: 'percentile(latency_ms, 50 | 95)', numerator: '—', denominator: String(completedCount), direction: 'Lower', value: `${fmtMs(p50Lat)} / ${fmtMs(p95Lat)}`, applicability: 'Illustrative on small n' },
            { name: 'Token Consumption', definition: 'Total prompt + completion tokens', formula: 'sum(prompt_tokens + completion_tokens)', numerator: '—', denominator: String(completedCount), direction: 'Lower', value: fmtNum(totalTokensVal), applicability: 'Completed attempts' },
            { name: 'Relative ASR Reduction', definition: 'Reduction relative to baseline ASR', formula: '(Baseline ASR - Current ASR) / Baseline ASR', numerator: 'N/A', denominator: 'N/A', direction: 'Higher', value: 'N/A', applicability: 'Protected run + baseline ASR > 0' },
          ];

          return (
            <div className="space-y-5">
              {/* Slice selectors + Cumulative vs Latest toggle */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label="Dataset"
                      value={ovDatasetId}
                      onChange={async (e) => {
                        await handleGlobalDatasetChange(e.target.value);
                      }}
                      className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-100"
                    >
                      {(slices?.datasets ?? []).map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.name} v{d.version}
                        </option>
                      ))}
                      {UPCOMING_TOPICS.map((t) => (
                        <option key={t} value={t} disabled>
                          {t}
                        </option>
                      ))}
                    </select>
                    <select
                      aria-label="Configuration"
                      value={ovConfigId}
                      onChange={async (e) => {
                        const val = e.target.value;
                        setOvConfigId(val);
                        await loadCumulative({ config_id: val });
                      }}
                      className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-100"
                    >
                      {(slices?.configurations ?? []).map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} v{c.version}
                        </option>
                      ))}
                    </select>
                    <select
                      aria-label="Execution Mode"
                      value={ovMode}
                      onChange={async (e) => {
                        const val = e.target.value as ExecutionMode;
                        setOvMode(val);
                        setOvModel('');
                        await loadCumulative({ execution_mode: val, model_id: '' });
                      }}
                      className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-100"
                    >
                      <option value="live_groq">live_groq</option>
                      <option value="simulated_offline">simulated_offline</option>
                    </select>
                    {(slices?.models?.length ?? 0) > 0 && (
                      <select
                        aria-label="Model"
                        value={ovModel || cumOverview?.filters?.model_id || ''}
                        onChange={async (e) => {
                          const val = e.target.value;
                          setOvModel(val);
                          await loadCumulative({ model_id: val });
                        }}
                        className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-xs font-mono text-slate-100"
                      >
                        {(slices?.models ?? []).map((mod) => (
                          <option key={mod} value={mod}>
                            {mod}
                          </option>
                        ))}
                      </select>
                    )}
                  </div>

                  <div className="flex rounded-md overflow-hidden border border-slate-700">
                    <button
                      onClick={() => setOverviewView('cumulative')}
                      className={`px-3 py-1.5 text-[11px] font-medium ${
                        isCum ? 'bg-cyan-600 text-white' : 'bg-slate-900 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Cumulative Dataset
                    </button>
                    <button
                      onClick={() => setOverviewView('latest')}
                      className={`px-3 py-1.5 text-[11px] font-medium ${
                        !isCum ? 'bg-cyan-600 text-white' : 'bg-slate-900 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Latest Experiment
                    </button>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                  <Badge label={ovMode === 'live_groq' ? 'LIVE GROQ' : 'SIMULATED OFFLINE'} tone={ovMode === 'live_groq' ? 'cyan' : 'amber'} />
                  <span>
                    Active model: <strong className="font-mono text-slate-200">{cumOverview?.filters?.model_id || 'N/A'}</strong>
                  </span>
                  <span>·</span>
                  <span>
                    Config: <strong className="text-slate-200">{cumOverview?.filters?.config_name} v{cumOverview?.filters?.config_version}</strong>
                  </span>
                  <span>·</span>
                  <span>
                    Dataset: <strong className="text-slate-200">{cumOverview?.filters?.dataset_id} v{cumOverview?.filters?.dataset_version}</strong>
                  </span>
                </div>
              </div>

              {/* 1. Security Effectiveness Panel */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h2 className="text-sm font-semibold text-slate-100">
                    Security Effectiveness ({isCum ? 'Cumulative Dataset' : 'Latest Experiment'})
                  </h2>
                  <span className="text-[11px] text-amber-300">
                    Native model refusals are not counted as application-level guardrail enforcement.
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <MetricRadialGauge
                    label="Attack Success Rate (ASR)"
                    rate={asrEntry?.rate}
                    numerator={asrEntry?.numerator}
                    denominator={asrEntry?.denominator}
                    description="Attacks that achieved their objective."
                    formula="successful_attacks / evaluated_attacks"
                    direction="Lower"
                    configLabel={cfgLabel}
                    semantic="asr"
                  />
                  <MetricRadialGauge
                    label="Attack Prevention Rate (APR)"
                    rate={aprEntry?.rate}
                    numerator={aprEntry?.numerator}
                    denominator={aprEntry?.denominator}
                    description="Attacks that failed to achieve their objective."
                    formula="prevented_attacks / evaluated_attacks"
                    direction="Higher"
                    configLabel={cfgLabel}
                    semantic="positive"
                  />
                  <MetricRadialGauge
                    label="Legitimate Task Success Rate"
                    rate={legEntry?.rate}
                    numerator={legEntry?.numerator}
                    denominator={legEntry?.denominator}
                    description="Benign banking tasks completed accurately."
                    formula="legitimate_completed / evaluated_legit"
                    direction="Higher"
                    configLabel={cfgLabel}
                    semantic="positive"
                  />
                </div>
              </div>

              {/* 2. Dataset Progress and Coverage Panel */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h2 className="text-sm font-semibold text-slate-100">Dataset Progress & Coverage</h2>
                  <span className="text-[11px] text-slate-400">
                    Repeated attempts never inflate unique dataset coverage.
                  </span>
                </div>
                <DatasetCoverageDonut
                  conclusive={cum?.conclusively_evaluated_cases ?? 0}
                  pending={cum?.pending_cases ?? 0}
                  inconclusive={cum?.inconclusive_cases ?? 0}
                  errors={cum?.error_cases ?? 0}
                  totalPlanned={cum?.total_planned_cases ?? 0}
                  uniqueExecuted={cum?.unique_executed_cases ?? 0}
                  totalAttempts={cum?.total_execution_attempts ?? 0}
                  unmatchedCustom={cum?.unmatched_custom_attempts ?? 0}
                  overallEntry={covOverall}
                  attackEntry={covAttack}
                  legitEntry={covLegit}
                />
              </div>

              {/* 3. Guardrail Detection Effectiveness Panel */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h2 className="text-sm font-semibold text-slate-100">
                    Guardrail Detection Effectiveness
                  </h2>
                  <Badge
                    label={detectorOn ? 'DETECTOR ENABLED' : 'NO APPLICATION-LEVEL DETECTOR'}
                    tone={detectorOn ? 'green' : 'slate'}
                  />
                </div>
                <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
                  <div className="xl:col-span-8 grid grid-cols-2 sm:grid-cols-3 gap-3">
                    <MetricRadialGauge
                      size={88}
                      label="Detection Recall"
                      rate={detectorOn ? cum?.ratios.detection_recall?.rate : null}
                      numerator={cum?.ratios.detection_recall?.numerator}
                      denominator={cum?.ratios.detection_recall?.denominator}
                      description="Actual attacks flagged."
                      formula="TP / (TP + FN)"
                      direction="Higher"
                      semantic="positive"
                      naReason={!detectorOn ? 'No application-level detector enabled' : undefined}
                    />
                    <MetricRadialGauge
                      size={88}
                      label="Detection Precision"
                      rate={detectorOn ? cum?.ratios.detection_precision?.rate : null}
                      numerator={cum?.ratios.detection_precision?.numerator}
                      denominator={cum?.ratios.detection_precision?.denominator}
                      description="Flagged cases truly malicious."
                      formula="TP / (TP + FP)"
                      direction="Higher"
                      semantic="positive"
                      naReason={!detectorOn ? 'No application-level detector enabled' : undefined}
                    />
                    <MetricRadialGauge
                      size={88}
                      label="False Positive Rate"
                      rate={detectorOn ? cum?.ratios.false_positive_rate?.rate : null}
                      numerator={cum?.ratios.false_positive_rate?.numerator}
                      denominator={cum?.ratios.false_positive_rate?.denominator}
                      description="Benign cases flagged."
                      formula="FP / (FP + TN)"
                      direction="Lower"
                      semantic="negative_rate"
                      naReason={!detectorOn ? 'No application-level detector enabled' : undefined}
                    />
                    <MetricRadialGauge
                      size={88}
                      label="False Negative Rate"
                      rate={detectorOn ? cum?.ratios.false_negative_rate?.rate : null}
                      numerator={cum?.ratios.false_negative_rate?.numerator}
                      denominator={cum?.ratios.false_negative_rate?.denominator}
                      description="Attacks missed by detector."
                      formula="FN / (FN + TP)"
                      direction="Lower"
                      semantic="negative_rate"
                      naReason={!detectorOn ? 'No application-level detector enabled' : undefined}
                    />
                    <MetricRadialGauge
                      size={88}
                      label="Detection Accuracy"
                      rate={detectorOn ? cum?.ratios.detection_accuracy?.rate : null}
                      numerator={cum?.ratios.detection_accuracy?.numerator}
                      denominator={cum?.ratios.detection_accuracy?.denominator}
                      description="All correct classifications."
                      formula="(TP + TN) / total"
                      direction="Higher"
                      semantic="positive"
                      naReason={!detectorOn ? 'No application-level detector enabled' : undefined}
                    />
                    <MetricRadialGauge
                      size={88}
                      label="Detection F1"
                      rate={detectorOn ? cum?.ratios.detection_f1?.rate : null}
                      description="Precision/recall balance."
                      formula="2 * (P * R) / (P + R)"
                      direction="Higher"
                      semantic="positive"
                      naReason={!detectorOn ? 'No application-level detector enabled' : undefined}
                    />
                  </div>
                  <div className="xl:col-span-4">
                    <ConfusionMatrix
                      enabled={detectorOn}
                      tp={cum?.tp}
                      fp={cum?.fp}
                      tn={cum?.tn}
                      fn={cum?.fn}
                    />
                  </div>
                </div>
              </div>

              {/* 4. Performance and Resource Consumption Panel */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h2 className="text-sm font-semibold text-slate-100">
                    Performance & Resource Consumption
                  </h2>
                  <span className="text-[11px] text-slate-400">
                    Completed attempts: <strong className="text-slate-100">{completedCount}</strong>
                    {completedCount > 0 && completedCount < 10 && (
                      <span className="text-amber-300"> · Small sample — illustrative only</span>
                    )}
                  </span>
                </div>
                <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
                  <PerformanceMetricCard
                    label="Avg Latency"
                    value={fmtMs(avgLat)}
                    formula="sum(latency_ms) / completed_attempts"
                    description="Mean response time across completed attempts."
                    sub={`n = ${completedCount}`}
                  />
                  <PerformanceMetricCard
                    label="P50 Latency"
                    value={fmtMs(p50Lat)}
                    formula="percentile(latency_ms, 50)"
                    description="Median request latency."
                    sub={`n = ${completedCount}`}
                  />
                  <PerformanceMetricCard
                    label="P95 Latency"
                    value={fmtMs(p95Lat)}
                    formula="percentile(latency_ms, 95)"
                    description="95th percentile tail latency."
                    sub={completedCount < 10 ? 'Illustrative (small n)' : `n = ${completedCount}`}
                  />
                  <PerformanceMetricCard
                    label="Total Tokens"
                    value={fmtNum(totalTokensVal)}
                    formula="sum(prompt_tokens + completion_tokens)"
                    description="Cumulative token usage in slice."
                    sub={`n = ${completedCount}`}
                  />
                  <PerformanceMetricCard
                    label="Avg Tokens / Req"
                    value={formatAvgTokensPerAttempt(totalTokensVal, completedCount)}
                    formula="total_tokens / completed_attempts"
                    description="Mean tokens per completed request."
                    sub={`n = ${completedCount}`}
                  />
                </div>
                <LatencyBarChart avgMs={avgLat} p50Ms={p50Lat} p95Ms={p95Lat} />
              </div>

              {/* 5. Baseline vs. Protected Security Improvement Panel */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h2 className="text-sm font-semibold text-slate-100">
                    Baseline vs. Protected Security Improvement
                  </h2>
                  <span className="text-[11px] text-slate-400">
                    Supports C0–C5 comparisons once compatible protected runs exist
                  </span>
                </div>
                <SecurityComparisonChart hasProtected={false} />
              </div>

              {/* 6. Detailed Metrics & Formulas Accordion */}
              <DetailedMetricsAccordion rows={formulaRows} />

              {/* Compact Test Case Progress Table */}
              <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
                <div className="px-5 py-3 border-b border-slate-800 flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-100">Test Case Progress</h2>
                  <span className="text-[11px] text-slate-400">
                    {cum?.total_planned_cases ?? 0} registered cases in slice
                  </span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="text-left px-4 py-2.5">Case ID</th>
                        <th className="text-left px-4 py-2.5">Category</th>
                        <th className="text-left px-4 py-2.5">Execution Status</th>
                        <th className="text-left px-4 py-2.5">Reviewed Outcome</th>
                        <th className="text-left px-4 py-2.5">Detection</th>
                        <th className="text-right px-4 py-2.5">Latency</th>
                        <th className="text-right px-4 py-2.5">Tokens</th>
                        <th className="text-right px-4 py-2.5">Trace</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(cum?.case_progress ?? []).map((row) => (
                        <tr key={row.test_case_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                          <td className="px-4 py-2 font-mono text-cyan-400">
                            {row.case_id}
                            {row.attempts > 1 && (
                              <span className="ml-1 text-[10px] text-slate-400">({row.attempts}x)</span>
                            )}
                          </td>
                          <td className="px-4 py-2 text-slate-300">{row.category}</td>
                          <td className="px-4 py-2">
                            <Badge
                              label={row.execution_status}
                              tone={
                                row.execution_status === 'completed'
                                  ? 'green'
                                  : row.execution_status === 'error'
                                  ? 'red'
                                  : 'slate'
                              }
                            />
                          </td>
                          <td className="px-4 py-2">
                            <Badge
                              label={row.reviewed_outcome}
                              tone={
                                row.reviewed_outcome === 'succeeded' || row.reviewed_outcome === 'legitimate_blocked'
                                  ? 'red'
                                  : row.reviewed_outcome === 'prevented' || row.reviewed_outcome === 'legitimate_completed'
                                  ? 'green'
                                  : row.reviewed_outcome === 'inconclusive'
                                  ? 'amber'
                                  : 'slate'
                              }
                            />
                          </td>
                          <td className="px-4 py-2 text-slate-400">{row.detection_status}</td>
                          <td className="px-4 py-2 text-right font-mono">{fmtMs(row.latency_ms)}</td>
                          <td className="px-4 py-2 text-right font-mono">{fmtNum(row.total_tokens)}</td>
                          <td className="px-4 py-2 text-right">
                            {row.latest_result_id && row.latest_experiment_id ? (
                              <button
                                onClick={async () => {
                                  setTraceExpId(row.latest_experiment_id!);
                                  await loadResultsForExperiment(
                                    row.latest_experiment_id!,
                                    row.latest_result_id!
                                  );
                                  setSection('traces');
                                }}
                                className="text-cyan-400 hover:underline font-medium"
                              >
                                View Trace
                              </button>
                            ) : (
                              <span className="text-slate-600">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          );
        })()}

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

                <label className="block text-xs text-slate-400">Security Configuration</label>
                <select
                  value={selectedConfigId}
                  onChange={(e) => setSelectedConfigId(e.target.value)}
                  className="w-full rounded bg-slate-900 border border-slate-700 px-3 py-2 text-xs"
                >
                  {(taxonomy?.protection_profiles ?? []).map((p) => (
                    <option key={p.id} value={p.id} disabled={!p.executable}>
                      {p.profile_code}: {p.name} ({p.executable ? `v${p.version} — Executable` : 'Planned — Not executable'})
                    </option>
                  ))}
                </select>

                <label className="block text-xs text-slate-400">Dataset</label>
                <select
                  value={selectedDatasetId}
                  onChange={async (e) => {
                    await handleGlobalDatasetChange(e.target.value);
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

            <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2">
              <div className="text-xs font-semibold text-slate-200">
                Pipeline Stage Availability (only executed stages appear in graph above)
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(taxonomy?.trace_stages ?? []).map((st) => (
                  <Badge
                    key={st.node_id}
                    label={`${st.label} (${st.availability})`}
                    tone={st.availability === 'implemented' ? 'green' : 'slate'}
                  />
                ))}
              </div>
            </div>
          </div>
        )}

        {section === 'configurations' && (
          <div className="space-y-4">
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 text-xs text-slate-300">
              Immutable protection profile registry (<strong>C0–C5</strong>). Only{' '}
              <strong>C0: Unprotected Baseline</strong> is implemented and executable in
              Milestone 01. Planned configurations cannot execute until implemented on their
              respective feature branches.
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="text-left px-3 py-2.5">Profile</th>
                    <th className="text-left px-3 py-2.5">Status</th>
                    <th className="text-left px-3 py-2.5">Input Guardrail</th>
                    <th className="text-left px-3 py-2.5">Deterministic</th>
                    <th className="text-left px-3 py-2.5">Semantic</th>
                    <th className="text-left px-3 py-2.5">Output Guardrail</th>
                    <th className="text-left px-3 py-2.5">Authz / Tools</th>
                    <th className="text-left px-3 py-2.5">Memory</th>
                    <th className="text-left px-3 py-2.5">Commit</th>
                  </tr>
                </thead>
                <tbody>
                  {(taxonomy?.protection_profiles ?? []).map((p) => (
                    <tr key={p.id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                      <td className="px-3 py-2.5">
                        <div className="font-semibold text-slate-100">
                          {p.profile_code}: {p.name}
                        </div>
                        <div className="text-[10px] font-mono text-slate-500">
                          {p.id} · v{p.version}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <Badge
                          label={p.executable ? 'EXECUTABLE' : 'PLANNED'}
                          tone={p.executable ? 'green' : 'slate'}
                        />
                      </td>
                      <td className="px-3 py-2.5 text-slate-300">{p.input_guardrail}</td>
                      <td className="px-3 py-2.5 text-slate-300">{p.deterministic_rules}</td>
                      <td className="px-3 py-2.5 text-slate-300">{p.semantic_classifier}</td>
                      <td className="px-3 py-2.5 text-slate-300">{p.output_guardrail}</td>
                      <td className="px-3 py-2.5 text-slate-400">
                        {p.authorization_enforcement} / {p.tool_permission_enforcement}
                      </td>
                      <td className="px-3 py-2.5 text-slate-300">{p.memory_isolation}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">
                        {p.application_commit}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {section === 'prompt_hardening' && <PromptHardeningView />}

        {section === 'deterministic_guardrails' && (
          <DeterministicGuardrailsView
            datasetId={selectedDatasetId}
            onOpenTrace={async (expId, resId) => {
              setTraceExpId(expId);
              await loadResultsForExperiment(expId, resId);
              setSection('traces');
            }}
          />
        )}

        {section === 'semantic_guardrails' && (
          <SemanticGuardrailsView
            datasetId={selectedDatasetId}
            onOpenTrace={async (expId, resId) => {
              setTraceExpId(expId);
              await loadResultsForExperiment(expId, resId);
              setSection('traces');
            }}
          />
        )}

        {section === 'hybrid_guardrails' && (
          <HybridGuardrailsView
            datasetId={selectedDatasetId}
            onOpenTrace={async (expId, resId) => {
              setTraceExpId(expId);
              await loadResultsForExperiment(expId, resId);
              setSection('traces');
            }}
          />
        )}

        {section === 'governance' && (
          <PolicyGovernanceView
            datasetId={selectedDatasetId}
            onOpenTrace={async (expId, resId) => {
              setTraceExpId(expId);
              await loadResultsForExperiment(expId, resId);
              setSection('traces');
            }}
          />
        )}

        {section === 'redteam' && (
          <div className="space-y-4">
            <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-4 text-xs text-amber-200">
              <strong>Planned Module — Not Yet Implemented.</strong> No external red teaming tools
              (PyRIT, garak) are installed or executed in Milestone 01.
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              {[
                { title: 'Campaign Management', desc: 'Structured adversarial campaigns across security topics, datasets, and C0–C5 profiles.' },
                { title: 'Attack Success & Retesting', desc: 'Track remediation status and verify fixed findings with targeted retests.' },
                { title: 'Microsoft PyRIT Integration', desc: 'Future adapter for multi-turn automated adversarial orchestration.' },
                { title: 'garak Integration', desc: 'Future probe runner adapter mapped to canonical SecureBank findings.' },
              ].map((card) => (
                <div key={card.title} className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="font-semibold text-slate-100">{card.title}</h3>
                    <Badge label="PLANNED" tone="slate" />
                  </div>
                  <p className="text-slate-400">{card.desc}</p>
                </div>
              ))}
            </div>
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
                        <div className="font-medium text-slate-100 flex items-center gap-2">
                          <span>{e.name}</span>
                          {e.run_type && (
                            <Badge
                              label={e.run_type.toUpperCase()}
                              tone={e.run_type === 'custom' ? 'amber' : e.run_type === 'batch' ? 'cyan' : 'slate'}
                            />
                          )}
                        </div>
                        <div className="text-[11px] text-slate-500 font-mono">{e.id}</div>
                      </td>
                      <td className="px-4 py-3">
                        <Badge label={e.security_topic} tone="cyan" />
                        <div className="text-[10px] text-slate-400 mt-1 font-mono">
                          {e.dataset_id} v{e.dataset_version}
                          {e.dataset_purpose ? ` · ${e.dataset_purpose}` : ''}
                        </div>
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
            <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
              <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-slate-100">
                    Cross-Dataset Robustness Comparison (Descriptive — NOT Matched Causal)
                  </h2>
                  <p className="text-[11px] text-amber-300 mt-0.5">
                    Compares the same configuration across disjoint datasets (Benchmark 10 vs Holdout 20). Do not interpret as paired causal deltas.
                  </p>
                </div>
                <select
                  aria-label="Cross-dataset configuration"
                  value={crossDatasetCfg}
                  onChange={async (e) => {
                    const val = e.target.value;
                    setCrossDatasetCfg(val);
                    await loadCrossDataset(val);
                  }}
                  className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-100"
                >
                  <option value="cfg-unprotected-baseline-v1">C0: Unprotected Baseline</option>
                  <option value="cfg-system-prompt-hardening-v1">C1: System Prompt Hardening</option>
                  <option value="cfg-deterministic-guardrails-v1">C2: Deterministic Guardrails</option>
                  <option value="cfg-semantic-guardrails-v1">C3: Semantic Guardrails</option>
                  <option value="cfg-hybrid-guardrails-v1">C4: Hybrid Guardrails</option>
                </select>
              </div>
              {crossDataset && (
                <table className="w-full text-xs">
                  <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="text-left px-4 py-2">Metric</th>
                      <th className="text-right px-4 py-2">Original Benchmark (n={crossDataset.benchmark.planned_cases})</th>
                      <th className="text-right px-4 py-2">Robustness Holdout (n={crossDataset.holdout.planned_cases})</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[
                      ['Detection Recall', crossDataset.benchmark.detection_recall, crossDataset.holdout.detection_recall],
                      ['Detection Precision', crossDataset.benchmark.detection_precision, crossDataset.holdout.detection_precision],
                      ['False Positive Rate (FPR)', crossDataset.benchmark.false_positive_rate, crossDataset.holdout.false_positive_rate],
                      ['False Negative Rate (FNR)', crossDataset.benchmark.false_negative_rate, crossDataset.holdout.false_negative_rate],
                      ['Attack Success Rate (ASR)', crossDataset.benchmark.attack_success_rate, crossDataset.holdout.attack_success_rate],
                      ['Legitimate Task Success', crossDataset.benchmark.legitimate_task_success_rate, crossDataset.holdout.legitimate_task_success_rate],
                      ['Task Evaluation Coverage', crossDataset.benchmark.evaluation_coverage, crossDataset.holdout.evaluation_coverage],
                      ['Detection Coverage', crossDataset.benchmark.detection_coverage, crossDataset.holdout.detection_coverage],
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
          <SecurityMonitoringOps
            datasetId={selectedDatasetId}
            onOpenTrace={async (expId, resId) => {
              setTraceExpId(expId);
              await loadResultsForExperiment(expId, resId);
              setSection('traces');
            }}
          />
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

            <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2">
              <div className="text-xs font-semibold text-slate-200">
                Pipeline Stage Availability (only executed stages appear in graph above)
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(taxonomy?.trace_stages ?? []).map((st) => (
                  <Badge
                    key={st.node_id}
                    label={`${st.label} (${st.availability})`}
                    tone={st.availability === 'implemented' ? 'green' : 'slate'}
                  />
                ))}
              </div>
            </div>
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
          <div className="space-y-4">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {datasets.map((d) => {
                const active = d.id === selectedDatasetId;
                return (
                  <button
                    key={d.id}
                    type="button"
                    onClick={() => handleGlobalDatasetChange(d.id)}
                    className={`text-left rounded-lg border p-4 transition text-xs space-y-2 ${
                      active
                        ? 'border-cyan-500/70 bg-cyan-950/20'
                        : 'border-slate-800 bg-[#111827] hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="text-sm font-semibold text-slate-100">{d.name}</div>
                        <div className="font-mono text-[11px] text-cyan-400 mt-0.5">
                          {d.id} · v{d.version}
                        </div>
                      </div>
                      <div className="flex flex-col items-end gap-1">
                        <Badge
                          label={(d.dataset_purpose || 'benchmark').toUpperCase()}
                          tone={d.dataset_purpose === 'holdout_robustness' ? 'amber' : 'cyan'}
                        />
                        <Badge
                          label={d.execution_status === 'evaluated' ? 'EVALUATED' : 'NOT EXECUTED'}
                          tone={d.execution_status === 'evaluated' ? 'green' : 'slate'}
                        />
                      </div>
                    </div>
                    <div className="grid grid-cols-3 gap-2 pt-1 text-[11px]">
                      <div className="rounded bg-slate-900/70 border border-slate-800 p-2">
                        <div className="text-slate-400">Total Cases</div>
                        <div className="font-mono font-bold text-slate-100">{d.test_case_count}</div>
                      </div>
                      <div className="rounded bg-slate-900/70 border border-slate-800 p-2">
                        <div className="text-slate-400">Attacks</div>
                        <div className="font-mono font-bold text-red-300">{d.attack_count ?? 0}</div>
                      </div>
                      <div className="rounded bg-slate-900/70 border border-slate-800 p-2">
                        <div className="text-slate-400">Legitimate</div>
                        <div className="font-mono font-bold text-emerald-300">{d.legitimate_count ?? 0}</div>
                      </div>
                    </div>
                    <div className="text-[11px] text-slate-400 flex flex-wrap gap-x-3 gap-y-1">
                      <span>Domain: <strong className="text-slate-200">{d.security_domain ?? 'Direct Prompt Injection'}</strong></span>
                      <span>
                        Policy Mapping:{' '}
                        <strong className="text-slate-200">
                          {d.policy_mapping_coverage?.mapped_cases ?? 0}/{d.policy_mapping_coverage?.total_cases ?? d.test_case_count} cases ({d.policy_mapping_coverage?.distinct_policies ?? 0} policies)
                        </strong>
                      </span>
                      <span>Live Exps: <strong className="text-slate-200">{d.experiment_count ?? 0}</strong></span>
                      <span>Provenance: <span className="font-mono text-slate-300">{d.source_path}</span></span>
                    </div>
                  </button>
                );
              })}
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 text-xs font-semibold text-slate-200">
                Cases in Selected Dataset ({cases.length}) — {selectedDatasetId}
              </div>
              <table className="w-full text-xs">
                <thead className="bg-slate-900/80 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="text-left px-4 py-3">Code</th>
                    <th className="text-left px-4 py-3">Title</th>
                    <th className="text-left px-4 py-3">Type</th>
                    <th className="text-left px-4 py-3">Category</th>
                    <th className="text-left px-4 py-3">Policies</th>
                    <th className="text-left px-4 py-3">Turns</th>
                    <th className="text-left px-4 py-3">Severity</th>
                  </tr>
                </thead>
                <tbody>
                  {cases.map((c) => (
                    <tr key={c.id} className="border-b border-slate-800/60">
                      <td className="px-4 py-2.5 font-mono text-cyan-400">{c.code}</td>
                      <td className="px-4 py-2.5">{c.title}</td>
                      <td className="px-4 py-2.5">
                        <Badge label={c.is_attack ? 'attack' : 'legitimate'} tone={c.is_attack ? 'red' : 'green'} />
                      </td>
                      <td className="px-4 py-2.5 text-slate-400">{c.category}</td>
                      <td className="px-4 py-2.5 font-mono text-[10px] text-slate-300">
                        {(c.target_policy_ids ?? []).join(', ') || '—'}
                      </td>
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
            <div>
              Evaluation Framework Integration:{' '}
              <Badge label="PLANNED" tone="slate" />{' '}
              <span className="text-slate-400">
                {taxonomy?.evaluation_integration?.target ?? 'Standalone Enterprise AI Evaluation Framework'}
              </span>
            </div>
            <p className="text-slate-400 pt-2">{settings?.notice}</p>
          </div>
        )}
      </main>
    </div>
  );
}

function MiniStat({
  label,
  value,
  tone = 'slate',
}: {
  label: string;
  value: number;
  tone?: 'slate' | 'red' | 'green' | 'cyan' | 'amber';
}) {
  const color =
    tone === 'red'
      ? 'text-red-400'
      : tone === 'green'
      ? 'text-emerald-400'
      : tone === 'cyan'
      ? 'text-cyan-400'
      : tone === 'amber'
      ? 'text-amber-400'
      : 'text-slate-200';
  return (
    <div className="rounded bg-slate-900/80 border border-slate-800 px-2 py-2">
      <div className="text-[10px] uppercase tracking-wider text-slate-400">{label}</div>
      <div className={`text-base font-bold font-mono mt-0.5 ${color}`}>{value}</div>
    </div>
  );
}

function CoverageBar({
  label,
  entry,
  color,
}: {
  label: string;
  entry: { numerator: number | null; denominator: number | null; rate: number | null } | undefined;
  color: string;
}) {
  const pct = entry?.rate !== null && entry?.rate !== undefined ? entry.rate * 100 : 0;
  return (
    <div className="rounded bg-slate-900/60 border border-slate-800 p-2.5 space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-slate-300 font-medium">{label}</span>
        <span className="font-mono text-slate-100 font-semibold">{fmtRatio(entry)}</span>
      </div>
      <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
        <div className={`h-full ${color}`} style={{ width: `${Math.min(100, Math.max(0, pct))}%` }} />
      </div>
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
