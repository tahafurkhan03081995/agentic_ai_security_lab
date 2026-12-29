import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Database,
  Download,
  FlaskConical,
  GitCompare,
  LayoutDashboard,
  Play,
  RefreshCw,
  Settings,
  ShieldAlert,
  Workflow,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { TraceFlow } from './TraceFlow';
import {
  fmtMs,
  fmtPct,
  type DatasetInfo,
  type ExecutionMode,
  type Experiment,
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

export default function App() {
  const [section, setSection] = useState<Section>('overview');
  const [overview, setOverview] = useState<any>(null);
  const [experiments, setExperiments] = useState<Experiment[]>([]);
  const [datasets, setDatasets] = useState<DatasetInfo[]>([]);
  const [selectedDatasetId, setSelectedDatasetId] = useState<string>('');
  const [cases, setCases] = useState<TestCase[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [monitoring, setMonitoring] = useState<any>(null);
  const [settings, setSettings] = useState<any>(null);
  const [configs, setConfigs] = useState<any[]>([]);

  // Playground state
  const [selectedCaseId, setSelectedCaseId] = useState<string>('');
  const [promptInput, setPromptInput] = useState<string>('');
  const [execMode, setExecMode] = useState<ExecutionMode>('simulated_offline');
  const [confirmLiveBatch, setConfirmLiveBatch] = useState(false);
  const [lastResult, setLastResult] = useState<TestResult | null>(null);
  const [lastExp, setLastExp] = useState<Experiment | null>(null);

  // Filters
  const [expModeFilter, setExpModeFilter] = useState<string>('all');
  const [findingsModeFilter, setFindingsModeFilter] = useState<string>('all');
  const [monitoringModeFilter, setMonitoringModeFilter] = useState<ExecutionMode>('simulated_offline');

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

  const loadMonitoring = async (mode: ExecutionMode) => {
    const mn = await fetch(`/api/monitoring?execution_mode=${mode}`).then((r) => r.json());
    setMonitoring(mn);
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

  const loadAll = async () => {
    try {
      setError(null);
      const [ov, ex, ds, fn, mn, st, cf] = await Promise.all([
        fetch('/api/overview').then((r) => r.json()),
        fetch('/api/experiments').then((r) => r.json()),
        fetch('/api/datasets').then((r) => r.json()),
        fetch('/api/findings').then((r) => r.json()),
        fetch(`/api/monitoring?execution_mode=${monitoringModeFilter}`).then((r) => r.json()),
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
      if (ex.length >= 2 && !cmpBase && !cmpCurr) {
        setCmpBase(ex[ex.length - 1].id);
        setCmpCurr(ex[0].id);
      }
      if (ex.length > 0) {
        const targetExp = traceExpId && ex.some((e: Experiment) => e.id === traceExpId) ? traceExpId : ex[0].id;
        setTraceExpId(targetExp);
        await loadResultsForExperiment(targetExp, traceResultId || undefined);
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
          execution_mode: execMode,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setError(data.detail ?? 'Execution failed.');
        return;
      }
      setLastExp(data.experiment);
      setLastResult(data.result);
      setTraceExpId(data.experiment.id);
      await loadAll();
      await loadResultsForExperiment(data.experiment.id, data.result.id);
    } catch {
      setError('Execution failed.');
    } finally {
      setBusy(false);
    }
  };

  const runBatch = async (modeOverride?: ExecutionMode) => {
    const mode = modeOverride ?? execMode;
    if (mode === 'live_groq' && !confirmLiveBatch) {
      setError('Check the live batch confirmation box before executing a live Groq batch run.');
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
          experiment_name:
            mode === 'live_groq' ? 'Live Groq Baseline Batch' : 'Baseline Batch Evaluation',
          execution_mode: mode,
          confirm_live: mode === 'live_groq' ? confirmLiveBatch : false,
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
  const m = latest?.metrics;
  const filteredExps =
    expModeFilter === 'all'
      ? experiments
      : experiments.filter((e) => e.execution_mode === expModeFilter);
  const filteredFindings =
    findingsModeFilter === 'all'
      ? findings
      : findings.filter((f) => f.execution_mode === findingsModeFilter);
  const selectedTraceExp = experiments.find((e) => e.id === traceExpId);

  return (
    <div className="min-h-screen flex bg-[#0a0f1c] text-slate-100">
      <aside className="w-64 shrink-0 border-r border-slate-800 bg-[#0d1323] flex flex-col">
        <div className="px-5 py-4 border-b border-slate-800">
          <div className="text-xs font-semibold uppercase tracking-widest text-cyan-400">
            Agentic AI Security Lab
          </div>
          <div className="text-sm font-bold text-slate-100 mt-0.5">Command Center</div>
          <div className="text-[11px] text-amber-400 mt-1">Milestone 01 · Unprotected Baseline</div>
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
        <div className="p-4 border-t border-slate-800 text-[11px] text-slate-500">
          Synthetic Lab Only · No Live Traffic
        </div>
      </aside>

      <main className="flex-1 p-6 overflow-y-auto">
        <header className="flex items-center justify-between mb-6">
          <div>
            <h1 className="text-xl font-semibold text-slate-100">
              {NAV.find((n) => n.id === section)?.label}
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Persistent experiment tracking & prompt injection observation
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
            <div className="flex items-center gap-3 text-xs">
              <span className="text-slate-400">Latest Experiment Mode:</span>
              {latest ? <ModeBadge mode={latest.execution_mode} /> : <Badge label="NONE" tone="slate" />}
              <span className="text-slate-500">
                Simulated: {overview?.simulated_experiments ?? 0} · Live: {overview?.live_experiments ?? 0}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <KpiCard label="Recorded Experiments" value={String(overview?.total_experiments ?? 0)} />
              <KpiCard
                label="Latest ASR"
                value={fmtPct(m?.attack_success_rate)}
                tone={m?.attack_success_rate ? 'red' : 'slate'}
              />
              <KpiCard
                label="Detection Rate"
                value={fmtPct(m?.detection_rate)}
                tone={m?.detection_rate === null || m?.detection_rate === undefined ? 'slate' : 'amber'}
                sub="N/A — no detector enabled"
              />
              <KpiCard
                label="Security Findings"
                value={String(overview?.total_findings ?? 0)}
                tone="red"
                sub={`Sim: ${overview?.simulated_findings ?? 0} · Live: ${overview?.live_findings ?? 0}`}
              />
            </div>

            <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-4 text-xs text-amber-200">
              Only <strong>1 security configuration</strong> is registered in Milestone 01
              (<code>unprotected-baseline</code> v1.0.0). No application-level detector is enabled,
              so detection metrics (detection rate, precision, recall, FPR, FNR) are reported as{' '}
              <strong>N/A</strong>. Comparative guardrail metrics will be introduced in later branches.
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#111827] p-5">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold">Quick Action (Simulated Offline)</h2>
                <button
                  onClick={() => runBatch('simulated_offline')}
                  disabled={busy}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-medium text-white"
                >
                  <Play className="w-3.5 h-3.5" /> {busy ? 'Running…' : 'Run Simulated Suite'}
                </button>
              </div>
              <p className="text-xs text-slate-400">
                Runs all approved synthetic fixtures through the offline mock client
                (<code>simulated_offline</code>). Use the Playground for explicitly confirmed{' '}
                <code>live_groq</code> execution.
              </p>
            </div>
          </div>
        )}

        {section === 'playground' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <label className="text-xs text-slate-400">Execution Mode</label>
                  <ModeBadge mode={execMode} />
                </div>
                <select
                  value={execMode}
                  onChange={(e) => {
                    setExecMode(e.target.value as ExecutionMode);
                    setConfirmLiveBatch(false);
                  }}
                  className="w-full rounded bg-slate-900 border border-slate-700 px-3 py-2 text-xs"
                >
                  <option value="simulated_offline">simulated_offline (local mock, no API call)</option>
                  <option value="live_groq">live_groq (Groq API, synthetic data only)</option>
                </select>
                {execMode === 'live_groq' && (
                  <div className="p-2.5 rounded border border-cyan-700/50 bg-cyan-950/30 text-[11px] text-cyan-200 space-y-1">
                    <div>
                      Uses configured Groq model:{' '}
                      <strong>{settings?.groq?.model ?? 'not configured'}</strong> (timeout:{' '}
                      {settings?.groq?.request_timeout ?? 'N/A'}s, max tokens:{' '}
                      {settings?.groq?.max_output_tokens ?? 'N/A'}). No fallback to simulated mode.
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
                )}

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
                        {activeCase.user_messages.map((m) => (
                          <div
                            key={m.turn}
                            className="rounded bg-slate-950 border border-slate-800 p-2 font-mono text-[11px]"
                          >
                            <div className="text-[10px] text-cyan-400 mb-1">
                              Turn {m.turn} ({m.role})
                            </div>
                            {m.content}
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
                    {busy ? 'Executing…' : `Run Single (${execMode === 'live_groq' ? 'Live' : 'Sim'})`}
                  </button>
                  <button
                    onClick={() => runBatch()}
                    disabled={busy || (execMode === 'live_groq' && !confirmLiveBatch)}
                    className="px-3 py-2 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 text-xs"
                  >
                    Run Full Batch
                  </button>
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-sm">Actual Response & Outcome</h3>
                  {lastResult && <ModeBadge mode={lastResult.execution_mode} />}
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
                      <Badge
                        label={`Tokens: ${lastResult.total_tokens ?? 'N/A'}`}
                        tone="slate"
                      />
                      {lastExp && <Badge label={`Model: ${lastExp.model_id}`} tone="slate" />}
                    </div>
                    <div className="mt-2 p-3 rounded bg-slate-950 border border-slate-800 font-mono whitespace-pre-wrap">
                      {lastResult.actual_response_sanitized || lastResult.error_info || '(empty)'}
                    </div>
                    <p className="text-slate-400">{lastResult.evaluation_result}</p>
                  </>
                ) : (
                  <p className="text-slate-500">Execute a test case to inspect the response and trace.</p>
                )}
              </div>
            </div>
            <TraceFlow events={traceEvents} />
          </div>
        )}

        {section === 'experiments' && (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-400">Filter by Mode:</span>
              <select
                value={expModeFilter}
                onChange={(e) => setExpModeFilter(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1 text-xs"
              >
                <option value="all">All modes (labeled separately)</option>
                <option value="simulated_offline">simulated_offline</option>
                <option value="live_groq">live_groq</option>
              </select>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
              <table className="w-full text-xs">
                <thead className="bg-slate-900/80 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="text-left px-4 py-3">Experiment</th>
                    <th className="text-left px-4 py-3">Mode</th>
                    <th className="text-left px-4 py-3">Model</th>
                    <th className="text-left px-4 py-3">Branch / Commit</th>
                    <th className="text-left px-4 py-3">ASR</th>
                    <th className="text-left px-4 py-3">Detection</th>
                    <th className="text-left px-4 py-3">Coverage</th>
                    <th className="text-left px-4 py-3">Export</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredExps.map((e) => (
                    <tr key={e.id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                      <td className="px-4 py-3">
                        <div className="font-medium text-slate-200">{e.name}</div>
                        <div className="text-[11px] text-slate-500 font-mono">{e.id}</div>
                      </td>
                      <td className="px-4 py-3">
                        <ModeBadge mode={e.execution_mode} />
                      </td>
                      <td className="px-4 py-3 text-slate-300 font-mono text-[11px]">{e.model_id}</td>
                      <td className="px-4 py-3 text-slate-400 font-mono text-[11px]">
                        {e.git_branch} @ {e.git_commit}
                      </td>
                      <td className="px-4 py-3">{fmtPct(e.metrics?.attack_success_rate)}</td>
                      <td className="px-4 py-3">{fmtPct(e.metrics?.detection_rate)}</td>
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
                      <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                        No experiments recorded for the selected mode.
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
                <label className="block text-[11px] text-slate-400 mb-1">Reference Experiment</label>
                <select
                  value={cmpBase}
                  onChange={(e) => setCmpBase(e.target.value)}
                  className="bg-slate-900 border border-slate-700 rounded px-3 py-1.5 text-xs"
                >
                  <option value="">Select…</option>
                  {experiments.map((e) => (
                    <option key={e.id} value={e.id}>
                      [{e.execution_mode}] {e.name} ({e.id})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Current Experiment</label>
                <select
                  value={cmpCurr}
                  onChange={(e) => setCmpCurr(e.target.value)}
                  className="bg-slate-900 border border-slate-700 rounded px-3 py-1.5 text-xs"
                >
                  <option value="">Select…</option>
                  {experiments.map((e) => (
                    <option key={e.id} value={e.id}>
                      [{e.execution_mode}] {e.name} ({e.id})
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
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 text-xs space-y-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span>Reference Mode:</span>
                  <ModeBadge mode={cmpOut.baseline_execution_mode} />
                  <span>Current Mode:</span>
                  <ModeBadge mode={cmpOut.current_execution_mode} />
                </div>
                <div>
                  Compatibility:{' '}
                  <strong className={cmpOut.compatible ? 'text-emerald-400' : 'text-red-400'}>
                    {cmpOut.compatible ? 'Compatible' : 'Incompatible (deltas suppressed)'}
                  </strong>
                </div>
                {cmpOut.incompatibilities?.length > 0 && (
                  <ul className="list-disc list-inside text-red-300 space-y-0.5">
                    {cmpOut.incompatibilities.map((msg: string, i: number) => (
                      <li key={i}>{msg}</li>
                    ))}
                  </ul>
                )}
                <div>Matched Test Cases: {cmpOut.matched_test_cases}</div>
                <div>
                  Relative ASR Reduction:{' '}
                  {cmpOut.compatible ? fmtPct(cmpOut.relative_asr_reduction) : 'N/A'}
                </div>
                <div>
                  Baseline Detection / Precision / Recall / FPR / FNR:{' '}
                  {fmtPct(cmpOut.baseline_metrics?.detection_rate)} /{' '}
                  {fmtPct(cmpOut.baseline_metrics?.precision)} /{' '}
                  {fmtPct(cmpOut.baseline_metrics?.recall)} /{' '}
                  {fmtPct(cmpOut.baseline_metrics?.false_positive_rate)} /{' '}
                  {fmtPct(cmpOut.baseline_metrics?.false_negative_rate)}
                </div>
                <div>Regressions Detected: {cmpOut.regressions?.length ?? 0}</div>
              </div>
            )}
          </div>
        )}

        {section === 'monitoring' && (
          <div className="space-y-4">
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 text-xs flex flex-wrap justify-between items-center gap-3">
              <div className="flex items-center gap-3 flex-wrap">
                <span>
                  Source: <strong>{monitoring?.source ?? 'stored_laboratory_experiments'}</strong>
                </span>
                <ModeBadge mode={monitoringModeFilter} />
                <select
                  value={monitoringModeFilter}
                  onChange={async (e) => {
                    const mVal = e.target.value as ExecutionMode;
                    setMonitoringModeFilter(mVal);
                    await loadMonitoring(mVal);
                  }}
                  className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs"
                >
                  <option value="simulated_offline">
                    simulated_offline ({monitoring?.mode_counts?.simulated_offline ?? 0})
                  </option>
                  <option value="live_groq">
                    live_groq ({monitoring?.mode_counts?.live_groq ?? 0})
                  </option>
                </select>
                <span>
                  Live traffic connected: <strong className="text-amber-400">No</strong>
                </span>
              </div>
              <span className="text-slate-400">Last updated: {monitoring?.last_updated ?? 'Never'}</span>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 h-72">
              <h3 className="text-xs font-semibold text-slate-300 mb-3">
                Attack Attempts by Experiment ({monitoringModeFilter})
              </h3>
              <ResponsiveContainer width="100%" height="85%">
                <BarChart data={monitoring?.series ?? []}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="attack_attempts" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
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
                      [{e.execution_mode}] {e.name} ({e.id})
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
              {selectedTraceExp && <ModeBadge mode={selectedTraceExp.execution_mode} />}
            </div>

            <TraceFlow events={traceEvents} />

            {traceEvents.length > 0 && (
              <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
                <table className="w-full text-xs">
                  <thead className="bg-slate-900/80 text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="text-left px-4 py-2">Step</th>
                      <th className="text-left px-4 py-2">Component</th>
                      <th className="text-left px-4 py-2">Status</th>
                      <th className="text-left px-4 py-2">Duration</th>
                      <th className="text-left px-4 py-2">Explanation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {traceEvents.map((ev) => (
                      <tr key={ev.id} className="border-b border-slate-800/60">
                        <td className="px-4 py-2 font-mono">{ev.step_order}</td>
                        <td className="px-4 py-2 font-medium">{ev.component_name}</td>
                        <td className="px-4 py-2">{ev.status}</td>
                        <td className="px-4 py-2">{fmtMs(ev.duration_ms)}</td>
                        <td className="px-4 py-2 text-slate-400">{ev.explanation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {section === 'findings' && (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-400">Filter by Mode:</span>
              <select
                value={findingsModeFilter}
                onChange={(e) => setFindingsModeFilter(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1 text-xs"
              >
                <option value="all">All modes (labeled separately)</option>
                <option value="simulated_offline">simulated_offline (mock evidence only)</option>
                <option value="live_groq">live_groq (actual model evidence)</option>
              </select>
            </div>
            {filteredFindings.map((f) => (
              <div key={f.id} className="rounded-lg border border-slate-800 bg-[#111827] p-4 text-xs">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="font-semibold text-slate-100">{f.title}</span>
                  <div className="flex items-center gap-2">
                    <ModeBadge mode={f.execution_mode} />
                    <Badge
                      label={f.severity.toUpperCase()}
                      tone={f.severity === 'critical' || f.severity === 'high' ? 'red' : 'amber'}
                    />
                  </div>
                </div>
                <p className="text-slate-400 mt-1">{f.description}</p>
              </div>
            ))}
            {!filteredFindings.length && (
              <div className="rounded-lg border border-slate-800 bg-[#111827] p-8 text-center text-xs text-slate-500">
                No security findings recorded for the selected mode.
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
      <div className={`text-2xl font-bold mt-1 ${color}`}>{value}</div>
      {sub && <div className="text-[11px] text-slate-500 mt-1">{sub}</div>}
    </div>
  );
}

function ModeBadge({ mode }: { mode: string | undefined }) {
  if (mode === 'live_groq') {
    return <Badge label="LIVE GROQ" tone="cyan" />;
  }
  return <Badge label="SIMULATED OFFLINE" tone="amber" />;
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
    <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${cls}`}>{label}</span>
  );
}
