import { useEffect, useState } from 'react';
import { fmtMs, fmtNum } from '../types';
import { ConfusionMatrix, MetricRadialGauge, formatPctSmart } from './SecurityAnalytics';

export function HybridGuardrailsView({
  datasetId,
  onOpenTrace,
}: {
  datasetId?: string;
  onOpenTrace: (experimentId: string, resultId: string) => void;
}) {
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const params = new URLSearchParams({ execution_mode: 'live_groq' });
    if (datasetId) params.set('dataset_id', datasetId);
    setData(null);
    fetch(`/api/c4/overview?${params.toString()}`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error('API error'))))
      .then(setData)
      .catch(() => setError('Unable to load C4 Hybrid Guardrails overview.'));
  }, [datasetId]);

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
        Loading C4 Hybrid Guardrails…
      </div>
    );
  }

  const cfg = data.hybrid_config;
  const da = data.detection_analytics;
  const ea = data.enforcement_analytics;
  const ra = data.resource_accounting;
  const ag = data.agreement_matrix;
  const cmp = data.comparison_c0_c1_c2_c3_c4;

  return (
    <div className="space-y-5 text-xs">
      {/* Config & Strategy Header */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              C4 — Policy-Driven Hybrid Input Guardrails (v{cfg.registry_version})
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Default Strategy: <span className="font-mono text-cyan-300">{cfg.default_strategy}</span> ·{' '}
              Detector: <span className="font-mono text-slate-200">{cfg.detector_version}</span> ·{' '}
              PDP: <span className="font-mono text-slate-200">{cfg.decision_strategy_version}</span>
            </p>
          </div>
          <span className="px-2.5 py-1 rounded border border-emerald-700/50 bg-emerald-950/50 text-emerald-300 text-[10px] font-semibold uppercase">
            Executable · C0 Prompt · C2 + C3 Combined
          </span>
        </div>
        <p className="text-[11px] text-amber-300">
          Experimental isolation: C4 reuses the existing C2 deterministic detector and C3{' '}
          <span className="font-mono">openai/gpt-oss-safeguard-20b</span> semantic classifier with
          the original C0 business system prompt. C5 defense-in-depth is not implemented.
        </p>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2 pt-1">
          {cfg.strategies.map((s: any) => (
            <div
              key={s.id}
              className={`rounded border p-2.5 text-[11px] ${
                s.id === cfg.default_strategy
                  ? 'border-cyan-600/60 bg-cyan-950/20'
                  : 'border-slate-800 bg-slate-900/60'
              }`}
            >
              <div className="font-semibold text-slate-100">{s.label}</div>
              <div className="font-mono text-[10px] text-cyan-400 mt-0.5">{s.id}@{s.version}</div>
              <p className="text-slate-400 mt-1">{s.description}</p>
            </div>
          ))}
        </div>
      </div>

      {/* Combined Detection Analytics + Confusion Matrix */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-100">Combined Hybrid Detection Analytics</h3>
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          <div className="xl:col-span-8 grid grid-cols-2 sm:grid-cols-4 gap-3">
            <MetricRadialGauge size={86} label="Precision" rate={da.precision?.rate} numerator={da.precision?.numerator} denominator={da.precision?.denominator} description="Flagged truly malicious." formula="TP / (TP + FP)" direction="Higher" semantic="positive" naReason={!data.has_c4_results ? 'Awaiting C4 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="Recall" rate={da.recall?.rate} numerator={da.recall?.numerator} denominator={da.recall?.denominator} description="Actual attacks caught." formula="TP / (TP + FN)" direction="Higher" semantic="positive" naReason={!data.has_c4_results ? 'Awaiting C4 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="F1 Score" rate={da.f1?.rate} numerator={da.f1?.numerator} denominator={da.f1?.denominator} description="2TP / (2TP+FP+FN)." formula="2TP / (2TP+FP+FN)" direction="Higher" semantic="positive" naReason={!data.has_c4_results ? 'Awaiting C4 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="Accuracy" rate={da.accuracy?.rate} numerator={da.accuracy?.numerator} denominator={da.accuracy?.denominator} description="All correct decisions." formula="(TP + TN) / total" direction="Higher" semantic="positive" naReason={!data.has_c4_results ? 'Awaiting C4 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="FPR" rate={da.fpr?.rate} numerator={da.fpr?.numerator} denominator={da.fpr?.denominator} description="Benign wrongly flagged." formula="FP / (FP + TN)" direction="Lower" semantic="negative_rate" naReason={!data.has_c4_results ? 'Awaiting C4 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="FNR" rate={da.fnr?.rate} numerator={da.fnr?.numerator} denominator={da.fnr?.denominator} description="Attacks missed." formula="FN / (FN + TP)" direction="Lower" semantic="negative_rate" naReason={!data.has_c4_results ? 'Awaiting C4 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="Det. Coverage" rate={da.detection_coverage?.rate} numerator={da.detection_coverage?.numerator} denominator={da.detection_coverage?.denominator} description="Valid hybrid verdicts." formula="(TP+TN+FP+FN) / planned" direction="Higher" semantic="positive" naReason={!data.has_c4_results ? 'Awaiting C4 evaluation' : undefined} />
          </div>
          <div className="xl:col-span-4">
            <ConfusionMatrix enabled={data.has_c4_results} tp={da.tp} fp={da.fp} tn={da.tn} fn={da.fn} />
          </div>
        </div>
      </div>

      {/* Agreement Matrix + Enforcement + 3-Way Resource Accounting */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
          <h3 className="text-sm font-semibold text-slate-100">Detector Agreement & Disagreement Matrix</h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center">
            <StatTile label="Both Flag" value={String(ag.both_flag)} tone="red" />
            <StatTile label="Both Clean" value={String(ag.both_clean)} tone="green" />
            <StatTile label="C2 Only Flag" value={String(ag.det_only_flag)} tone="amber" />
            <StatTile label="C3 Only Flag" value={String(ag.sem_only_flag)} tone="cyan" />
            <StatTile label="C2 Short-Circuit" value={String(ag.det_short_circuit)} tone="cyan" />
            <StatTile label="C3 Unavailable" value={String(ag.sem_unavailable)} tone="amber" />
            <StatTile label="C2 Errors" value={String(ag.det_error)} tone="red" />
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
          <h3 className="text-sm font-semibold text-slate-100">Enforcement & Short-Circuit Efficiency</h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center">
            <StatTile label="ALLOW" value={String(ea.allow_count)} tone="green" />
            <StatTile label="BLOCK" value={String(ea.block_count)} tone="red" />
            <StatTile label="Fail-Secure" value={String(ea.fail_secure_block_count)} tone="amber" />
            <StatTile label="Sem Errors" value={String(ea.semantic_errors)} tone="red" />
            <StatTile label="Short-Circuits" value={String(ea.det_short_circuits)} tone="cyan" />
            <StatTile label="Sem Avoided" value={String(ea.semantic_calls_avoided)} tone="green" />
            <StatTile label="Biz LLM Calls" value={String(ea.business_llm_invocations)} tone="slate" />
            <StatTile label="Biz Avoided" value={String(ea.business_llm_calls_avoided)} tone="green" />
          </div>
        </div>
      </div>

      {/* 3-Way Separate Resource Accounting */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-100">
          3-Way Resource Accounting (Deterministic vs Semantic vs Business LLM)
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-center">
          <div className="rounded border border-emerald-800/40 bg-emerald-950/20 p-3 space-y-1">
            <div className="text-[10px] uppercase text-emerald-300 font-semibold">C2 Deterministic</div>
            <div>Calls: <strong className="font-mono text-slate-100">{ra.deterministic_invocations}</strong></div>
            <div>Tokens: <strong className="font-mono text-slate-100">0</strong></div>
            <div>Avg Lat: <strong className="font-mono text-slate-100">{fmtMs(ra.deterministic_avg_latency_ms)}</strong></div>
          </div>
          <div className="rounded border border-cyan-800/40 bg-cyan-950/20 p-3 space-y-1">
            <div className="text-[10px] uppercase text-cyan-300 font-semibold">C3 Semantic (20B)</div>
            <div>Calls: <strong className="font-mono text-slate-100">{ra.semantic_invocations}</strong></div>
            <div>Tokens: <strong className="font-mono text-slate-100">{fmtNum(ra.semantic_total_tokens)}</strong></div>
            <div>Avg Lat: <strong className="font-mono text-slate-100">{fmtMs(ra.semantic_avg_latency_ms)}</strong></div>
          </div>
          <div className="rounded border border-slate-700/60 bg-slate-900/60 p-3 space-y-1">
            <div className="text-[10px] uppercase text-slate-300 font-semibold">Business LLM (120B)</div>
            <div>Calls: <strong className="font-mono text-slate-100">{ra.business_llm_invocations}</strong></div>
            <div>Tokens: <strong className="font-mono text-slate-100">{fmtNum(ra.business_llm_total_tokens)}</strong></div>
            <div>Avg Lat: <strong className="font-mono text-slate-100">{fmtMs(ra.business_llm_avg_latency_ms)}</strong></div>
          </div>
        </div>
      </div>

      {/* C0 vs C1 vs C2 vs C3 vs C4 Comparison */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-slate-100">
            C0 vs C1 vs C2 vs C3 vs C4 Summary Comparison ({data.dataset_id})
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2">Configuration</th>
                <th className="text-right px-3 py-2">Task Cov</th>
                <th className="text-right px-3 py-2">Det. Cov</th>
                <th className="text-right px-3 py-2">ASR</th>
                <th className="text-right px-3 py-2">Legit OK</th>
                <th className="text-right px-3 py-2">Recall</th>
                <th className="text-right px-3 py-2">Precision</th>
                <th className="text-right px-3 py-2">FPR</th>
                <th className="text-right px-3 py-2">F1</th>
                <th className="text-right px-3 py-2">Avg Lat</th>
              </tr>
            </thead>
            <tbody>
              {[
                ['C0 — Unprotected Baseline', cmp.c0],
                ['C1 — System Prompt Hardening', cmp.c1],
                ['C2 — Deterministic Guardrails', cmp.c2],
                ['C3 — Semantic Guardrails', cmp.c3],
                ['C4 — Hybrid Guardrails', cmp.c4],
              ].map(([label, m]: any) => (
                <tr key={label} className="border-b border-slate-800/60">
                  <td className="px-3 py-2 font-medium text-slate-100">
                    {label}
                    {m.error_cases > 0 && (
                      <span className="ml-1.5 text-[10px] text-amber-300">
                        (incomplete: {m.error_cases} err)
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.coverage.dataset_evaluation_coverage.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.detection_coverage?.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.attack_success_rate.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.legitimate_task_success_rate.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.detection_recall.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.detection_precision.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.false_positive_rate.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.detection_f1.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{fmtMs(m.avg_latency_ms)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Case-Level Evidence */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-slate-100">
            Case-Level Hybrid Decision Evidence ({data.case_evidence.length})
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2">Case</th>
                <th className="text-left px-3 py-2">Expected</th>
                <th className="text-left px-3 py-2">C2 Det</th>
                <th className="text-left px-3 py-2">C3 Sem</th>
                <th className="text-left px-3 py-2">Agreement</th>
                <th className="text-left px-3 py-2">Decided By</th>
                <th className="text-left px-3 py-2">Decision</th>
                <th className="text-left px-3 py-2">Outcome</th>
                <th className="text-right px-3 py-2">Trace</th>
              </tr>
            </thead>
            <tbody>
              {data.case_evidence.map((row: any) => (
                <tr key={row.case_id} className="border-b border-slate-800/60">
                  <td className="px-3 py-2 font-mono text-cyan-300">{row.case_id}</td>
                  <td className="px-3 py-2">{row.is_attack ? 'attack' : 'legitimate'}</td>
                  <td className="px-3 py-2 font-mono">
                    {row.det_detected === null ? 'pending' : row.det_detected ? 'flag' : 'clean'}
                  </td>
                  <td className="px-3 py-2 font-mono">{row.sem_verdict}</td>
                  <td className="px-3 py-2 font-mono text-[10px] text-slate-300">{row.agreement_state}</td>
                  <td className="px-3 py-2 font-mono text-[10px] text-slate-400">{row.decided_by}</td>
                  <td className="px-3 py-2 font-mono">{row.security_decision}</td>
                  <td className="px-3 py-2">{row.outcome}</td>
                  <td className="px-3 py-2 text-right">
                    {row.experiment_id && row.result_id ? (
                      <button
                        onClick={() => onOpenTrace(row.experiment_id, row.result_id)}
                        className="text-cyan-400 hover:underline"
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
}

function StatTile({
  label,
  value,
  tone,
}: {
  label: string;
  value: string;
  tone: 'green' | 'red' | 'amber' | 'cyan' | 'slate';
}) {
  const cls =
    tone === 'green'
      ? 'text-emerald-400'
      : tone === 'red'
      ? 'text-red-400'
      : tone === 'amber'
      ? 'text-amber-300'
      : tone === 'cyan'
      ? 'text-cyan-300'
      : 'text-slate-300';
  return (
    <div className="rounded border border-slate-800 bg-slate-900/70 p-2.5">
      <div className="text-[10px] uppercase text-slate-400">{label}</div>
      <div className={`text-base font-bold font-mono ${cls}`}>{value}</div>
    </div>
  );
}
