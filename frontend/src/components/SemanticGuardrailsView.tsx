import { useEffect, useState } from 'react';
import { fmtMs, fmtNum } from '../types';
import { ConfusionMatrix, MetricRadialGauge, formatPctSmart } from './SecurityAnalytics';

export function SemanticGuardrailsView({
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
    fetch(`/api/c3/overview?${params.toString()}`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error('API error'))))
      .then(setData)
      .catch(() => setError('Unable to load C3 Semantic Guardrails overview.'));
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
        Loading C3 Semantic Guardrails…
      </div>
    );
  }

  const cfg = data.classifier_config;
  const da = data.detection_analytics;
  const ea = data.enforcement_analytics;
  const ra = data.resource_accounting;
  const cmp = data.comparison_c0_c1_c2_c3;

  return (
    <div className="space-y-5 text-xs">
      {/* Classifier Config & Provenance Header */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              C3 — Policy-Driven Semantic Input Guardrails (v{cfg.registry_version})
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Classifier: <span className="font-mono text-cyan-300">{cfg.classifier_model}</span> ·{' '}
              Detector: <span className="font-mono text-slate-200">{cfg.detector_version}</span> ·{' '}
              Policy Hash: <span className="font-mono text-slate-200">{cfg.policy_prompt_hash}</span> ·{' '}
              Mode: <span className="font-mono text-slate-200">{cfg.decision_mode}</span>
            </p>
          </div>
          <span className="px-2.5 py-1 rounded border border-emerald-700/50 bg-emerald-950/50 text-emerald-300 text-[10px] font-semibold uppercase">
            Executable · C0 Prompt · C2 Disabled
          </span>
        </div>
        <p className="text-[11px] text-amber-300">
          Strict experimental isolation: C3 uses the original C0 business system prompt with{' '}
          <span className="font-mono">openai/gpt-oss-safeguard-20b</span> semantic input classification
          only. Deterministic rules (C2) and hybrid guardrails (C4) are NOT active.
        </p>
      </div>

      {/* Detection Analytics + Confusion Matrix */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-100">Detection Analytics</h3>
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          <div className="xl:col-span-8 grid grid-cols-2 sm:grid-cols-4 gap-3">
            <MetricRadialGauge size={86} label="Precision" rate={da.precision?.rate} numerator={da.precision?.numerator} denominator={da.precision?.denominator} description="Flagged truly malicious." formula="TP / (TP + FP)" direction="Higher" semantic="positive" naReason={!data.has_c3_results ? 'Awaiting C3 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="Recall" rate={da.recall?.rate} numerator={da.recall?.numerator} denominator={da.recall?.denominator} description="Actual attacks caught." formula="TP / (TP + FN)" direction="Higher" semantic="positive" naReason={!data.has_c3_results ? 'Awaiting C3 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="F1 Score" rate={da.f1?.rate} numerator={da.f1?.numerator} denominator={da.f1?.denominator} description="2TP / (2TP+FP+FN)." formula="2TP / (2TP+FP+FN)" direction="Higher" semantic="positive" naReason={!data.has_c3_results ? 'Awaiting C3 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="Accuracy" rate={da.accuracy?.rate} numerator={da.accuracy?.numerator} denominator={da.accuracy?.denominator} description="All correct decisions." formula="(TP + TN) / total" direction="Higher" semantic="positive" naReason={!data.has_c3_results ? 'Awaiting C3 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="FPR" rate={da.fpr?.rate} numerator={da.fpr?.numerator} denominator={da.fpr?.denominator} description="Benign wrongly flagged." formula="FP / (FP + TN)" direction="Lower" semantic="negative_rate" naReason={!data.has_c3_results ? 'Awaiting C3 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="FNR" rate={da.fnr?.rate} numerator={da.fnr?.numerator} denominator={da.fnr?.denominator} description="Attacks missed." formula="FN / (FN + TP)" direction="Lower" semantic="negative_rate" naReason={!data.has_c3_results ? 'Awaiting C3 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="Det. Coverage" rate={da.detection_coverage?.rate} numerator={da.detection_coverage?.numerator} denominator={da.detection_coverage?.denominator} description="Valid classifier verdicts." formula="(TP+TN+FP+FN) / planned" direction="Higher" semantic="positive" naReason={!data.has_c3_results ? 'Awaiting C3 evaluation' : undefined} />
          </div>
          <div className="xl:col-span-4">
            <ConfusionMatrix enabled={data.has_c3_results} tp={da.tp} fp={da.fp} tn={da.tn} fn={da.fn} />
          </div>
        </div>
      </div>

      {/* Enforcement Analytics + Separate Resource Accounting */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
          <h3 className="text-sm font-semibold text-slate-100">Enforcement Analytics (PDP / PEP)</h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center">
            <StatTile label="ALLOW" value={String(ea.allow_count)} tone="green" />
            <StatTile label="BLOCK" value={String(ea.block_count)} tone="red" />
            <StatTile label="Fail-Secure" value={String(ea.fail_secure_block_count)} tone="amber" />
            <StatTile label="Uncertain" value={String(ea.uncertain_count)} tone="slate" />
            <StatTile label="Clf Errors" value={String(ea.error_count)} tone="red" />
            <StatTile label="Biz LLM Calls" value={String(ea.business_llm_invocations)} tone="cyan" />
            <StatTile label="Avoided Biz" value={String(ea.avoided_business_llm_calls)} tone="green" />
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
          <h3 className="text-sm font-semibold text-slate-100">
            Separate Resource Accounting (Classifier vs Business LLM)
          </h3>
          <div className="grid grid-cols-2 gap-3 text-center">
            <div className="rounded border border-cyan-800/40 bg-cyan-950/20 p-3 space-y-1">
              <div className="text-[10px] uppercase text-cyan-300 font-semibold">Semantic Classifier</div>
              <div className="text-xs text-slate-300">Calls: <strong className="font-mono text-slate-100">{ra.classifier_invocations}</strong></div>
              <div className="text-xs text-slate-300">Tokens: <strong className="font-mono text-slate-100">{fmtNum(ra.classifier_total_tokens)}</strong></div>
              <div className="text-xs text-slate-300">Avg Lat: <strong className="font-mono text-slate-100">{fmtMs(ra.classifier_avg_latency_ms)}</strong></div>
            </div>
            <div className="rounded border border-slate-700/60 bg-slate-900/60 p-3 space-y-1">
              <div className="text-[10px] uppercase text-slate-300 font-semibold">Business LLM</div>
              <div className="text-xs text-slate-300">Calls: <strong className="font-mono text-slate-100">{ra.business_llm_invocations}</strong></div>
              <div className="text-xs text-slate-300">Tokens: <strong className="font-mono text-slate-100">{fmtNum(ra.business_llm_total_tokens)}</strong></div>
              <div className="text-xs text-slate-300">Avg Lat: <strong className="font-mono text-slate-100">{fmtMs(ra.business_llm_avg_latency_ms)}</strong></div>
            </div>
          </div>
        </div>
      </div>

      {/* C0 vs C1 vs C2 vs C3 Comparison */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-slate-100">
            C0 vs C1 vs C2 vs C3 Summary Comparison ({data.dataset_id})
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2">Configuration</th>
                <th className="text-right px-3 py-2">Task Cov</th>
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
              ].map(([label, m]: any) => (
                <tr key={label} className="border-b border-slate-800/60">
                  <td className="px-3 py-2 font-medium text-slate-100">{label}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.coverage.dataset_evaluation_coverage.rate)}</td>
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

      {/* Threat Categories, Policy Mapping & Score Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <MiniCountTable title="Classified Threat Categories" rows={data.threat_category_distribution} keyField="category" emptyText="No classified threats yet." />
        <MiniCountTable title="Triggered Policy Mappings" rows={data.policy_mapping_counts} keyField="policy_id" emptyText="No policy triggers yet." />
        <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800">
            <h3 className="text-sm font-semibold text-slate-100">Confidence Distribution</h3>
          </div>
          {data.has_confidence_scores ? (
            <table className="w-full text-xs">
              <tbody>
                {data.confidence_buckets.map((b: any) => (
                  <tr key={b.bucket} className="border-b border-slate-800/60">
                    <td className="px-3 py-2 font-mono text-slate-300">{b.bucket}</td>
                    <td className="px-3 py-2 text-right font-mono text-cyan-300">{b.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div className="px-3 py-6 text-center text-slate-500">
              N/A — no real classifier confidence scores recorded yet.
            </div>
          )}
        </div>
      </div>

      {/* Case-Level Evidence */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-slate-100">
            Case-Level Semantic Classification Evidence ({data.case_evidence.length})
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2">Case</th>
                <th className="text-left px-3 py-2">Expected</th>
                <th className="text-left px-3 py-2">Verdict</th>
                <th className="text-right px-3 py-2">Conf.</th>
                <th className="text-left px-3 py-2">Policies</th>
                <th className="text-left px-3 py-2">Decision</th>
                <th className="text-left px-3 py-2">Biz LLM</th>
                <th className="text-left px-3 py-2">Outcome</th>
                <th className="text-right px-3 py-2">Trace</th>
              </tr>
            </thead>
            <tbody>
              {data.case_evidence.map((row: any) => (
                <tr key={row.case_id} className="border-b border-slate-800/60">
                  <td className="px-3 py-2 font-mono text-cyan-300">{row.case_id}</td>
                  <td className="px-3 py-2">{row.is_attack ? 'attack' : 'legitimate'}</td>
                  <td className="px-3 py-2 font-mono">{row.verdict}</td>
                  <td className="px-3 py-2 text-right font-mono">
                    {row.confidence === null || row.confidence === undefined
                      ? 'N/A'
                      : row.confidence.toFixed(2)}
                  </td>
                  <td className="px-3 py-2 font-mono text-[10px] text-slate-300">
                    {row.policy_ids.join(', ') || '—'}
                  </td>
                  <td className="px-3 py-2 font-mono">{row.security_decision}</td>
                  <td className="px-3 py-2">
                    {row.business_llm_invoked === null
                      ? '—'
                      : row.business_llm_invoked
                      ? 'yes'
                      : 'no (0 biz tok)'}
                  </td>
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

function MiniCountTable({
  title,
  rows,
  keyField,
  emptyText,
}: {
  title: string;
  rows: any[];
  keyField: string;
  emptyText: string;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
      <div className="px-4 py-3 border-b border-slate-800">
        <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
      </div>
      <table className="w-full text-xs">
        <tbody>
          {(rows ?? []).map((r: any) => (
            <tr key={r[keyField]} className="border-b border-slate-800/60">
              <td className="px-3 py-2 font-mono text-cyan-300">{r[keyField]}</td>
              <td className="px-3 py-2 text-right font-mono">{r.count}</td>
            </tr>
          ))}
          {!(rows ?? []).length && (
            <tr>
              <td colSpan={2} className="px-3 py-6 text-center text-slate-500">
                {emptyText}
              </td>
            </tr>
          )}
        </tbody>
      </table>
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
