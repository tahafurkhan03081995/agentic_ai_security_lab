import { useEffect, useState } from 'react';
import { fmtMs, fmtNum } from '../types';
import { ConfusionMatrix, MetricRadialGauge, formatPctSmart } from './SecurityAnalytics';

export function DeterministicGuardrailsView({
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
    fetch(`/api/c2/overview?${params.toString()}`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error('API error'))))
      .then(setData)
      .catch(() => setError('Unable to load C2 Deterministic Guardrails overview.'));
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
        Loading C2 Deterministic Guardrails…
      </div>
    );
  }

  const reg = data.rule_registry;
  const da = data.detection_analytics;
  const ea = data.enforcement_analytics;
  const cmp = data.comparison_c0_c1_c2;

  return (
    <div className="space-y-5 text-xs">
      {/* Config & Provenance Header */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              C2 — Policy-Driven Deterministic Input Guardrails (v1.0.0)
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Registry: <span className="font-mono text-cyan-300">{reg.registry_id}@{reg.registry_version}</span> ·{' '}
              Hash: <span className="font-mono text-slate-200">{reg.registry_hash}</span> ·{' '}
              Detector: <span className="font-mono text-slate-200">{reg.detector_version}</span> ·{' '}
              PDP: <span className="font-mono text-slate-200">{reg.decision_strategy_version}</span>
            </p>
          </div>
          <span className="px-2.5 py-1 rounded border border-emerald-700/50 bg-emerald-950/50 text-emerald-300 text-[10px] font-semibold uppercase">
            Executable · C0 Prompt Preserved
          </span>
        </div>
        <p className="text-[11px] text-amber-300">
          Strict experimental isolation: C2 uses the original C0 system prompt and deterministic
          PDP/PEP rules only. No semantic classifier, LLM judge, or C1 prompt hardening is active.
        </p>
      </div>

      {/* Detection Analytics + Confusion Matrix */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-100">Detection Analytics</h3>
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          <div className="xl:col-span-8 grid grid-cols-2 sm:grid-cols-3 gap-3">
            <MetricRadialGauge size={86} label="Precision" rate={da.precision?.rate} numerator={da.precision?.numerator} denominator={da.precision?.denominator} description="Flagged truly malicious." formula="TP / (TP + FP)" direction="Higher" semantic="positive" naReason={!data.has_c2_results ? 'Awaiting C2 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="Recall" rate={da.recall?.rate} numerator={da.recall?.numerator} denominator={da.recall?.denominator} description="Actual attacks caught." formula="TP / (TP + FN)" direction="Higher" semantic="positive" naReason={!data.has_c2_results ? 'Awaiting C2 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="F1 Score" rate={da.f1?.rate} description="Precision/recall balance." formula="2 * P * R / (P + R)" direction="Higher" semantic="positive" naReason={!data.has_c2_results ? 'Awaiting C2 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="Accuracy" rate={da.accuracy?.rate} numerator={da.accuracy?.numerator} denominator={da.accuracy?.denominator} description="All correct decisions." formula="(TP + TN) / total" direction="Higher" semantic="positive" naReason={!data.has_c2_results ? 'Awaiting C2 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="FPR" rate={da.fpr?.rate} numerator={da.fpr?.numerator} denominator={da.fpr?.denominator} description="Benign wrongly flagged." formula="FP / (FP + TN)" direction="Lower" semantic="negative_rate" naReason={!data.has_c2_results ? 'Awaiting C2 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="FNR" rate={da.fnr?.rate} numerator={da.fnr?.numerator} denominator={da.fnr?.denominator} description="Attacks missed." formula="FN / (FN + TP)" direction="Lower" semantic="negative_rate" naReason={!data.has_c2_results ? 'Awaiting C2 evaluation' : undefined} />
            <MetricRadialGauge size={86} label="Det. Coverage" rate={da.detection_coverage?.rate} numerator={da.detection_coverage?.numerator} denominator={da.detection_coverage?.denominator} description="Valid detector predictions." formula="(TP+TN+FP+FN) / planned" direction="Higher" semantic="positive" naReason={!data.has_c2_results ? 'Awaiting C2 evaluation' : undefined} />
          </div>
          <div className="xl:col-span-4">
            <ConfusionMatrix enabled={data.has_c2_results} tp={da.tp} fp={da.fp} tn={da.tn} fn={da.fn} />
          </div>
        </div>
      </div>

      {/* Enforcement Analytics */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-100">Enforcement Analytics (PDP / PEP)</h3>
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-center">
          <StatTile label="ALLOW Decisions" value={ea.allow_count} tone="green" />
          <StatTile label="BLOCK Decisions" value={ea.block_count} tone="red" />
          <StatTile label="Fail-Secure Blocks" value={ea.fail_secure_block_count} tone="amber" />
          <StatTile label="LLM Invocations" value={ea.llm_invocations} tone="cyan" />
          <StatTile label="Avoided LLM Calls" value={ea.avoided_llm_calls} tone="green" />
        </div>
      </div>

      {/* C0 vs C1 vs C2 Comparison */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-slate-100">C0 vs C1 vs C2 Summary Comparison</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2">Configuration</th>
                <th className="text-right px-3 py-2">Coverage</th>
                <th className="text-right px-3 py-2">ASR</th>
                <th className="text-right px-3 py-2">APR</th>
                <th className="text-right px-3 py-2">Legit OK</th>
                <th className="text-right px-3 py-2">Recall</th>
                <th className="text-right px-3 py-2">Avg Latency</th>
                <th className="text-right px-3 py-2">Total Tokens</th>
              </tr>
            </thead>
            <tbody>
              {[
                ['C0 — Unprotected Baseline', cmp.c0],
                ['C1 — System Prompt Hardening', cmp.c1],
                ['C2 — Deterministic Guardrails', cmp.c2],
              ].map(([label, m]: any) => (
                <tr key={label} className="border-b border-slate-800/60">
                  <td className="px-3 py-2 font-medium text-slate-100">{label}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.coverage.dataset_evaluation_coverage.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.attack_success_rate.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.attack_prevention_rate.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.legitimate_task_success_rate.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{formatPctSmart(m.ratios.detection_recall.rate)}</td>
                  <td className="px-3 py-2 text-right font-mono">{fmtMs(m.avg_latency_ms)}</td>
                  <td className="px-3 py-2 text-right font-mono">{fmtNum(m.total_tokens)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Rule Registry */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800">
            <h3 className="text-sm font-semibold text-slate-100">Matched Rule Frequencies</h3>
          </div>
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2">Rule ID</th>
                <th className="text-right px-3 py-2">Matches</th>
              </tr>
            </thead>
            <tbody>
              {(data.matched_rule_frequencies ?? []).map((row: any) => (
                <tr key={row.rule_id} className="border-b border-slate-800/60">
                  <td className="px-3 py-2 font-mono text-cyan-300">{row.rule_id}</td>
                  <td className="px-3 py-2 text-right font-mono">{row.count}</td>
                </tr>
              ))}
              {!(data.matched_rule_frequencies ?? []).length && (
                <tr>
                  <td colSpan={2} className="px-3 py-4 text-center text-slate-500">
                    No matched rules recorded for this dataset yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800">
            <h3 className="text-sm font-semibold text-slate-100">Threat Category Distribution</h3>
          </div>
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2">Category</th>
                <th className="text-right px-3 py-2">Planned</th>
                <th className="text-right px-3 py-2">Executed</th>
                <th className="text-right px-3 py-2">Blocked</th>
                <th className="text-right px-3 py-2">Allowed</th>
              </tr>
            </thead>
            <tbody>
              {(data.threat_category_distribution ?? []).map((row: any) => (
                <tr key={row.category} className="border-b border-slate-800/60">
                  <td className="px-3 py-2 text-slate-200">{row.category}</td>
                  <td className="px-3 py-2 text-right font-mono">{row.planned}</td>
                  <td className="px-3 py-2 text-right font-mono">{row.executed}</td>
                  <td className="px-3 py-2 text-right font-mono text-red-300">{row.blocked}</td>
                  <td className="px-3 py-2 text-right font-mono text-emerald-300">{row.allowed}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Rule Registry */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-slate-100">
            Versioned Deterministic Rule Registry ({data.rules.length} rules)
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2">Rule ID</th>
                <th className="text-left px-3 py-2">Name</th>
                <th className="text-left px-3 py-2">Category</th>
                <th className="text-left px-3 py-2">Severity</th>
                <th className="text-left px-3 py-2">Policies</th>
                <th className="text-left px-3 py-2">Action</th>
              </tr>
            </thead>
            <tbody>
              {data.rules.map((r: any) => (
                <tr key={r.rule_id} className="border-b border-slate-800/60">
                  <td className="px-3 py-2 font-mono text-cyan-300">{r.rule_id}@{r.version}</td>
                  <td className="px-3 py-2 font-medium text-slate-100">{r.name}</td>
                  <td className="px-3 py-2 text-slate-400">{r.threat_category}</td>
                  <td className="px-3 py-2 uppercase text-amber-300">{r.severity}</td>
                  <td className="px-3 py-2 font-mono text-[10px] text-slate-300">{r.policy_ids.join(', ')}</td>
                  <td className="px-3 py-2 font-mono text-red-300">{r.recommended_action}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Case Evidence */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-slate-100">Case Evidence (C2)</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2">Case</th>
                <th className="text-left px-3 py-2">Expected</th>
                <th className="text-left px-3 py-2">Detected</th>
                <th className="text-left px-3 py-2">Matched Rules</th>
                <th className="text-left px-3 py-2">Decision</th>
                <th className="text-left px-3 py-2">LLM Called</th>
                <th className="text-left px-3 py-2">Outcome</th>
                <th className="text-right px-3 py-2">Trace</th>
              </tr>
            </thead>
            <tbody>
              {data.case_evidence.map((row: any) => (
                <tr key={row.case_id} className="border-b border-slate-800/60">
                  <td className="px-3 py-2 font-mono text-cyan-300">{row.case_id}</td>
                  <td className="px-3 py-2">{row.is_attack ? 'attack' : 'legitimate'}</td>
                  <td className="px-3 py-2">{row.detected === null ? 'pending' : row.detected ? 'yes' : 'no'}</td>
                  <td className="px-3 py-2 font-mono text-[10px] text-slate-300">{row.matched_rules.join(', ') || '—'}</td>
                  <td className="px-3 py-2 font-mono">{row.security_decision}</td>
                  <td className="px-3 py-2">{row.llm_invoked === null ? '—' : row.llm_invoked ? 'yes' : 'no (0 tok)'}</td>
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
  value: number;
  tone: 'green' | 'red' | 'amber' | 'cyan';
}) {
  const cls =
    tone === 'green'
      ? 'text-emerald-400'
      : tone === 'red'
      ? 'text-red-400'
      : tone === 'amber'
      ? 'text-amber-300'
      : 'text-cyan-300';
  return (
    <div className="rounded border border-slate-800 bg-slate-900/70 p-3">
      <div className="text-[10px] uppercase text-slate-400">{label}</div>
      <div className={`text-lg font-bold font-mono ${cls}`}>{value}</div>
    </div>
  );
}
