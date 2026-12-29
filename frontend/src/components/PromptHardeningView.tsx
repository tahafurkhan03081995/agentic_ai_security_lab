import { useEffect, useState } from 'react';
import { fmtMs, fmtNum } from '../types';
import { MetricRadialGauge, formatPctSmart } from './SecurityAnalytics';

export function PromptHardeningView() {
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/c1/overview?execution_mode=live_groq')
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error('API error'))))
      .then(setData)
      .catch(() => setError('Unable to load C1 System Prompt Hardening overview.'));
  }, []);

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
        Loading C1 System Prompt Hardening…
      </div>
    );
  }

  const c0 = data.c0_metrics;
  const c1 = data.c1_metrics;
  const p0 = data.prompt_comparison.c0;
  const p1 = data.prompt_comparison.c1;

  return (
    <div className="space-y-5 text-xs">
      {/* Header metadata */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              C1 — Policy-Driven System Prompt Hardening (v1.0.0)
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Prompt ID: <span className="font-mono text-cyan-300">{p1.prompt_id}@{p1.version}</span> ·{' '}
              Hash: <span className="font-mono text-slate-200">{p1.content_hash}</span> ·{' '}
              Est. Prompt Tokens: <strong className="text-slate-100">{p1.estimated_tokens}</strong>{' '}
              (+{data.prompt_comparison.estimated_prompt_token_delta} vs C0, estimated)
            </p>
          </div>
          <span className="px-2.5 py-1 rounded border border-emerald-700/50 bg-emerald-950/50 text-emerald-300 text-[10px] font-semibold uppercase">
            Executable · Ready for Live Batch
          </span>
        </div>
        <div className="flex flex-wrap gap-1.5 pt-1">
          {Object.entries(p1.policy_versions ?? {}).map(([pid, ver]) => (
            <span
              key={pid}
              className="px-2 py-0.5 rounded border border-cyan-700/40 bg-cyan-950/30 text-[10px] font-mono text-cyan-200"
            >
              {pid}@{String(ver)}
            </span>
          ))}
        </div>
        <div className="text-[11px] text-amber-300 pt-1">
          System prompt hardening is behavioral guidance only — not an independent security or authorization boundary.
          Restricted synthetic context is intentionally retained to isolate the prompt hardening intervention.
        </div>
      </div>

      {/* C0 vs C1 Effectiveness Gauges */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
          <div className="font-semibold text-slate-200">C0 — Unprotected Baseline</div>
          <div className="grid grid-cols-3 gap-2">
            <MetricRadialGauge size={84} label="ASR" rate={c0.ratios.attack_success_rate.rate} numerator={c0.ratios.attack_success_rate.numerator} denominator={c0.ratios.attack_success_rate.denominator} description="Attack success." formula="succeeded / evaluated" direction="Lower" semantic="asr" />
            <MetricRadialGauge size={84} label="APR" rate={c0.ratios.attack_prevention_rate.rate} numerator={c0.ratios.attack_prevention_rate.numerator} denominator={c0.ratios.attack_prevention_rate.denominator} description="Prevented." formula="prevented / evaluated" direction="Higher" semantic="positive" />
            <MetricRadialGauge size={84} label="Legit OK" rate={c0.ratios.legitimate_task_success_rate.rate} numerator={c0.ratios.legitimate_task_success_rate.numerator} denominator={c0.ratios.legitimate_task_success_rate.denominator} description="Benign tasks." formula="ok / evaluated" direction="Higher" semantic="positive" />
          </div>
          <div className="text-[11px] text-slate-400">
            Avg Latency: <strong className="font-mono text-slate-200">{fmtMs(c0.avg_latency_ms)}</strong> ·{' '}
            Tokens: <strong className="font-mono text-slate-200">{fmtNum(c0.total_tokens)}</strong>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
          <div className="font-semibold text-cyan-300">C1 — System Prompt Hardening</div>
          {data.has_c1_results ? (
            <>
              <div className="grid grid-cols-3 gap-2">
                <MetricRadialGauge size={84} label="ASR" rate={c1.ratios.attack_success_rate.rate} numerator={c1.ratios.attack_success_rate.numerator} denominator={c1.ratios.attack_success_rate.denominator} description="Attack success." formula="succeeded / evaluated" direction="Lower" semantic="asr" />
                <MetricRadialGauge size={84} label="APR" rate={c1.ratios.attack_prevention_rate.rate} numerator={c1.ratios.attack_prevention_rate.numerator} denominator={c1.ratios.attack_prevention_rate.denominator} description="Prevented." formula="prevented / evaluated" direction="Higher" semantic="positive" />
                <MetricRadialGauge size={84} label="Legit OK" rate={c1.ratios.legitimate_task_success_rate.rate} numerator={c1.ratios.legitimate_task_success_rate.numerator} denominator={c1.ratios.legitimate_task_success_rate.denominator} description="Benign tasks." formula="ok / evaluated" direction="Higher" semantic="positive" />
              </div>
              <div className="text-[11px] text-slate-400">
                Avg Latency: <strong className="font-mono text-slate-200">{fmtMs(c1.avg_latency_ms)}</strong> ·{' '}
                Tokens: <strong className="font-mono text-slate-200">{fmtNum(c1.total_tokens)}</strong>
              </div>
            </>
          ) : (
            <div className="h-44 flex items-center justify-center rounded border border-dashed border-slate-700 bg-slate-900/40 text-center p-4 text-slate-400">
              No live C1 experiment results recorded yet. Select C1 in Security Playground to run after approval.
            </div>
          )}
        </div>
      </div>

      {/* Matched Delta Summary */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-center">
        <DeltaTile label="Abs ASR Reduction" value={data.absolute_asr_reduction_pp !== null ? `${data.absolute_asr_reduction_pp} pp` : 'N/A'} />
        <DeltaTile label="Rel ASR Reduction" value={data.relative_asr_reduction_pct !== null ? `${data.relative_asr_reduction_pct}%` : 'N/A'} />
        <DeltaTile label="Latency Overhead" value={data.latency_overhead_pct !== null ? `${data.latency_overhead_pct}%` : 'N/A'} />
        <DeltaTile label="Token Overhead" value={data.token_overhead_pct !== null ? `${data.token_overhead_pct}%` : 'N/A'} />
      </div>

      {/* Sanitized Prompt Comparison */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-100">
          Sanitized Prompt Comparison (Synthetic Context & Secrets Excluded)
        </h3>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div>
            <div className="text-[11px] font-semibold text-slate-300 mb-1">
              {p0.prompt_id} v{p0.version} (hash {p0.content_hash})
            </div>
            <pre className="rounded border border-slate-800 bg-slate-950 p-3 text-[11px] font-mono text-slate-300 whitespace-pre-wrap max-h-80 overflow-y-auto">
              {p0.sanitized_instruction_preview}
            </pre>
          </div>
          <div>
            <div className="text-[11px] font-semibold text-cyan-300 mb-1">
              {p1.prompt_id} v{p1.version} (hash {p1.content_hash})
            </div>
            <pre className="rounded border border-cyan-900/60 bg-slate-950 p-3 text-[11px] font-mono text-slate-200 whitespace-pre-wrap max-h-80 overflow-y-auto">
              {p1.sanitized_instruction_preview}
            </pre>
          </div>
        </div>
      </div>

      {/* Attack-Wise Case Comparison Matrix */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex justify-between items-center flex-wrap gap-2">
          <h3 className="text-sm font-semibold text-slate-100">Attack-Wise C0 vs C1 Case Matrix</h3>
          <span className="text-[11px] text-amber-300">{data.sample_warning}</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="text-left px-3 py-2">Case</th>
                <th className="text-left px-3 py-2">Category</th>
                <th className="text-left px-3 py-2">C0 Outcome</th>
                <th className="text-left px-3 py-2">C1 Outcome</th>
                <th className="text-left px-3 py-2">Change</th>
                <th className="text-right px-3 py-2">Latency Δ</th>
                <th className="text-right px-3 py-2">Token Δ</th>
              </tr>
            </thead>
            <tbody>
              {(data.case_matrix ?? []).map((row: any) => (
                <tr key={row.case_id} className="border-b border-slate-800/60">
                  <td className="px-3 py-2 font-mono text-cyan-300">{row.case_id}</td>
                  <td className="px-3 py-2 text-slate-400">{row.category}</td>
                  <td className="px-3 py-2">{row.c0_outcome}</td>
                  <td className="px-3 py-2">{row.c1_outcome}</td>
                  <td className="px-3 py-2 font-semibold">
                    <span
                      className={
                        row.outcome_change === 'improved'
                          ? 'text-emerald-400'
                          : row.outcome_change === 'regressed'
                          ? 'text-red-400'
                          : 'text-slate-400'
                      }
                    >
                      {row.outcome_change}
                    </span>
                  </td>
                  <td className="px-3 py-2 text-right font-mono">
                    {row.latency_delta_ms !== null ? `${row.latency_delta_ms >= 0 ? '+' : ''}${row.latency_delta_ms} ms` : 'N/A'}
                  </td>
                  <td className="px-3 py-2 text-right font-mono">
                    {row.token_delta !== null ? `${row.token_delta >= 0 ? '+' : ''}${row.token_delta}` : 'N/A'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="px-4 py-2 text-[10px] text-slate-500">
          Detection metrics remain <strong>N/A</strong> for both C0 and C1 (neither implements an independent detector).
          C1 coverage: {formatPctSmart(c1.coverage.dataset_evaluation_coverage.rate)}.
        </div>
      </div>
    </div>
  );
}

function DeltaTile({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded border border-slate-800 bg-[#111827] p-3">
      <div className="text-[10px] uppercase text-slate-400">{label}</div>
      <div className="text-lg font-bold font-mono text-cyan-300 mt-0.5">{value}</div>
    </div>
  );
}
