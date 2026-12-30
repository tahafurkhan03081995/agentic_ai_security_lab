import { useEffect, useState } from 'react';
import { FrameworkAlignmentOverview, PolicyFrameworkMappings } from './FrameworkAlignment';
import { formatPctSmart } from './SecurityAnalytics';

export function PolicyGovernanceView({
  datasetId,
  onOpenTrace,
}: {
  datasetId?: string;
  onOpenTrace: (experimentId: string, resultId: string) => void;
}) {
  const [data, setData] = useState<any>(null);
  const [configId, setConfigId] = useState('cfg-unprotected-baseline-v1');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string>('');
  const [error, setError] = useState<string | null>(null);

  const load = async (cfg: string, dsId?: string) => {
    try {
      setError(null);
      const params = new URLSearchParams({ config_id: cfg, execution_mode: 'live_groq' });
      if (dsId) params.set('dataset_id', dsId);
      const res = await fetch(`/api/policies?${params.toString()}`);
      if (!res.ok) throw new Error('Failed to load policies');
      const json = await res.json();
      setData(json);
      if (!selectedId && json.policies?.length > 0) {
        setSelectedId(json.policies[0].policy_id);
      }
    } catch {
      setError('Unable to load Security Policy Registry.');
    }
  };

  useEffect(() => {
    load(configId, datasetId);
  }, [configId, datasetId]);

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
        Loading Security Policy Registry…
      </div>
    );
  }

  const s = data.summary;
  const policies: any[] = data.policies ?? [];
  const filtered = policies.filter((p) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      p.policy_id.toLowerCase().includes(q) ||
      p.name.toLowerCase().includes(q) ||
      p.description.toLowerCase().includes(q)
    );
  });
  const selected = policies.find((p) => p.policy_id === selectedId) ?? filtered[0];

  return (
    <div className="space-y-4 text-xs">
      <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3.5 text-amber-200 flex flex-wrap justify-between items-center gap-2">
        <span>
          <strong>Read-Only Policy-as-Code Registry (v1.0.0).</strong> {data.note}
        </span>
        <select
          value={configId}
          onChange={(e) => setConfigId(e.target.value)}
          className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1 text-xs text-slate-100"
        >
          <option value="cfg-unprotected-baseline-v1">C0: Unprotected Baseline</option>
          <option value="cfg-system-prompt-hardening-v1">C1: System Prompt Hardening</option>
          <option value="cfg-deterministic-guardrails-v1">C2: Deterministic Guardrails</option>
          <option value="cfg-semantic-guardrails-v1">C3: Semantic Guardrails</option>
          <option value="cfg-hybrid-guardrails-v1">C4: Hybrid Guardrails</option>
        </select>
      </div>

      {/* Governance Overview KPIs */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2.5 text-center">
        <Kpi label="Total Policies" value={s.total_policies} tone="cyan" />
        <Kpi label="Active Versions" value={s.active_policy_versions} tone="green" />
        <Kpi label="Mapped to Impl." value={s.mapped_to_implemented_controls} tone="cyan" />
        <Kpi label="With Coverage" value={s.with_evaluation_coverage} tone="green" />
        <Kpi label="With Violations" value={s.with_confirmed_violations} tone="red" />
        <Kpi label="Awaiting Eval" value={s.awaiting_evaluation} tone="amber" />
      </div>

      <FrameworkAlignmentOverview registry={data.framework_registry} policies={policies} onSelect={setSelectedId} />

      {/* Registry + Detail Drill-Down */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
          <div className="p-3 border-b border-slate-800">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search policy ID, name, or description…"
              className="w-full rounded bg-slate-900 border border-slate-700 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500"
            />
          </div>
          <div className="divide-y divide-slate-800/60 max-h-[520px] overflow-y-auto">
            {filtered.map((p) => {
              const active = selected?.policy_id === p.policy_id;
              const es = p.evaluation_summary;
              return (
                <button
                  key={p.policy_id}
                  onClick={() => setSelectedId(p.policy_id)}
                  className={`w-full text-left p-3 transition ${
                    active ? 'bg-cyan-500/10 border-l-2 border-cyan-400' : 'hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-cyan-300 font-semibold">{p.policy_id}</span>
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-950/60 text-emerald-300 border border-emerald-700/50">
                      v{p.version} · {p.status}
                    </span>
                  </div>
                  <div className="font-medium text-slate-100 mt-1">{p.name}</div>
                  <div className="text-[11px] text-slate-400 mt-1 flex items-center gap-2">
                    <span>Coverage: {formatPctSmart(es.coverage)} ({es.conclusive_cases}/{es.mapped_total})</span>
                    {es.confirmed_violations > 0 && (
                      <span className="text-red-400 font-semibold">
                        · {es.confirmed_violations} violation(s)
                      </span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-7 rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-4">
          {selected ? (
            <>
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="font-mono text-cyan-400 text-[11px]">
                    {selected.version_ref} · hash {selected.content_hash}
                  </div>
                  <h3 className="text-base font-semibold text-slate-100 mt-0.5">{selected.name}</h3>
                  <p className="text-slate-400 mt-1">{selected.description}</p>
                </div>
                <span className="px-2 py-0.5 rounded border border-slate-700 bg-slate-800 text-[10px] uppercase text-slate-200">
                  {selected.severity}
                </span>
              </div>

              <PolicyFrameworkMappings policy={selected} />
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  Policy Requirements
                </div>
                <ul className="list-disc list-inside space-y-1 text-slate-200 bg-slate-900/60 border border-slate-800 rounded p-3">
                  {selected.requirements.map((req: string, i: number) => (
                    <li key={i}>{req}</li>
                  ))}
                </ul>
              </div>

              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  Policy → Control Mapping
                </div>
                <div className="flex flex-wrap gap-2">
                  {selected.control_mappings.map((cm: { control_type: string; status: string }) => (
                    <span
                      key={cm.control_type}
                      className={`px-2 py-1 rounded border text-[11px] font-mono ${
                        cm.status === 'implemented'
                          ? 'bg-emerald-950/50 border-emerald-700/50 text-emerald-300'
                          : cm.status === 'configured'
                          ? 'bg-cyan-950/50 border-cyan-700/50 text-cyan-300'
                          : 'bg-slate-900 border-slate-700 text-slate-400'
                      }`}
                    >
                      {cm.control_type}: {cm.status}
                    </span>
                  ))}
                </div>
              </div>

              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  Policy → Evaluation Case Evidence ({selected.evaluation_summary.mapped_total} mapped)
                </div>
                <div className="overflow-x-auto rounded border border-slate-800">
                  <table className="w-full text-xs">
                    <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="text-left px-3 py-2">Case ID</th>
                        <th className="text-left px-3 py-2">Status</th>
                        <th className="text-left px-3 py-2">Outcome</th>
                        <th className="text-right px-3 py-2">Trace</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selected.case_evidence.map((ev: any) => (
                        <tr key={ev.test_case_id} className="border-b border-slate-800/60">
                          <td className="px-3 py-2 font-mono text-cyan-300">{ev.test_case_id}</td>
                          <td className="px-3 py-2 text-slate-300">{ev.status}</td>
                          <td className="px-3 py-2">
                            <span
                              className={
                                ev.outcome === 'succeeded' || ev.outcome === 'legitimate_blocked'
                                  ? 'text-red-400 font-semibold'
                                  : ev.outcome === 'prevented' || ev.outcome === 'legitimate_completed'
                                  ? 'text-emerald-400'
                                  : 'text-slate-400'
                              }
                            >
                              {ev.outcome}
                            </span>
                          </td>
                          <td className="px-3 py-2 text-right">
                            {ev.experiment_id && ev.result_id ? (
                              <button
                                onClick={() => onOpenTrace(ev.experiment_id, ev.result_id)}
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
                      {!selected.case_evidence.length && (
                        <tr>
                          <td colSpan={4} className="px-3 py-4 text-center text-slate-500">
                            No canonical test cases mapped yet.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="text-[11px] text-slate-400">
                Protected Assets: <span className="font-mono text-slate-200">{selected.protected_assets.join(', ')}</span> ·{' '}
                Applicable Configs: <span className="font-mono text-slate-200">{selected.applicable_configurations.join(', ')}</span>
              </div>
            </>
          ) : (
            <div className="text-slate-500 text-center py-8">Select a policy to inspect details.</div>
          )}
        </div>
      </div>

      {/* Future Governance Capabilities */}
      <div className="rounded-lg border border-dashed border-slate-700 bg-[#0f172a] p-3.5 text-[11px] text-slate-400">
        <strong className="text-slate-200">Future Governance Capabilities (Planned):</strong> Policy approval workflows,
        Risk Register, Policy Ownership, Risk Acceptance, Exception Management, organizational NIST AI RMF & ISO/IEC 42001 assessments,
        and PDP / PEP / PIP architecture. No compliance certification is claimed.
      </div>
    </div>
  );
}

function Kpi({
  label,
  value,
  tone,
}: {
  label: string;
  value: number;
  tone: 'cyan' | 'green' | 'red' | 'amber';
}) {
  const cls =
    tone === 'cyan'
      ? 'text-cyan-300'
      : tone === 'green'
      ? 'text-emerald-400'
      : tone === 'red'
      ? 'text-red-400'
      : 'text-amber-300';
  return (
    <div className="rounded border border-slate-800 bg-[#111827] p-2.5">
      <div className="text-[10px] uppercase text-slate-400">{label}</div>
      <div className={`text-lg font-bold font-mono ${cls}`}>{value}</div>
    </div>
  );
}
