import { useEffect, useState } from 'react';

export function FrameworkAlignmentOverview({ registry, policies, onSelect }: {
  registry: any; policies: any[]; onSelect: (id: string) => void;
}) {
  const [history, setHistory] = useState<any>(null);
  const [error, setError] = useState('');
  useEffect(() => { setHistory(null); }, [registry?.registry_version]);
  if (!registry) return null;
  const shown = history ?? registry;
  const groups = ['GOVERN', 'MAP', 'MEASURE', 'MANAGE'];
  const evidence = (mapping: any) => {
    const policy = policies.find(p => p.policy_id === mapping.policy_id &&
      p.version === mapping.policy_version && p.content_hash === mapping.content_hash);
    if (!policy) return 'Evidence unavailable for this historical policy identity';
    return `${policy?.evaluation_summary?.conclusive_cases ?? 0} conclusive selected-context cases`;
  };
  const selectVersion = async (version: string) => {
    setError('');
    try {
      const res = await fetch(`/api/governance/framework-alignments?registry_version=${encodeURIComponent(version)}`);
      if (!res.ok) throw new Error();
      setHistory(await res.json());
    } catch { setError('Unable to load persisted governance revision.'); }
  };
  return <section className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-4">
    <div className="flex flex-wrap justify-between gap-2">
      <h3 className="font-semibold text-slate-100">Framework overview and retrospective alignment</h3>
      <label>Persisted registry revision{' '}
        <select aria-label="Governance registry revision" value={shown.registry_version}
          onChange={e => selectVersion(e.target.value)} className="bg-slate-900 border border-slate-700 rounded p-1">
          {registry.available_versions.map((v: string) => <option key={v}>{v}</option>)}
        </select>
      </label>
    </div>
    {error && <p role="alert" className="text-red-300">{error}</p>}
    <p className="text-amber-200">{shown.note}</p>
    <p className="text-slate-400">Human mapping review: pending. GOVERN applies across the other functions.
      Mapping counts are not compliance percentages. Evidence below uses the current dataset and configuration;
      it is separate from the immutable mapping revision.</p>
    <div className="grid md:grid-cols-2 gap-3">
      {shown.frameworks.map((f: any) => <div key={f.framework_id} className="rounded border border-slate-700 p-3">
        <a href={f.official_source_url} target="_blank" rel="noreferrer" className="text-cyan-300 hover:underline">
          {f.framework_name} {f.framework_version}</a>
        <p>{f.framework_purpose}</p>
        <p className="text-amber-200">{f.reference_verification_status.replaceAll('_', ' ')} ({f.reference_verification_date})</p>
      </div>)}
      {Object.entries(registry.security_references ?? {}).filter(([k]) => ['owasp', 'mitre_atlas'].includes(k))
        .map(([key, value]: [string, any]) => <div key={key} className="rounded border border-slate-700 p-3">
          <strong>{key === 'owasp' ? 'OWASP application security risks' : 'MITRE ATLAS adversarial techniques'}</strong>
          <p>Existing reference version: {value.edition ?? value.content_version}</p>
          {Object.entries(value.references).map(([id, reference]: [string, any]) =>
            <a className="block text-cyan-300 hover:underline" key={id} href={reference.url} target="_blank" rel="noreferrer">
              {id}: {reference.name}</a>)}
        </div>)}
    </div>
    <h4 className="font-semibold text-slate-100">NIST AI RMF applicable policy contributions</h4>
    <div className="grid md:grid-cols-2 gap-3">{groups.map(group => {
      const mappings = shown.alignments.filter((m: any) => m.framework_id === 'NIST-AI-RMF' && m.function_or_area === group);
      return <div key={group} className="rounded border border-slate-700 p-3 space-y-1">
        <strong className="text-cyan-300">{group} ({mappings.length} mappings)</strong>
        {mappings.map((m: any) => <div key={m.alignment_id}>
          <button onClick={() => onSelect(m.policy_id)} className="text-cyan-300 hover:underline">{m.policy_id}</button>
          <span> — {m.reference_identifier}; {evidence(m)}</span>
        </div>)}
      </div>;
    })}</div>
    <details className="rounded border border-slate-700 p-3">
      <summary className="cursor-pointer text-slate-100">ISO/IEC 42001 conceptual management system areas</summary>
      <p className="text-amber-200 mt-2">Detailed clause and Annex A references pending licensed verification.</p>
      {shown.alignments.filter((m: any) => m.framework_id === 'ISO-IEC-42001').map((m: any) =>
        <div key={m.alignment_id} className="mt-2">
          <button onClick={() => onSelect(m.policy_id)} className="text-cyan-300 hover:underline">{m.policy_id}</button>
          <span> — {m.function_or_area}: conceptual alignment</span>
          <p className="text-slate-400">{m.known_gaps.join(' ')}</p>
        </div>)}
    </details>
  </section>;
}

export function PolicyFrameworkMappings({ policy }: { policy: any }) {
  const mappings = policy.framework_alignments ?? [];
  return <section className="space-y-2">
    <h4 className="text-slate-100 font-semibold">Framework → risk → policy → control → test → evidence → review</h4>
    {mappings.length === 0 && <p className="text-amber-200">No persisted mapping for this exact policy identity.</p>}
    {mappings.map((m: any) => <details key={m.alignment_id} className="rounded border border-slate-700 p-3">
      <summary className="cursor-pointer text-cyan-300">{m.framework_id}: {m.reference_key} — {m.alignment_status.replaceAll('_', ' ')}</summary>
      <div className="mt-2 space-y-2">
        <p>{m.rationale}</p><p className="text-slate-400">Scope: {m.alignment_scope}</p>
        <p>Risk: {m.risk_description} (retrospective description; approved risk ID unavailable)</p>
        <p className="font-mono">Policy: {m.policy_id}@{m.policy_version} / {m.content_hash}</p>
        <p>Supporting controls: {m.supporting_control_ids.join(', ')}. Implementation states shown below.</p>
        <p>Test references: {m.supporting_test_ids.join(', ') || 'Unavailable'}.</p>
        <p className="text-amber-200">Reference status: {m.reference_verification_status.replaceAll('_', ' ')}.
          Governance review: {m.review_status.replaceAll('_', ' ')}.</p>
        <p>Evaluation: {policy.evaluation_summary.conclusive_cases > 0
          ? 'Control evaluated in selected context; inspect outcomes and trace links below.'
          : 'Evidence unavailable for selected context; no successful compliance inferred.'}</p>
        <p className="text-amber-200">Governance gaps: {m.known_gaps.join(' ')}</p>
      </div>
    </details>)}
  </section>;
}
