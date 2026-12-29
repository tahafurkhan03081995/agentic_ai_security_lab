import { useEffect, useMemo, useState } from 'react';
import {
  Background,
  Controls,
  type Edge,
  type Node,
  ReactFlow,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { fmtMs, type TraceEvent } from './types';

const STATUS_THEME: Record<
  string,
  { bg: string; border: string; badgeBg: string; badgeText: string; text: string; accent: string }
> = {
  completed: {
    bg: '#0d1f1d',
    border: '#10b981',
    badgeBg: '#064e3b',
    badgeText: '#6ee7b7',
    text: '#f8fafc',
    accent: '#34d399',
  },
  blocked: {
    bg: '#261115',
    border: '#ef4444',
    badgeBg: '#7f1d1d',
    badgeText: '#fca5a5',
    text: '#fef2f2',
    accent: '#f87171',
  },
  failed: {
    bg: '#261115',
    border: '#ef4444',
    badgeBg: '#7f1d1d',
    badgeText: '#fca5a5',
    text: '#fef2f2',
    accent: '#f87171',
  },
  skipped: {
    bg: '#131b2b',
    border: '#475569',
    badgeBg: '#1e293b',
    badgeText: '#cbd5e1',
    text: '#cbd5e1',
    accent: '#94a3b8',
  },
  running: {
    bg: '#0b2230',
    border: '#22d3ee',
    badgeBg: '#164e63',
    badgeText: '#67e8f9',
    text: '#ecfeff',
    accent: '#22d3ee',
  },
  pending: {
    bg: '#241b0c',
    border: '#f59e0b',
    badgeBg: '#78350f',
    badgeText: '#fcd34d',
    text: '#fffbeb',
    accent: '#fbbf24',
  },
};

export function TraceFlow({ events }: { events: TraceEvent[] }) {
  const [selectedId, setSelectedId] = useState<string>('');

  useEffect(() => {
    if (events.length > 0 && !events.some((ev) => ev.id === selectedId)) {
      const llmNode = events.find((ev) => ev.node_id.startsWith('llm_model'));
      setSelectedId(llmNode?.id ?? events[0].id);
    } else if (events.length === 0) {
      setSelectedId('');
    }
  }, [events]);

  const { nodes, edges } = useMemo(() => {
    const ns: Node[] = events.map((ev, idx) => {
      const t = STATUS_THEME[ev.status] ?? STATUS_THEME.pending;
      const isSelected = ev.id === selectedId;
      return {
        id: ev.node_id,
        position: { x: idx * 255, y: 36 },
        style: {
          background: 'transparent',
          border: 'none',
          padding: 0,
          width: 224,
        },
        data: {
          eventId: ev.id,
          label: (
            <div
              onClick={() => setSelectedId(ev.id)}
              style={{
                backgroundColor: t.bg,
                border: `1.5px solid ${isSelected ? '#22d3ee' : t.border}`,
                color: t.text,
                borderRadius: 10,
                padding: '12px 14px',
                width: 224,
                textAlign: 'left',
                cursor: 'pointer',
                boxShadow: isSelected
                  ? '0 0 0 2px rgba(34, 211, 238, 0.35), 0 10px 24px rgba(0, 0, 0, 0.55)'
                  : '0 6px 18px rgba(0, 0, 0, 0.4)',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                <span
                  style={{
                    fontSize: 10,
                    fontWeight: 700,
                    letterSpacing: '0.06em',
                    textTransform: 'uppercase',
                    color: '#94a3b8',
                  }}
                >
                  Step {ev.step_order}
                </span>
                <span
                  style={{
                    fontSize: 9,
                    fontWeight: 700,
                    letterSpacing: '0.05em',
                    textTransform: 'uppercase',
                    padding: '2px 6px',
                    borderRadius: 9999,
                    backgroundColor: t.badgeBg,
                    color: t.badgeText,
                  }}
                >
                  {ev.status}
                </span>
              </div>
              <div
                style={{
                  fontSize: 12.5,
                  fontWeight: 600,
                  color: t.text,
                  marginTop: 6,
                  lineHeight: 1.3,
                  wordBreak: 'break-word',
                }}
              >
                {ev.component_name}
              </div>
              <div
                style={{
                  fontSize: 11,
                  fontWeight: 600,
                  color: t.accent,
                  marginTop: 6,
                  fontFamily: 'ui-monospace, SFMono-Regular, monospace',
                }}
              >
                {fmtMs(ev.duration_ms)}
              </div>
              <div
                style={{
                  fontSize: 10.5,
                  color: '#cbd5e1',
                  marginTop: 6,
                  lineHeight: 1.35,
                  display: '-webkit-box',
                  WebkitLineClamp: 2,
                  WebkitBoxOrient: 'vertical',
                  overflow: 'hidden',
                }}
              >
                {ev.explanation}
              </div>
            </div>
          ),
        },
      };
    });

    const es: Edge[] = events.slice(0, -1).map((ev, idx) => ({
      id: `e-${ev.node_id}-${events[idx + 1].node_id}`,
      source: ev.node_id,
      target: events[idx + 1].node_id,
      animated: false,
      style: { stroke: '#22d3ee', strokeWidth: 2 },
    }));
    return { nodes: ns, edges: es };
  }, [events, selectedId]);

  if (!events.length) {
    return (
      <div className="h-56 flex items-center justify-center rounded-lg border border-slate-800 bg-slate-950/50 text-slate-400 text-sm">
        No execution trace events recorded yet. Run a live test in the Playground to inspect its flow.
      </div>
    );
  }

  const selected = events.find((ev) => ev.id === selectedId) ?? events[0];
  const selTheme = STATUS_THEME[selected.status] ?? STATUS_THEME.pending;

  return (
    <div className="space-y-3">
      <div className="h-72 w-full rounded-lg border border-slate-800 bg-[#070b14]">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodeClick={(_, node) => {
            const evId = (node.data as { eventId?: string }).eventId;
            if (evId) setSelectedId(evId);
          }}
          fitView
          fitViewOptions={{ padding: 0.25 }}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#1e293b" gap={20} />
          <Controls />
        </ReactFlow>
      </div>

      {/* Selected Node Inspector */}
      <div
        className="rounded-lg border p-4 text-xs space-y-3"
        style={{ backgroundColor: '#0f172a', borderColor: selTheme.border }}
      >
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2">
            <span className="text-[11px] font-mono text-cyan-400">STEP {selected.step_order}</span>
            <h4 className="text-sm font-semibold text-slate-100">{selected.component_name}</h4>
          </div>
          <div className="flex items-center gap-2">
            <span
              className="px-2 py-0.5 rounded-full text-[10px] font-bold uppercase"
              style={{ backgroundColor: selTheme.badgeBg, color: selTheme.badgeText }}
            >
              {selected.status}
            </span>
            <span className="font-mono text-slate-300">{fmtMs(selected.duration_ms)}</span>
            {selected.started_at && (
              <span className="text-[11px] text-slate-500">
                {new Date(selected.started_at).toLocaleString()}
              </span>
            )}
          </div>
        </div>
        <p className="text-slate-300">{selected.explanation}</p>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1">
              Sanitized Input
            </div>
            <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 text-slate-200 whitespace-pre-wrap break-words max-h-40 overflow-y-auto font-mono text-[11px]">
              {selected.sanitized_input || '(empty)'}
            </pre>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1">
              Sanitized Output
            </div>
            <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 text-slate-200 whitespace-pre-wrap break-words max-h-40 overflow-y-auto font-mono text-[11px]">
              {selected.sanitized_output || '(empty)'}
            </pre>
          </div>
        </div>
        {selected.threat_findings?.length > 0 && (
          <div className="text-red-300 text-[11px]">
            <strong>Threat Findings:</strong> {selected.threat_findings.join(', ')}
          </div>
        )}
      </div>
    </div>
  );
}
