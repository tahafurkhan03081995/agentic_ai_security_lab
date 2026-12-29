import { useMemo } from 'react';
import {
  ReactFlow,
  Background,
  Controls,
  type Node,
  type Edge,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { TraceEvent } from './types';

const STATUS_STYLE: Record<string, string> = {
  completed: 'border-emerald-500/70 bg-emerald-950/40 text-emerald-100',
  blocked: 'border-red-500/70 bg-red-950/40 text-red-100',
  failed: 'border-red-500/70 bg-red-950/40 text-red-100',
  skipped: 'border-slate-600 bg-slate-900/60 text-slate-400',
  running: 'border-cyan-400 bg-cyan-950/40 text-cyan-100',
  pending: 'border-amber-500/60 bg-amber-950/30 text-amber-100',
};

export function TraceFlow({ events }: { events: TraceEvent[] }) {
  const { nodes, edges } = useMemo(() => {
    const ns: Node[] = events.map((ev, idx) => ({
      id: ev.node_id,
      position: { x: idx * 230, y: 40 },
      data: {
        label: (
          <div className="w-48 text-left">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-xs truncate">{ev.component_name}</span>
              <span className="text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded bg-slate-900/80 border border-slate-700">
                {ev.status}
              </span>
            </div>
            <div className="text-[11px] text-slate-300 mt-1">{ev.duration_ms.toFixed(1)} ms</div>
            <div className="text-[10px] text-slate-400 mt-1 line-clamp-2">{ev.explanation}</div>
          </div>
        ),
      },
      className: `rounded-lg border px-3 py-2 shadow-lg ${STATUS_STYLE[ev.status] ?? STATUS_STYLE.pending}`,
    }));
    const es: Edge[] = events.slice(0, -1).map((ev, idx) => ({
      id: `e-${ev.node_id}-${events[idx + 1].node_id}`,
      source: ev.node_id,
      target: events[idx + 1].node_id,
      animated: false,
      style: { stroke: '#22d3ee', strokeWidth: 2 },
    }));
    return { nodes: ns, edges: es };
  }, [events]);

  if (!events.length) {
    return (
      <div className="h-56 flex items-center justify-center rounded-lg border border-slate-800 bg-slate-950/40 text-slate-400 text-sm">
        No execution trace events recorded yet. Run a test in the Playground to inspect its flow.
      </div>
    );
  }

  return (
    <div className="h-64 w-full rounded-lg border border-slate-800 bg-[#070b14]">
      <ReactFlow nodes={nodes} edges={edges} fitView proOptions={{ hideAttribution: true }}>
        <Background color="#1e293b" gap={20} />
        <Controls className="bg-slate-900 border-slate-700 text-slate-200" />
      </ReactFlow>
    </div>
  );
}
