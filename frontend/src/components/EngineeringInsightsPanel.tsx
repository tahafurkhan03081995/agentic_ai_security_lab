import { useState } from 'react';
import { ChevronDown, ChevronRight, GraduationCap, Lightbulb } from 'lucide-react';

export interface EngineeringObservation {
  id: string;
  category: string;
  severity: 'positive' | 'warning' | 'high' | 'info' | string;
  title: string;
  summary: string;
  evidence: string[];
  case_links: { case_id: string; experiment_id: string | null; result_id: string | null }[];
}

export interface InterviewCard {
  id: string;
  question: string;
  observed_behavior: string;
  metric_values: string;
  component: string;
  explanation: string;
  trade_off: string;
  production_consideration: string;
  evidence_link: { case_id: string; experiment_id: string | null; result_id: string | null } | null;
  keywords: string[];
}

export function EngineeringObservationsList({
  observations,
  onOpenTrace,
}: {
  observations: EngineeringObservation[];
  onOpenTrace: (experimentId: string, resultId: string) => void;
}) {
  if (!observations || observations.length === 0) {
    return (
      <div className="rounded border border-slate-800 bg-slate-900/40 p-4 text-center text-xs text-slate-500">
        No evidence-backed observations triggered for the selected filter slice.
      </div>
    );
  }
  return (
    <div className="space-y-2.5">
      {observations.map((obs) => {
        const tone =
          obs.severity === 'positive'
            ? 'border-emerald-700/50 bg-emerald-950/20'
            : obs.severity === 'high'
            ? 'border-red-700/50 bg-red-950/20'
            : obs.severity === 'warning'
            ? 'border-amber-700/50 bg-amber-950/20'
            : 'border-cyan-700/40 bg-cyan-950/15';
        const badgeTone =
          obs.severity === 'positive'
            ? 'bg-emerald-950/70 text-emerald-300 border-emerald-700/60'
            : obs.severity === 'high'
            ? 'bg-red-950/70 text-red-300 border-red-700/60'
            : obs.severity === 'warning'
            ? 'bg-amber-950/70 text-amber-300 border-amber-700/60'
            : 'bg-cyan-950/70 text-cyan-300 border-cyan-700/60';
        return (
          <div key={obs.id} className={`rounded-lg border p-3.5 space-y-1.5 ${tone}`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Lightbulb className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span className="text-xs font-semibold text-slate-100">{obs.title}</span>
              </div>
              <span className={`px-2 py-0.5 rounded border text-[10px] font-mono uppercase ${badgeTone}`}>
                {obs.category.replace(/_/g, ' ')}
              </span>
            </div>
            <p className="text-[11px] text-slate-300 leading-relaxed">{obs.summary}</p>
            <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
              {(obs.evidence ?? []).slice(0, 8).map((ev, idx) => (
                <span
                  key={idx}
                  className="px-1.5 py-0.5 rounded bg-slate-900/90 border border-slate-700 font-mono text-[10px] text-slate-300"
                >
                  {ev}
                </span>
              ))}
              {(obs.case_links ?? []).map(
                (lk) =>
                  lk.experiment_id &&
                  lk.result_id && (
                    <button
                      key={`${obs.id}-${lk.result_id}`}
                      type="button"
                      onClick={() => onOpenTrace(lk.experiment_id!, lk.result_id!)}
                      className="text-[10px] text-cyan-400 hover:underline font-mono px-1.5"
                    >
                      Trace {lk.case_id} →
                    </button>
                  ),
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function InterviewPrepAccordion({
  cards,
  onOpenTrace,
}: {
  cards: InterviewCard[];
  onOpenTrace: (experimentId: string, resultId: string) => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-lg border border-slate-800 bg-[#111827] overflow-hidden">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="w-full px-4 py-3 flex items-center justify-between text-left hover:bg-slate-800/40 transition"
      >
        <div className="flex items-center gap-2">
          {open ? (
            <ChevronDown className="w-4 h-4 text-cyan-400" />
          ) : (
            <ChevronRight className="w-4 h-4 text-cyan-400" />
          )}
          <GraduationCap className="w-4 h-4 text-emerald-400" />
          <span className="text-sm font-semibold text-slate-100">
            Interview Engineering Insights
          </span>
          <span className="text-[11px] text-slate-400">
            ({cards?.length ?? 0} evidence-backed card{cards?.length === 1 ? '' : 's'})
          </span>
        </div>
        <span className="text-[11px] text-cyan-400">
          {open ? 'Collapse' : 'Expand study cards'}
        </span>
      </button>
      {open && (
        <div className="border-t border-slate-800 p-4 space-y-3">
          {(!cards || cards.length === 0) ? (
            <div className="text-xs text-slate-500 text-center py-4">
              Select a slice with evaluated comparison or incident evidence to generate study cards.
            </div>
          ) : (
            cards.map((card) => (
              <div
                key={card.id}
                className="rounded-lg border border-slate-700/80 bg-slate-900/70 p-4 space-y-2 text-xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="font-semibold text-cyan-300 text-sm">{card.question}</div>
                  <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono text-[10px] text-slate-200">
                    {card.metric_values}
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
                  <div>
                    <div className="text-slate-400 uppercase text-[10px] mb-0.5">Observed Project Behavior</div>
                    <div className="text-slate-200">{card.observed_behavior}</div>
                  </div>
                  <div>
                    <div className="text-slate-400 uppercase text-[10px] mb-0.5">Component Responsible</div>
                    <div className="font-mono text-emerald-300">{card.component}</div>
                  </div>
                  <div>
                    <div className="text-slate-400 uppercase text-[10px] mb-0.5">Engineering Explanation</div>
                    <div className="text-slate-300">{card.explanation}</div>
                  </div>
                  <div>
                    <div className="text-slate-400 uppercase text-[10px] mb-0.5">Trade-Off</div>
                    <div className="text-amber-200">{card.trade_off}</div>
                  </div>
                  <div className="md:col-span-2">
                    <div className="text-slate-400 uppercase text-[10px] mb-0.5">Production Consideration</div>
                    <div className="text-slate-300">{card.production_consideration}</div>
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-800">
                  <div className="flex flex-wrap gap-1">
                    {card.keywords.map((kw) => (
                      <span
                        key={kw}
                        className="px-1.5 py-0.5 rounded bg-cyan-950/50 border border-cyan-800/50 text-[10px] text-cyan-200"
                      >
                        {kw}
                      </span>
                    ))}
                  </div>
                  {card.evidence_link?.experiment_id && card.evidence_link?.result_id && (
                    <button
                      type="button"
                      onClick={() =>
                        onOpenTrace(card.evidence_link!.experiment_id!, card.evidence_link!.result_id!)
                      }
                      className="text-[11px] text-cyan-400 hover:underline font-mono"
                    >
                      Open Trace ({card.evidence_link.case_id}) →
                    </button>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
