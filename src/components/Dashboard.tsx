import React, { useRef, useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { type AnalysisState, type ImportEntry, type PeSection, type StringHit, type DisasmLine, type ThreatIntelResult } from '../hooks/useAnalysis';
import {
  Terminal, AlertTriangle, Activity,
  ShieldCheck, Wifi, Layers, Code2,
  FileSearch, Globe,
  ExternalLink, BarChart3, Tag, Network,
} from 'lucide-react';
import GraphView from './GraphView';

/* ─── Animation presets ───────────────────────────────── */
const SPRING = { type: 'spring' as const, stiffness: 260, damping: 24 };

const fadeUp = {
  hidden: { opacity: 0, y: 10 },
  visible: (i: number) => ({
    opacity: 1, y: 0,
    transition: { ...SPRING, delay: i * 0.06 },
  }),
};

const panelFade = {
  hidden: { opacity: 0, y: 14 },
  visible: { opacity: 1, y: 0, transition: SPRING },
};

/* ─── Dashboard Inner Tabs ────────────────────────────── */
type InnerTab = 'Overview' | 'Imports' | 'Sections' | 'Strings' | 'Disasm' | 'Threat Intel' | 'Graph';
const INNER_TABS: { id: InnerTab; icon: React.ReactNode; badge?: (s: AnalysisState) => number; accent?: string }[] = [
  { id: 'Overview',    icon: <BarChart3 strokeWidth={1.5} />,   badge: s => s.findings.length },
  { id: 'Imports',     icon: <Layers strokeWidth={1.5} />,      badge: s => s.imports.length },
  { id: 'Sections',    icon: <FileSearch strokeWidth={1.5} />,  badge: s => s.sections.filter(x => x.flagged).length },
  { id: 'Strings',     icon: <Code2 strokeWidth={1.5} />,       badge: s => s.strings.filter(x => x.flagged).length },
  { id: 'Disasm',      icon: <Terminal strokeWidth={1.5} /> },
  { id: 'Threat Intel',icon: <Globe strokeWidth={1.5} />,       badge: s => s.threatIntel.length },
  { id: 'Graph',       icon: <Network strokeWidth={1.5} />,     badge: (s: AnalysisState) => s.disasm.length + s.imports.length, accent: '#a855f7' },
];

/* ─── Risk color helper ───────────────────────────────── */
const riskColor = (score: number) => {
  if (score >= 9) return 'var(--danger)';
  if (score >= 7) return '#e8913a';
  if (score >= 4) return 'var(--warn)';
  if (score >= 2) return 'var(--accent)';
  return 'var(--text-3)';
};

const sevColor = (sev: string) => {
  switch (sev.toLowerCase()) {
    case 'critical': return 'var(--danger)';
    case 'high':     return '#e8913a';
    case 'medium':   return 'var(--warn)';
    case 'low':      return 'var(--accent)';
    default:         return 'var(--text-3)';
  }
};

/* ─── Dashboard ───────────────────────────────────────── */
export default function Dashboard({ state }: { state: AnalysisState }) {
  const logEndRef = useRef<HTMLDivElement>(null);
  const [innerTab, setInnerTab] = useState<InnerTab>('Overview');

  useEffect(() => {
    if (innerTab === 'Overview') {
      logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [state.logs.length, innerTab]);

  const isLive = !!state.status && state.status !== 'Done' && state.status !== 'Error';

  return (
    <div className="h-full flex flex-col p-5 gap-4 overflow-hidden">

      {/* ── Stat strip ── */}
      <div className="grid grid-cols-4 gap-3 shrink-0" style={{ gridTemplateColumns: '2fr 1fr 1fr 1fr' }}>
        <StatCard
          idx={0} label="System Status"
          value={state.status ?? 'Standby'}
          accent={
            state.status === 'Done'  ? 'var(--ok)'     :
            state.status === 'Error' ? 'var(--danger)'  :
            state.status             ? 'var(--accent)'  :
                                        'var(--text-3)'
          }
          live={isLive} wide
        />
        <StatCard idx={1} label="Findings"   value={state.findings.length}      accent="var(--danger)" icon={<AlertTriangle strokeWidth={1.5} />} />
        <StatCard idx={2} label="Imports"    value={state.imports.length}       accent="var(--accent)" icon={<Layers strokeWidth={1.5} />} />
        <StatCard idx={3} label="Net Events" value={state.networkEvents.length} accent="var(--warn)"   icon={<Wifi strokeWidth={1.5} />} />
      </div>

      {/* ── Inner tab bar ── */}
      <div className="flex items-center gap-1 shrink-0 p-1 rounded-xl" style={{ backgroundColor: 'var(--surface)', border: '1px solid var(--border)' }}>
        {INNER_TABS.map(({ id, icon, badge, accent }) => {
          const count = badge ? badge(state) : undefined;
          const active = innerTab === id;
          const tabAccent = accent ?? 'var(--accent)';
          const tabAccentDim = accent ? `${accent}33` : 'rgba(45,165,212,0.22)';
          const tabAccentBg = accent ? `${accent}1a` : 'var(--accent-dim)';
          return (
            <button
              key={id}
              onClick={() => setInnerTab(id)}
              className="relative flex items-center gap-2 px-4 py-1.5 rounded-lg text-[11px] font-semibold tracking-wider transition-colors"
            >
              {active && (
                <motion.div
                  layoutId="innerTabPill"
                  className="absolute inset-0 rounded-lg"
                  style={{ backgroundColor: tabAccentBg, border: `1px solid ${tabAccentDim}` }}
                  transition={{ type: 'spring', stiffness: 400, damping: 32 }}
                />
              )}
              <span className="relative z-10 w-4 h-4" style={{ color: active ? tabAccent : 'var(--text-3)' }}>{icon}</span>
              <span className="relative z-10" style={{ color: active ? 'var(--text-1)' : 'var(--text-3)' }}>{id}</span>
              {count !== undefined && count > 0 && (
                <span
                  className="relative z-10 text-[9px] font-bold px-1.5 py-0.5 rounded-full"
                  style={{
                    backgroundColor: id === 'Threat Intel' ? 'rgba(212,71,92,0.15)' : id === 'Graph' ? 'rgba(168,85,247,0.15)' : 'rgba(45,165,212,0.12)',
                    color: id === 'Threat Intel' ? 'var(--danger)' : id === 'Graph' ? '#a855f7' : 'var(--accent)',
                    border: `1px solid ${id === 'Threat Intel' ? 'rgba(212,71,92,0.25)' : id === 'Graph' ? 'rgba(168,85,247,0.25)' : 'rgba(45,165,212,0.22)'}`,
                  }}
                >
                  {count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* ── Tab content ── */}
      <div className="flex-1 overflow-hidden">
        <AnimatePresence mode="wait">
          {innerTab === 'Overview' && (
            <motion.div
              key="overview"
              className="h-full grid gap-4 overflow-hidden"
              style={{ gridTemplateColumns: '5fr 7fr' }}
              initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
              transition={{ duration: 0.18 }}
            >
              {/* Log stream */}
              <motion.div className="glass-panel flex flex-col overflow-hidden" variants={panelFade} initial="hidden" animate="visible">
                <PanelHead icon={<Terminal strokeWidth={1.5} />} label="Execution Stream" live={isLive} />
                <div className="flex-1 overflow-y-auto p-4 space-y-1 font-mono text-[12px]">
                  {state.logs.length === 0 ? (
                    <EmptyState icon={<Terminal className="w-7 h-7" style={{ color: 'var(--text-3)' }} strokeWidth={1} />} title="Awaiting telemetry" sub="Execution stream will appear here once analysis starts." cursor />
                  ) : (
                    state.logs.map((log, i) => (
                      <motion.div
                        key={i}
                        initial={{ opacity: 0, x: -5 }}
                        animate={{ opacity: 1, x: 0 }}
                        transition={{ duration: 0.15 }}
                        className="flex gap-3 px-2 py-1 rounded transition-colors"
                        onMouseEnter={e => (e.currentTarget.style.backgroundColor = 'rgba(255,255,255,0.03)')}
                        onMouseLeave={e => (e.currentTarget.style.backgroundColor = 'transparent')}
                      >
                        <span className="w-[72px] shrink-0 tabular-nums" style={{ color: 'var(--text-3)' }}>{formatTs(log.ts)}</span>
                        <span className="break-all" style={{
                          color: log.level === 'warn'   ? 'var(--warn)'   :
                                 log.level === 'danger' ? 'var(--danger)' :
                                 log.level === 'ok'     ? 'var(--ok)'     :
                                                           'var(--text-2)',
                        }}>
                          {log.msg}
                        </span>
                      </motion.div>
                    ))
                  )}
                  <div ref={logEndRef} />
                </div>
              </motion.div>

              {/* Right: Findings + Syscalls */}
              <div className="flex flex-col gap-4 overflow-hidden">
                <motion.div className="glass-panel flex flex-col overflow-hidden flex-1" variants={panelFade} initial="hidden" animate="visible" transition={{ delay: 0.06 }}>
                  <PanelHead icon={<AlertTriangle strokeWidth={1.5} />} label="Heuristic Anomalies" accent="var(--danger)" />
                  <div className="flex-1 overflow-y-auto p-4 space-y-3">
                    {state.findings.length === 0 ? (
                      <EmptyState icon={<ShieldCheck className="w-8 h-8" style={{ color: 'var(--ok)' }} strokeWidth={1} />} title="No anomalies detected" sub="Heuristic findings will surface here if suspicious behavior is identified." />
                    ) : (
                      <AnimatePresence>
                        {state.findings.map((f, i) => (
                          <motion.div
                            key={f.id}
                            initial={{ opacity: 0, x: 8 }} animate={{ opacity: 1, x: 0 }}
                            transition={{ delay: i * 0.04 }}
                            className="relative rounded-xl p-4 overflow-hidden"
                            style={{ border: `1px solid ${sevColor(f.sev)}33`, backgroundColor: `${sevColor(f.sev)}08` }}
                          >
                            <div className="absolute left-0 top-0 bottom-0 w-[3px] rounded-l-xl" style={{ backgroundColor: sevColor(f.sev) }} />
                            <div className="flex items-start justify-between gap-3 mb-2 pl-3">
                              <h4 className="text-sm font-bold leading-snug" style={{ color: sevColor(f.sev) }}>{f.title}</h4>
                              <span className="shrink-0 text-[10px] font-mono font-semibold px-2 py-0.5 rounded uppercase tracking-wider"
                                style={{ color: sevColor(f.sev), backgroundColor: `${sevColor(f.sev)}12`, border: `1px solid ${sevColor(f.sev)}33` }}>
                                {f.sev}
                              </span>
                            </div>
                            <p className="text-[12px] pl-3 leading-relaxed" style={{ color: 'var(--text-3)' }}>{f.detail}</p>
                          </motion.div>
                        ))}
                      </AnimatePresence>
                    )}
                  </div>
                </motion.div>

                {/* Entropy chart */}
                {state.entropy.length > 0 && (
                  <motion.div className="glass-panel p-4 shrink-0" style={{ height: '100px' }} variants={panelFade} initial="hidden" animate="visible" transition={{ delay: 0.1 }}>
                    <p className="text-[10px] font-mono uppercase tracking-widest mb-2" style={{ color: 'var(--text-3)' }}>Entropy Map</p>
                    <div className="flex items-end gap-[2px] h-[52px]">
                      {state.entropy.map((val, i) => (
                        <div key={i} className="flex-1 rounded-sm transition-all"
                          style={{
                            height: `${(val / 8) * 100}%`,
                            backgroundColor: val > 7.2 ? 'var(--danger)' : val > 6 ? 'var(--warn)' : 'var(--accent)',
                            opacity: 0.6 + (val / 8) * 0.4,
                          }}
                          title={`Block ${i}: ${val.toFixed(3)}`}
                        />
                      ))}
                    </div>
                  </motion.div>
                )}

                {/* Syscall table */}
                <motion.div className="glass-panel flex flex-col overflow-hidden" style={{ height: '200px' }} variants={panelFade} initial="hidden" animate="visible" transition={{ delay: 0.12 }}>
                  <PanelHead icon={<Activity strokeWidth={1.5} />} label="Live API Monitor" accent="var(--ok)" />
                  <div className="flex-1 overflow-auto">
                    <table className="w-full text-left border-collapse text-[12px] font-mono whitespace-nowrap">
                      <thead className="sticky top-0 z-10" style={{ backgroundColor: 'rgba(6, 10, 18, 0.85)' }}>
                        <tr>
                          {['Syscall', 'Parameters', 'Return'].map(h => (
                            <th key={h} className="px-4 py-2.5 text-[10px] uppercase tracking-widest font-semibold"
                              style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>{h}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {state.syscalls.length === 0 ? (
                          <tr><td colSpan={3} className="px-4 py-6 text-center text-xs" style={{ color: 'var(--text-3)' }}>No system calls captured yet.</td></tr>
                        ) : (
                          state.syscalls.map((s, i) => (
                            <tr key={i} className="transition-colors" style={{ borderBottom: '1px solid var(--border)' }}
                              onMouseEnter={e => (e.currentTarget.style.backgroundColor = 'rgba(255,255,255,0.02)')}
                              onMouseLeave={e => (e.currentTarget.style.backgroundColor = 'transparent')}>
                              <td className="px-4 py-2.5 font-semibold" style={{ color: s.flagged ? 'var(--danger)' : 'var(--accent)' }}>{s.name}</td>
                              <td className="px-4 py-2.5 truncate max-w-[200px]" style={{ color: 'var(--text-3)' }} title={s.args}>{s.args}</td>
                              <td className="px-4 py-2.5">
                                <span className="px-2 py-0.5 text-[10px] rounded"
                                  style={{ color: 'var(--ok)', backgroundColor: 'rgba(46,196,134,0.08)', border: '1px solid rgba(46,196,134,0.18)' }}>
                                  {s.ret}
                                </span>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </motion.div>
              </div>
            </motion.div>
          )}

          {innerTab === 'Imports' && (
            <motion.div key="imports" className="h-full glass-panel flex flex-col overflow-hidden"
              initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
              <PanelHead icon={<Layers strokeWidth={1.5} />} label={`Import Table — ${state.imports.length} entries`} />
              {state.imports.length === 0 ? (
                <EmptyState icon={<Layers className="w-8 h-8" style={{ color: 'var(--text-3)' }} strokeWidth={1} />} title="No imports found" sub="Import table will appear after static analysis." />
              ) : (
                <ImportTable imports={state.imports} />
              )}
            </motion.div>
          )}

          {innerTab === 'Sections' && (
            <motion.div key="sections" className="h-full glass-panel flex flex-col overflow-hidden"
              initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
              <PanelHead icon={<FileSearch strokeWidth={1.5} />} label={`PE Sections — ${state.sections.length} sections`} />
              {state.sections.length === 0 ? (
                <EmptyState icon={<FileSearch className="w-8 h-8" style={{ color: 'var(--text-3)' }} strokeWidth={1} />} title="No sections found" sub="Section table will appear after static analysis." />
              ) : (
                <SectionTable sections={state.sections} />
              )}
            </motion.div>
          )}

          {innerTab === 'Strings' && (
            <motion.div key="strings" className="h-full glass-panel flex flex-col overflow-hidden"
              initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
              <PanelHead icon={<Code2 strokeWidth={1.5} />} label={`Strings — ${state.strings.length} extracted, ${state.strings.filter(s => s.flagged).length} flagged`} />
              {state.strings.length === 0 ? (
                <EmptyState icon={<Code2 className="w-8 h-8" style={{ color: 'var(--text-3)' }} strokeWidth={1} />} title="No strings extracted" sub="ASCII and wide strings will appear after static analysis." />
              ) : (
                <StringsTable strings={state.strings} />
              )}
            </motion.div>
          )}

          {innerTab === 'Disasm' && (
            <motion.div key="disasm" className="h-full glass-panel flex flex-col overflow-hidden"
              initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
              <PanelHead icon={<Terminal strokeWidth={1.5} />} label=".text Disassembly (entry point)" />
              {state.disasm.length === 0 ? (
                <EmptyState icon={<Terminal className="w-8 h-8" style={{ color: 'var(--text-3)' }} strokeWidth={1} />} title="No disassembly available" sub="Disassembly of .text section will appear after PE analysis." cursor />
              ) : (
                <DisasmView lines={state.disasm} />
              )}
            </motion.div>
          )}

          {innerTab === 'Threat Intel' && (
            <motion.div key="threat" className="h-full overflow-y-auto p-6 space-y-4"
              initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
              {state.threatIntel.length === 0 ? (
                <div className="h-full flex items-center justify-center">
                  <EmptyState icon={<Globe className="w-8 h-8" style={{ color: 'var(--text-3)' }} strokeWidth={1} />} title="Querying threat databases..." sub="VirusTotal and MalwareBazaar results will appear shortly." />
                </div>
              ) : (
                state.threatIntel.map((ti, i) => <ThreatIntelCard key={i} result={ti} />)
              )}
            </motion.div>
          )}

          {innerTab === 'Graph' && (
            <motion.div key="graph" className="h-full p-1"
              initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
              <GraphView state={state} />
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </div>
  );
}

/* ─── Import Table ────────────────────────────────────── */
function ImportTable({ imports }: { imports: ImportEntry[] }) {
  const [filter, setFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('all');

  const filtered = imports.filter(imp => {
    const matchText = filter === '' ||
      imp.function.toLowerCase().includes(filter.toLowerCase()) ||
      imp.dll.toLowerCase().includes(filter.toLowerCase());
    const matchRisk = riskFilter === 'all' || imp.risk_category === riskFilter;
    return matchText && matchRisk;
  });

  const categories = ['all', ...Array.from(new Set(imports.map(i => i.risk_category))).sort()];

  return (
    <div className="flex flex-col flex-1 overflow-hidden">
      {/* Filters */}
      <div className="px-4 py-3 flex items-center gap-3 shrink-0" style={{ borderBottom: '1px solid var(--border)' }}>
        <input
          value={filter}
          onChange={e => setFilter(e.target.value)}
          placeholder="Search function or DLL..."
          className="flex-1 bg-transparent font-mono text-[12px] focus:outline-none px-3 py-1.5 rounded-lg"
          style={{ border: '1px solid var(--border)', color: 'var(--text-1)' }}
        />
        <select
          value={riskFilter}
          onChange={e => setRiskFilter(e.target.value)}
          className="bg-transparent font-mono text-[12px] focus:outline-none px-3 py-1.5 rounded-lg"
          style={{ border: '1px solid var(--border)', color: 'var(--text-2)', backgroundColor: 'var(--surface)' }}
        >
          {categories.map(c => <option key={c} value={c}>{c === 'all' ? 'All Categories' : c.replace(/_/g, ' ')}</option>)}
        </select>
        <span className="text-[11px] font-mono shrink-0" style={{ color: 'var(--text-3)' }}>{filtered.length}/{imports.length}</span>
      </div>
      <div className="flex-1 overflow-auto">
        <table className="w-full text-left border-collapse text-[12px] font-mono">
          <thead className="sticky top-0 z-10" style={{ backgroundColor: 'rgba(6, 10, 18, 0.92)' }}>
            <tr>
              {['DLL', 'Function', 'Category', 'Risk'].map(h => (
                <th key={h} className="px-4 py-2.5 text-[10px] uppercase tracking-widest font-semibold"
                  style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.map((imp, i) => (
              <tr key={i} className="transition-colors" style={{ borderBottom: '1px solid rgba(80,100,140,0.08)' }}
                onMouseEnter={e => (e.currentTarget.style.backgroundColor = 'rgba(255,255,255,0.02)')}
                onMouseLeave={e => (e.currentTarget.style.backgroundColor = 'transparent')}>
                <td className="px-4 py-2 max-w-[140px] truncate" style={{ color: 'var(--text-3)' }} title={imp.dll}>{imp.dll}</td>
                <td className="px-4 py-2 font-semibold" style={{ color: imp.risk_score >= 7 ? 'var(--danger)' : imp.risk_score >= 4 ? 'var(--warn)' : 'var(--text-2)' }}>
                  {imp.function}
                </td>
                <td className="px-4 py-2">
                  <span className="text-[10px] px-2 py-0.5 rounded" style={{
                    backgroundColor: 'rgba(45,165,212,0.08)',
                    color: 'var(--accent)',
                    border: '1px solid rgba(45,165,212,0.18)',
                  }}>{imp.risk_category.replace(/_/g, ' ')}</span>
                </td>
                <td className="px-4 py-2">
                  <div className="flex items-center gap-2">
                    <div className="w-14 h-1.5 rounded-full overflow-hidden" style={{ backgroundColor: 'var(--border)' }}>
                      <div className="h-full rounded-full" style={{ width: `${imp.risk_score * 10}%`, backgroundColor: riskColor(imp.risk_score) }} />
                    </div>
                    <span className="text-[10px] font-bold" style={{ color: riskColor(imp.risk_score) }}>{imp.risk_score}/10</span>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ─── Sections Table ──────────────────────────────────── */
function SectionTable({ sections }: { sections: PeSection[] }) {
  return (
    <div className="flex-1 overflow-auto">
      <table className="w-full text-left border-collapse text-[12px] font-mono">
        <thead className="sticky top-0 z-10" style={{ backgroundColor: 'rgba(6, 10, 18, 0.92)' }}>
          <tr>
            {['Name', 'VAddr', 'Raw Size', 'Entropy', 'Flags', 'Notes'].map(h => (
              <th key={h} className="px-4 py-2.5 text-[10px] uppercase tracking-widest font-semibold"
                style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sections.map((sec, i) => (
            <tr key={i} className="transition-colors" style={{
              borderBottom: '1px solid rgba(80,100,140,0.08)',
              backgroundColor: sec.flagged ? 'rgba(212,71,92,0.03)' : 'transparent',
            }}
              onMouseEnter={e => (e.currentTarget.style.backgroundColor = sec.flagged ? 'rgba(212,71,92,0.06)' : 'rgba(255,255,255,0.02)')}
              onMouseLeave={e => (e.currentTarget.style.backgroundColor = sec.flagged ? 'rgba(212,71,92,0.03)' : 'transparent')}>
              <td className="px-4 py-2.5 font-bold" style={{ color: sec.flagged ? 'var(--danger)' : 'var(--accent)' }}>{sec.name || '(unnamed)'}</td>
              <td className="px-4 py-2.5" style={{ color: 'var(--text-3)' }}>{`0x${sec.virtual_address.toString(16).toUpperCase()}`}</td>
              <td className="px-4 py-2.5" style={{ color: 'var(--text-2)' }}>{formatBytes(sec.raw_size)}</td>
              <td className="px-4 py-2.5">
                <div className="flex items-center gap-2">
                  <div className="w-16 h-1.5 rounded-full overflow-hidden" style={{ backgroundColor: 'var(--border)' }}>
                    <div className="h-full rounded-full" style={{
                      width: `${(sec.entropy / 8) * 100}%`,
                      backgroundColor: sec.entropy > 7.2 ? 'var(--danger)' : sec.entropy > 6 ? 'var(--warn)' : 'var(--accent)',
                    }} />
                  </div>
                  <span className="text-[10px]" style={{ color: sec.entropy > 7.2 ? 'var(--danger)' : 'var(--text-2)' }}>{sec.entropy.toFixed(3)}</span>
                </div>
              </td>
              <td className="px-4 py-2.5 text-[10px]" style={{ color: 'var(--text-3)' }}>{sec.characteristics}</td>
              <td className="px-4 py-2.5 text-[11px]" style={{ color: sec.flagged ? 'var(--warn)' : 'var(--text-3)' }}>
                {sec.flag_reason || '—'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ─── Strings Table ───────────────────────────────────── */
function StringsTable({ strings }: { strings: StringHit[] }) {
  const [showFlagged, setShowFlagged] = useState(false);
  const [filter, setFilter] = useState('');

  const filtered = strings.filter(s => {
    if (showFlagged && !s.flagged) return false;
    if (filter && !s.value.toLowerCase().includes(filter.toLowerCase())) return false;
    return true;
  });

  return (
    <div className="flex flex-col flex-1 overflow-hidden">
      <div className="px-4 py-3 flex items-center gap-3 shrink-0" style={{ borderBottom: '1px solid var(--border)' }}>
        <input
          value={filter}
          onChange={e => setFilter(e.target.value)}
          placeholder="Filter strings..."
          className="flex-1 bg-transparent font-mono text-[12px] focus:outline-none px-3 py-1.5 rounded-lg"
          style={{ border: '1px solid var(--border)', color: 'var(--text-1)' }}
        />
        <button
          onClick={() => setShowFlagged(!showFlagged)}
          className="flex items-center gap-2 px-3 py-1.5 rounded-lg text-[11px] font-semibold transition-colors"
          style={{
            border: '1px solid var(--border)',
            backgroundColor: showFlagged ? 'rgba(212,71,92,0.1)' : 'transparent',
            color: showFlagged ? 'var(--danger)' : 'var(--text-3)',
          }}
        >
          <AlertTriangle className="w-3.5 h-3.5" strokeWidth={1.5} />
          Flagged only
        </button>
        <span className="text-[11px] font-mono shrink-0" style={{ color: 'var(--text-3)' }}>{filtered.length}/{strings.length}</span>
      </div>
      <div className="flex-1 overflow-auto">
        <table className="w-full text-left border-collapse text-[12px] font-mono">
          <thead className="sticky top-0 z-10" style={{ backgroundColor: 'rgba(6, 10, 18, 0.92)' }}>
            <tr>
              {['Offset', 'Enc', 'String Value', 'IOC Reason'].map(h => (
                <th key={h} className="px-4 py-2.5 text-[10px] uppercase tracking-widest font-semibold"
                  style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.slice(0, 500).map((s, i) => (
              <tr key={i} className="transition-colors" style={{
                borderBottom: '1px solid rgba(80,100,140,0.06)',
                backgroundColor: s.flagged ? 'rgba(212,71,92,0.03)' : 'transparent',
              }}
                onMouseEnter={e => (e.currentTarget.style.backgroundColor = s.flagged ? 'rgba(212,71,92,0.06)' : 'rgba(255,255,255,0.015)')}
                onMouseLeave={e => (e.currentTarget.style.backgroundColor = s.flagged ? 'rgba(212,71,92,0.03)' : 'transparent')}>
                <td className="px-4 py-1.5 text-[10px]" style={{ color: 'var(--text-3)' }}>{`0x${s.offset.toString(16)}`}</td>
                <td className="px-4 py-1.5">
                  <span className="text-[10px] px-1.5 py-0.5 rounded" style={{
                    backgroundColor: s.encoding === 'wide' ? 'rgba(212,149,42,0.1)' : 'rgba(45,165,212,0.08)',
                    color: s.encoding === 'wide' ? 'var(--warn)' : 'var(--accent)',
                  }}>{s.encoding}</span>
                </td>
                <td className="px-4 py-1.5 max-w-[380px]">
                  <span className="truncate block" style={{ color: s.flagged ? 'var(--text-1)' : 'var(--text-2)' }} title={s.value}>{s.value}</span>
                </td>
                <td className="px-4 py-1.5 text-[11px]" style={{ color: s.flagged ? 'var(--warn)' : 'var(--text-3)' }}>
                  {s.flag_reason || '—'}
                </td>
              </tr>
            ))}
            {filtered.length > 500 && (
              <tr><td colSpan={4} className="px-4 py-3 text-center text-[11px]" style={{ color: 'var(--text-3)' }}>
                Showing first 500 of {filtered.length} strings. Use filter to narrow results.
              </td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ─── Disasm View ─────────────────────────────────────── */
function DisasmView({ lines }: { lines: DisasmLine[] }) {
  return (
    <div className="flex-1 overflow-auto p-4 font-mono text-[12px]">
      <p className="text-[10px] uppercase tracking-widest mb-3" style={{ color: 'var(--text-3)' }}>
        Intel syntax · .text section entry point · first 64 instructions
      </p>
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((line, i) => (
            <tr key={i}
              className="transition-colors"
              style={{ backgroundColor: line.flagged ? 'rgba(212,71,92,0.06)' : 'transparent' }}
              onMouseEnter={e => (e.currentTarget.style.backgroundColor = line.flagged ? 'rgba(212,71,92,0.1)' : 'rgba(255,255,255,0.02)')}
              onMouseLeave={e => (e.currentTarget.style.backgroundColor = line.flagged ? 'rgba(212,71,92,0.06)' : 'transparent')}>
              <td className="py-1 pr-4 text-right w-[100px]" style={{ color: 'var(--text-3)' }}>{`${line.offset.toString(16).toUpperCase().padStart(8, '0')}`}</td>
              <td className="py-1 pr-6 max-w-[180px] truncate" style={{ color: 'rgba(80,100,140,0.7)', fontFamily: 'monospace' }} title={line.bytes}>{line.bytes}</td>
              <td className="py-1 pr-3 font-bold w-[80px]" style={{ color: line.flagged ? 'var(--danger)' : 'var(--accent)' }}>{line.mnemonic}</td>
              <td className="py-1" style={{ color: 'var(--text-2)' }}>{line.operands}</td>
              {line.flagged && <td className="py-1 pl-3"><span className="text-[10px] px-1.5 py-0.5 rounded" style={{ backgroundColor: 'rgba(212,71,92,0.15)', color: 'var(--danger)' }}>⚠</span></td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ─── Threat Intel Card ───────────────────────────────── */
function ThreatIntelCard({ result }: { result: ThreatIntelResult }) {
  const verdictColor = result.verdict === 'malicious' ? 'var(--danger)'
    : result.verdict === 'suspicious' ? 'var(--warn)'
    : result.verdict === 'clean' ? 'var(--ok)'
    : 'var(--text-3)';

  const verdictIcon = result.verdict === 'malicious' ? '☠' :
    result.verdict === 'suspicious' ? '⚠' :
    result.verdict === 'clean' ? '✓' : '?';

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}
      className="glass-panel p-6 relative overflow-hidden"
    >
      {/* Source badge */}
      <div className="flex items-start justify-between mb-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl flex items-center justify-center"
            style={{ backgroundColor: `${verdictColor}12`, border: `1px solid ${verdictColor}33` }}>
            <span className="text-xl">{verdictIcon}</span>
          </div>
          <div>
            <p className="text-[10px] font-mono uppercase tracking-widest mb-0.5" style={{ color: 'var(--text-3)' }}>{result.source}</p>
            <p className="text-base font-bold capitalize" style={{ color: verdictColor }}>{result.verdict}</p>
          </div>
        </div>
        <div className="text-right">
          <p className="text-[10px] font-mono uppercase tracking-widest mb-1" style={{ color: 'var(--text-3)' }}>Detection Ratio</p>
          <p className="text-2xl font-black font-mono" style={{ color: verdictColor }}>{result.detection_ratio}</p>
        </div>
      </div>

      {/* Hash */}
      <div className="mb-3">
        <p className="text-[10px] font-mono uppercase tracking-widest mb-1" style={{ color: 'var(--text-3)' }}>Queried Hash (SHA-256)</p>
        <p className="text-[11px] font-mono break-all" style={{ color: 'var(--text-2)' }}>{result.queried_hash}</p>
      </div>

      {/* Family */}
      {result.malware_family && (
        <div className="mb-3">
          <p className="text-[10px] font-mono uppercase tracking-widest mb-1" style={{ color: 'var(--text-3)' }}>Malware Family</p>
          <span className="text-sm font-bold px-3 py-1 rounded-lg" style={{ backgroundColor: 'rgba(212,71,92,0.12)', color: 'var(--danger)', border: '1px solid rgba(212,71,92,0.25)' }}>
            {result.malware_family}
          </span>
        </div>
      )}

      {/* Tags */}
      {result.tags.length > 0 && (
        <div className="mb-3">
          <p className="text-[10px] font-mono uppercase tracking-widest mb-2" style={{ color: 'var(--text-3)' }}>Tags</p>
          <div className="flex flex-wrap gap-2">
            {result.tags.map((tag, i) => (
              <span key={i} className="flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded"
                style={{ backgroundColor: 'rgba(45,165,212,0.08)', color: 'var(--accent)', border: '1px solid rgba(45,165,212,0.18)' }}>
                <Tag className="w-2.5 h-2.5" strokeWidth={2} />{tag}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Error */}
      {result.error && (
        <p className="text-[11px] font-mono mt-2" style={{ color: 'var(--text-3)' }}>Note: {result.error}</p>
      )}

      {/* Permalink */}
      {result.permalink && (
        <a href={result.permalink} target="_blank" rel="noreferrer"
          className="inline-flex items-center gap-1.5 mt-4 text-[11px] font-semibold transition-colors"
          style={{ color: 'var(--accent)' }}
          onMouseEnter={e => (e.currentTarget.style.opacity = '0.7')}
          onMouseLeave={e => (e.currentTarget.style.opacity = '1')}
        >
          <ExternalLink className="w-3.5 h-3.5" strokeWidth={1.5} />
          View full report on {result.source}
        </a>
      )}
    </motion.div>
  );
}

/* ═══════════════════════════════════════════════════════
   Sub-components
   ═══════════════════════════════════════════════════════ */

interface StatCardProps {
  idx: number; label: string; value: string | number;
  accent: string; icon?: React.ReactNode; live?: boolean; wide?: boolean;
}

function StatCard({ idx, label, value, accent, icon, live, wide }: StatCardProps) {
  return (
    <motion.div custom={idx} variants={fadeUp} initial="hidden" animate="visible"
      className="glass-panel p-4 flex flex-col justify-between relative overflow-hidden"
      style={{ minHeight: '82px' }}>
      <div className="absolute top-0 right-0 w-20 h-20 rounded-full blur-2xl -mr-6 -mt-6 pointer-events-none"
        style={{ backgroundColor: accent, opacity: 0.08 }} />
      <span className="text-[10px] font-semibold uppercase tracking-widest relative z-10" style={{ color: 'var(--text-3)' }}>{label}</span>
      <div className="flex items-center gap-2.5 mt-2 relative z-10">
        {live && <div className="w-2 h-2 rounded-full shrink-0 status-pulse" style={{ backgroundColor: accent }} />}
        {icon && !live && <span className="w-5 h-5" style={{ color: 'var(--text-3)' }}>{icon}</span>}
        <span className={`font-black tabular-nums tracking-tight leading-none ${wide ? 'text-xl' : 'text-3xl font-mono'}`} style={{ color: accent }}>
          {value}
        </span>
      </div>
    </motion.div>
  );
}

function PanelHead({ icon, label, live, accent }: { icon: React.ReactNode; label: string; live?: boolean; accent?: string }) {
  return (
    <div className="flex items-center justify-between px-4 py-2.5 shrink-0" style={{ borderBottom: '1px solid var(--border)' }}>
      <div className="flex items-center gap-2">
        <span className="w-4 h-4" style={{ color: accent ?? 'var(--accent)' }}>{icon}</span>
        <h3 className="text-[11px] font-bold uppercase tracking-widest" style={{ color: 'var(--text-2)' }}>{label}</h3>
      </div>
      {live && (
        <div className="flex gap-1">
          {[0, 1, 2].map(i => (
            <div key={i} className="w-1.5 h-1.5 rounded-full status-pulse"
              style={{ backgroundColor: 'var(--accent)', animationDelay: `${i * 200}ms` }} />
          ))}
        </div>
      )}
    </div>
  );
}

function EmptyState({ icon, title, sub, cursor }: { icon: React.ReactNode; title: string; sub: string; cursor?: boolean }) {
  return (
    <div className="flex flex-col items-center justify-center h-full gap-3 text-center py-6">
      {icon}
      <p className="text-xs font-semibold" style={{ color: 'var(--text-2)' }}>{title}</p>
      <p className="text-[11px] leading-relaxed max-w-[220px]" style={{ color: 'var(--text-3)' }}>{sub}</p>
      {cursor && <span className="text-[11px] font-mono terminal-cursor" style={{ color: 'var(--accent)', opacity: 0.7 }}>user@alastor:/engine$</span>}
    </div>
  );
}

/* ─── Helpers ─────────────────────────────────────────── */
function formatTs(ts: number): string {
  try { return new Date(ts * 1000).toTimeString().slice(0, 8); }
  catch { return '--:--:--'; }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}
