import { useEffect, useState, useRef, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { invoke } from '@tauri-apps/api/core';
import { type AnalysisState } from '../hooks/useAnalysis';
import {
  Cpu, HardDrive, Activity, Wifi, CheckCircle2,
  AlertCircle, Zap, Database,
} from 'lucide-react';

interface SystemMetrics {
  cpu_usage: number;
  memory_used_mb: number;
  memory_total_mb: number;
  jobs_analyzed: number;
  active_job: boolean;
  engine_status: string;
}

const SPRING = { type: 'spring' as const, stiffness: 260, damping: 24 };
const HISTORY_POINTS = 60; // 60 seconds of history

function useMetrics(pollMs = 2000) {
  const [metrics, setMetrics] = useState<SystemMetrics | null>(null);
  const [cpuHistory, setCpuHistory] = useState<number[]>(Array(HISTORY_POINTS).fill(0));
  const [memHistory, setMemHistory] = useState<number[]>(Array(HISTORY_POINTS).fill(0));
  const [error, setError] = useState<string | null>(null);

  const fetchMetrics = useCallback(async () => {
    try {
      const m = await invoke<SystemMetrics>('get_system_metrics');
      setMetrics(m);
      setCpuHistory(prev => [...prev.slice(1), m.cpu_usage]);
      setMemHistory(prev => [...prev.slice(1), m.memory_used_mb / m.memory_total_mb * 100]);
      setError(null);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    fetchMetrics();
    const id = setInterval(fetchMetrics, pollMs);
    return () => clearInterval(id);
  }, [fetchMetrics, pollMs]);

  return { metrics, cpuHistory, memHistory, error };
}

/* ─── Sparkline ───────────────────────────────────────── */
function Sparkline({ data, color, height = 52, fill = true }: {
  data: number[];
  color: string;
  height?: number;
  fill?: boolean;
}) {
  const max = Math.max(...data, 1);
  const width = data.length;
  const pts = data.map((v, i) => `${i},${height - (v / max) * height}`).join(' ');
  const fillPts = `0,${height} ${pts} ${width - 1},${height}`;

  return (
    <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" className="w-full" style={{ height }}>
      {fill && (
        <polygon points={fillPts} style={{ fill: color, opacity: 0.12 }} />
      )}
      <polyline
        points={pts}
        style={{ fill: 'none', stroke: color, strokeWidth: 1.5, strokeLinejoin: 'round', strokeLinecap: 'round' }}
      />
      {/* Current value dot */}
      <circle
        cx={width - 1}
        cy={height - (data[data.length - 1] / max) * height}
        r={2.5}
        style={{ fill: color }}
      />
    </svg>
  );
}

/* ─── Gauge ───────────────────────────────────────────── */
function GaugeBar({ value, max = 100, color, label, sublabel }: {
  value: number;
  max?: number;
  color: string;
  label: string;
  sublabel: string;
}) {
  const pct = Math.min((value / max) * 100, 100);
  return (
    <div>
      <div className="flex items-center justify-between mb-2">
        <span className="text-[11px] font-semibold uppercase tracking-widest" style={{ color: 'var(--text-3)' }}>{label}</span>
        <span className="text-[11px] font-mono font-bold" style={{ color }}>{sublabel}</span>
      </div>
      <div className="w-full h-2 rounded-full overflow-hidden" style={{ backgroundColor: 'var(--border)' }}>
        <motion.div
          className="h-full rounded-full"
          style={{ backgroundColor: color }}
          initial={{ width: 0 }}
          animate={{ width: `${pct}%` }}
          transition={{ duration: 0.6, ease: 'easeOut' }}
        />
      </div>
    </div>
  );
}

/* ─── TelemetryView ───────────────────────────────────── */
export default function TelemetryView({ analysisState }: { analysisState: AnalysisState }) {
  const { metrics, cpuHistory, memHistory, error } = useMetrics(2000);
  const [uptime, setUptime] = useState(0);
  const uptimeRef = useRef<number>(Date.now());

  useEffect(() => {
    const id = setInterval(() => {
      setUptime(Math.floor((Date.now() - uptimeRef.current) / 1000));
    }, 1000);
    return () => clearInterval(id);
  }, []);

  const formatUptime = (secs: number) => {
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = secs % 60;
    if (h > 0) return `${h}h ${m}m ${s}s`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  };

  const formatMem = (mb: number) => {
    if (mb > 1024) return `${(mb / 1024).toFixed(1)} GB`;
    return `${mb} MB`;
  };

  const statusColor = !metrics ? 'var(--text-3)'
    : metrics.active_job ? 'var(--accent)'
    : 'var(--ok)';

  const statusText = !metrics ? 'Connecting...'
    : metrics.engine_status;

  return (
    <div className="h-full overflow-y-auto p-6">
      <div className="max-w-5xl mx-auto space-y-6">

        {/* ── Engine status banner ── */}
        <motion.div
          className="glass-panel p-5 flex items-center justify-between"
          initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={SPRING}
        >
          <div className="flex items-center gap-4">
            <div className="relative w-12 h-12 flex items-center justify-center rounded-full"
              style={{ backgroundColor: `${statusColor}12`, border: `1px solid ${statusColor}33` }}>
              {metrics?.active_job ? (
                <Zap className="w-5 h-5" style={{ color: statusColor }} strokeWidth={1.5} />
              ) : (
                <CheckCircle2 className="w-5 h-5" style={{ color: statusColor }} strokeWidth={1.5} />
              )}
              <div className="absolute inset-0 rounded-full status-pulse" style={{ border: `1px solid ${statusColor}`, opacity: 0.4 }} />
            </div>
            <div>
              <p className="text-[10px] font-mono uppercase tracking-widest mb-0.5" style={{ color: 'var(--text-3)' }}>Engine Status</p>
              <p className="text-xl font-black tracking-wide" style={{ color: statusColor }}>{statusText}</p>
            </div>
          </div>
          <div className="flex items-center gap-8">
            <div className="text-right">
              <p className="text-[10px] font-mono uppercase tracking-widest mb-0.5" style={{ color: 'var(--text-3)' }}>Session Uptime</p>
              <p className="text-lg font-mono font-bold" style={{ color: 'var(--text-2)' }}>{formatUptime(uptime)}</p>
            </div>
            <div className="text-right">
              <p className="text-[10px] font-mono uppercase tracking-widest mb-0.5" style={{ color: 'var(--text-3)' }}>Jobs Analyzed</p>
              <p className="text-lg font-mono font-bold" style={{ color: 'var(--accent)' }}>{metrics?.jobs_analyzed ?? 0}</p>
            </div>
          </div>
        </motion.div>

        {/* ── CPU + Memory sparklines ── */}
        <div className="grid grid-cols-2 gap-5">
          {/* CPU */}
          <motion.div
            className="glass-panel p-5"
            initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ ...SPRING, delay: 0.06 }}
          >
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <Cpu className="w-4 h-4" style={{ color: 'var(--accent)' }} strokeWidth={1.5} />
                <span className="text-[11px] font-bold uppercase tracking-widest" style={{ color: 'var(--text-2)' }}>CPU Usage</span>
              </div>
              <span className="text-2xl font-black font-mono" style={{ color: 'var(--accent)' }}>
                {metrics ? `${metrics.cpu_usage.toFixed(1)}%` : '—'}
              </span>
            </div>
            <div className="mb-4 rounded-xl overflow-hidden" style={{ backgroundColor: 'rgba(6,10,18,0.4)', border: '1px solid var(--border)' }}>
              <Sparkline data={cpuHistory} color="var(--accent)" height={56} />
            </div>
            <GaugeBar
              value={metrics?.cpu_usage ?? 0}
              color={metrics && metrics.cpu_usage > 80 ? 'var(--danger)' : metrics && metrics.cpu_usage > 60 ? 'var(--warn)' : 'var(--accent)'}
              label="Load"
              sublabel={metrics ? `${metrics.cpu_usage.toFixed(1)}%` : '—'}
            />
          </motion.div>

          {/* Memory */}
          <motion.div
            className="glass-panel p-5"
            initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ ...SPRING, delay: 0.1 }}
          >
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <HardDrive className="w-4 h-4" style={{ color: 'var(--ok)' }} strokeWidth={1.5} />
                <span className="text-[11px] font-bold uppercase tracking-widest" style={{ color: 'var(--text-2)' }}>Memory</span>
              </div>
              <span className="text-2xl font-black font-mono" style={{ color: 'var(--ok)' }}>
                {metrics ? formatMem(metrics.memory_used_mb) : '—'}
              </span>
            </div>
            <div className="mb-4 rounded-xl overflow-hidden" style={{ backgroundColor: 'rgba(6,10,18,0.4)', border: '1px solid var(--border)' }}>
              <Sparkline data={memHistory} color="var(--ok)" height={56} />
            </div>
            <GaugeBar
              value={metrics?.memory_used_mb ?? 0}
              max={metrics?.memory_total_mb ?? 100}
              color="var(--ok)"
              label="RAM Used"
              sublabel={metrics ? `${formatMem(metrics.memory_used_mb)} / ${formatMem(metrics.memory_total_mb)}` : '—'}
            />
          </motion.div>
        </div>

        {/* ── Active job telemetry ── */}
        {analysisState.status && analysisState.status !== 'Done' && analysisState.status !== 'Error' ? (
          <motion.div
            className="glass-panel p-5"
            initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ ...SPRING, delay: 0.14 }}
          >
            <div className="flex items-center gap-2 mb-5">
              <Activity className="w-4 h-4 status-pulse" style={{ color: 'var(--accent)' }} strokeWidth={1.5} />
              <h3 className="text-[11px] font-bold uppercase tracking-widest" style={{ color: 'var(--text-2)' }}>Live Job Telemetry</h3>
              <span className="text-[10px] font-bold px-2 py-0.5 rounded font-mono status-pulse"
                style={{ backgroundColor: 'rgba(45,165,212,0.1)', color: 'var(--accent)', border: '1px solid rgba(45,165,212,0.22)' }}>
                {analysisState.status}
              </span>
            </div>
            <div className="grid grid-cols-4 gap-4">
              {[
                { label: 'Log Events',  value: analysisState.logs.length,         color: 'var(--text-2)', icon: <Database className="w-4 h-4" strokeWidth={1.5} /> },
                { label: 'Findings',    value: analysisState.findings.length,     color: 'var(--danger)', icon: <AlertCircle className="w-4 h-4" strokeWidth={1.5} /> },
                { label: 'API Calls',   value: analysisState.syscalls.length,     color: 'var(--accent)', icon: <Cpu className="w-4 h-4" strokeWidth={1.5} /> },
                { label: 'Net Events',  value: analysisState.networkEvents.length, color: 'var(--warn)',  icon: <Wifi className="w-4 h-4" strokeWidth={1.5} /> },
              ].map(({ label, value, color, icon }) => (
                <div key={label} className="p-4 rounded-xl text-center" style={{ backgroundColor: 'rgba(11,18,34,0.45)', border: '1px solid var(--border)' }}>
                  <div className="flex items-center justify-center mb-2" style={{ color }}>{icon}</div>
                  <p className="text-2xl font-black font-mono mb-1" style={{ color }}>{value}</p>
                  <p className="text-[10px] uppercase tracking-widest" style={{ color: 'var(--text-3)' }}>{label}</p>
                </div>
              ))}
            </div>

            {/* Last log line */}
            {analysisState.logs.length > 0 && (
              <div className="mt-4 p-3 rounded-lg font-mono text-[11px]" style={{ backgroundColor: 'rgba(6,10,18,0.6)', border: '1px solid var(--border)' }}>
                <span className="mr-3" style={{ color: 'var(--text-3)' }}>LAST</span>
                <span style={{
                  color: analysisState.logs[analysisState.logs.length - 1].level === 'danger' ? 'var(--danger)'
                    : analysisState.logs[analysisState.logs.length - 1].level === 'warn' ? 'var(--warn)'
                    : analysisState.logs[analysisState.logs.length - 1].level === 'ok' ? 'var(--ok)'
                    : 'var(--text-2)',
                }}>
                  {analysisState.logs[analysisState.logs.length - 1].msg}
                </span>
              </div>
            )}
          </motion.div>
        ) : (
          /* Standby panel */
          <motion.div
            className="glass-panel p-8 text-center"
            initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ ...SPRING, delay: 0.14 }}
          >
            <div className="flex flex-col items-center gap-4">
              <div className="w-16 h-16 rounded-full flex items-center justify-center"
                style={{ backgroundColor: 'rgba(46,196,134,0.08)', border: '1px solid rgba(46,196,134,0.2)' }}>
                <CheckCircle2 className="w-8 h-8" style={{ color: 'var(--ok)' }} strokeWidth={1} />
              </div>
              <div>
                <p className="text-lg font-black" style={{ color: 'var(--ok)' }}>Engine Standby</p>
                <p className="text-sm mt-1" style={{ color: 'var(--text-3)' }}>
                  All systems operational. Submit a file to begin analysis.
                </p>
              </div>
              <div className="grid grid-cols-3 gap-4 mt-2 w-full max-w-md">
                {[
                  { label: 'Static Analysis', ok: true },
                  { label: 'Threat Intel', ok: true },
                  { label: 'Isolation Engine', ok: metrics?.engine_status !== 'Error' },
                ].map(({ label, ok }) => (
                  <div key={label} className="p-3 rounded-xl text-center" style={{ backgroundColor: 'rgba(11,18,34,0.45)', border: '1px solid var(--border)' }}>
                    <div className="flex items-center justify-center mb-1.5">
                      {ok
                        ? <CheckCircle2 className="w-4 h-4" style={{ color: 'var(--ok)' }} strokeWidth={1.5} />
                        : <AlertCircle className="w-4 h-4" style={{ color: 'var(--warn)' }} strokeWidth={1.5} />
                      }
                    </div>
                    <p className="text-[10px] uppercase tracking-wider font-semibold" style={{ color: ok ? 'var(--ok)' : 'var(--warn)' }}>{label}</p>
                  </div>
                ))}
              </div>
            </div>
          </motion.div>
        )}

        {/* ── Error message ── */}
        <AnimatePresence>
          {error && (
            <motion.div
              className="p-4 rounded-xl text-sm"
              style={{ backgroundColor: 'rgba(212,71,92,0.08)', border: '1px solid rgba(212,71,92,0.2)', color: 'var(--danger)' }}
              initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}
            >
              Metrics error: {error}
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </div>
  );
}
