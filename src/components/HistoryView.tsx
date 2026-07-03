import React, { useState, useEffect, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { invoke } from '@tauri-apps/api/core';
import {
  Clock, FileSearch, AlertTriangle, Trash2, RefreshCw,
  ChevronRight, Shield, ShieldAlert, CheckCircle2,
  BarChart3, Search,
} from 'lucide-react';

interface JobSummary {
  job_id: string;
  filename: string;
  file_type: string;
  size_kb: number;
  status: string;
  created_at: number;
  finished_at: number | null;
  findings_count: number;
  risk_level: string;
  sha256: string;
}

const SPRING = { type: 'spring' as const, stiffness: 260, damping: 24 };

const riskColors: Record<string, { bg: string; text: string; border: string; icon: React.ReactNode }> = {
  critical: { bg: 'rgba(212,71,92,0.12)', text: 'var(--danger)', border: 'rgba(212,71,92,0.28)', icon: <ShieldAlert className="w-4 h-4" strokeWidth={1.5} /> },
  high:     { bg: 'rgba(232,145,58,0.12)', text: '#e8913a',       border: 'rgba(232,145,58,0.28)', icon: <AlertTriangle className="w-4 h-4" strokeWidth={1.5} /> },
  medium:   { bg: 'rgba(212,149,42,0.12)', text: 'var(--warn)',   border: 'rgba(212,149,42,0.28)', icon: <AlertTriangle className="w-4 h-4" strokeWidth={1.5} /> },
  low:      { bg: 'rgba(45,165,212,0.08)', text: 'var(--accent)', border: 'rgba(45,165,212,0.22)', icon: <Shield className="w-4 h-4" strokeWidth={1.5} /> },
  clean:    { bg: 'rgba(46,196,134,0.08)', text: 'var(--ok)',     border: 'rgba(46,196,134,0.22)', icon: <CheckCircle2 className="w-4 h-4" strokeWidth={1.5} /> },
  unknown:  { bg: 'rgba(80,100,140,0.08)', text: 'var(--text-3)', border: 'rgba(80,100,140,0.18)', icon: <Shield className="w-4 h-4" strokeWidth={1.5} /> },
};

function getRisk(level: string) {
  return riskColors[level?.toLowerCase()] ?? riskColors.unknown;
}

function formatDate(ts: number): string {
  try {
    const d = new Date(ts * 1000);
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }) +
      ' ' + d.toTimeString().slice(0, 8);
  } catch { return '—'; }
}

function formatDuration(start: number, end: number | null): string {
  if (!end) return '—';
  const secs = end - start;
  if (secs < 60) return `${secs}s`;
  return `${Math.floor(secs / 60)}m ${secs % 60}s`;
}

function formatBytes(kb: number): string {
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  return `${(kb / 1024).toFixed(2)} MB`;
}

export default function HistoryView() {
  const [jobs, setJobs] = useState<JobSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [_isClearing, setIsClearing] = useState(false);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await invoke<JobSummary[]>('load_history');
      setJobs(data);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadHistory(); }, [loadHistory]);

  const deleteJob = async (jobId: string, e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await invoke('delete_history_job', { jobId });
      setJobs(prev => prev.filter(j => j.job_id !== jobId));
      if (selectedId === jobId) setSelectedId(null);
    } catch (e) {
      console.error('Delete failed:', e);
    }
  };

  const clearAll = async () => {
    if (!window.confirm('Clear all analysis history? This cannot be undone.')) return;
    setIsClearing(true);
    try {
      await invoke('clear_history');
      setJobs([]);
      setSelectedId(null);
    } catch (e) {
      console.error('Clear failed:', e);
    } finally {
      setIsClearing(false);
    }
  };

  const filteredJobs = jobs.filter(j => {
    const matchText = filter === '' ||
      j.filename.toLowerCase().includes(filter.toLowerCase()) ||
      j.sha256.toLowerCase().includes(filter.toLowerCase()) ||
      j.file_type.toLowerCase().includes(filter.toLowerCase());
    const matchRisk = riskFilter === 'all' || j.risk_level.toLowerCase() === riskFilter;
    return matchText && matchRisk;
  });

  const selectedJob = jobs.find(j => j.job_id === selectedId);

  return (
    <div className="h-full flex overflow-hidden">

      {/* ── Left: Job list ── */}
      <div className="flex flex-col w-[400px] shrink-0 border-r" style={{ borderColor: 'var(--border)' }}>

        {/* Header */}
        <div className="px-5 py-4 shrink-0 flex items-center justify-between" style={{ borderBottom: '1px solid var(--border)' }}>
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4" style={{ color: 'var(--accent)' }} strokeWidth={1.5} />
            <span className="text-sm font-bold tracking-wide" style={{ color: 'var(--text-1)' }}>Analysis History</span>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded" style={{ backgroundColor: 'var(--surface)', color: 'var(--text-3)', border: '1px solid var(--border)' }}>
              {jobs.length}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button onClick={loadHistory} title="Refresh"
              className="w-7 h-7 rounded-lg flex items-center justify-center btn-press transition-colors"
              style={{ color: 'var(--text-3)', border: '1px solid var(--border)' }}
              onMouseEnter={e => (e.currentTarget.style.color = 'var(--accent)')}
              onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-3)')}>
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
            </button>
            {jobs.length > 0 && (
              <button onClick={clearAll} title="Clear all history"
                className="w-7 h-7 rounded-lg flex items-center justify-center btn-press transition-colors"
                style={{ color: 'var(--text-3)', border: '1px solid var(--border)' }}
                onMouseEnter={e => (e.currentTarget.style.color = 'var(--danger)')}
                onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-3)')}>
                <Trash2 className="w-3.5 h-3.5" strokeWidth={1.5} />
              </button>
            )}
          </div>
        </div>

        {/* Filters */}
        <div className="px-4 py-3 flex items-center gap-2 shrink-0" style={{ borderBottom: '1px solid var(--border)' }}>
          <div className="flex-1 flex items-center gap-2 rounded-lg px-3 py-1.5" style={{ backgroundColor: 'rgba(6,10,18,0.6)', border: '1px solid var(--border)' }}>
            <Search className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--text-3)' }} strokeWidth={1.5} />
            <input
              value={filter}
              onChange={e => setFilter(e.target.value)}
              placeholder="File name or hash..."
              className="flex-1 bg-transparent font-mono text-[11px] focus:outline-none"
              style={{ color: 'var(--text-1)' }}
            />
          </div>
          <select
            value={riskFilter}
            onChange={e => setRiskFilter(e.target.value)}
            className="text-[11px] font-mono focus:outline-none px-2 py-1.5 rounded-lg"
            style={{ border: '1px solid var(--border)', color: 'var(--text-2)', backgroundColor: 'var(--surface)' }}
          >
            {['all', 'critical', 'high', 'medium', 'low', 'clean', 'unknown'].map(r => (
              <option key={r} value={r}>{r === 'all' ? 'All Risks' : r.charAt(0).toUpperCase() + r.slice(1)}</option>
            ))}
          </select>
        </div>

        {/* List */}
        <div className="flex-1 overflow-y-auto">
          {loading && (
            <div className="flex items-center justify-center h-40 gap-3">
              <RefreshCw className="w-5 h-5 animate-spin" style={{ color: 'var(--accent)' }} strokeWidth={1.5} />
              <span className="text-sm" style={{ color: 'var(--text-3)' }}>Loading history...</span>
            </div>
          )}
          {error && (
            <div className="p-5">
              <p className="text-sm" style={{ color: 'var(--danger)' }}>Error: {error}</p>
            </div>
          )}
          {!loading && filteredJobs.length === 0 && (
            <motion.div
              className="flex flex-col items-center justify-center h-full gap-4 py-16 text-center"
              initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={SPRING}
            >
              <Clock className="w-10 h-10" style={{ color: 'var(--text-3)' }} strokeWidth={1} />
              <div>
                <p className="text-sm font-semibold" style={{ color: 'var(--text-2)' }}>
                  {filter || riskFilter !== 'all' ? 'No matching analyses' : 'No completed analyses'}
                </p>
                <p className="text-xs mt-1" style={{ color: 'var(--text-3)' }}>
                  {filter || riskFilter !== 'all' ? 'Try adjusting your filters.' : 'Run an analysis to see results here.'}
                </p>
              </div>
            </motion.div>
          )}
          <AnimatePresence>
            {filteredJobs.map((job, idx) => {
              const risk = getRisk(job.risk_level);
              const isSelected = selectedId === job.job_id;
              return (
                <motion.button
                  key={job.job_id}
                  initial={{ opacity: 0, x: -12 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: -12 }}
                  transition={{ delay: idx * 0.03, ...SPRING }}
                  onClick={() => setSelectedId(isSelected ? null : job.job_id)}
                  className="w-full text-left px-4 py-4 flex items-center gap-3 transition-colors relative group"
                  style={{
                    borderBottom: '1px solid var(--border)',
                    backgroundColor: isSelected ? 'rgba(45,165,212,0.06)' : 'transparent',
                  }}
                  onMouseEnter={e => !isSelected && (e.currentTarget.style.backgroundColor = 'rgba(255,255,255,0.02)')}
                  onMouseLeave={e => !isSelected && (e.currentTarget.style.backgroundColor = 'transparent')}
                >
                  {isSelected && <div className="absolute left-0 top-0 bottom-0 w-[2px] rounded-r" style={{ backgroundColor: 'var(--accent)' }} />}

                  {/* Risk icon */}
                  <div className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0"
                    style={{ backgroundColor: risk.bg, border: `1px solid ${risk.border}`, color: risk.text }}>
                    {risk.icon}
                  </div>

                  {/* Info */}
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="text-sm font-semibold truncate" style={{ color: 'var(--text-1)' }}>{job.filename}</span>
                    </div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded" style={{ backgroundColor: 'rgba(45,165,212,0.08)', color: 'var(--accent)', border: '1px solid rgba(45,165,212,0.18)' }}>
                        {job.file_type}
                      </span>
                      <span className="text-[10px] font-mono" style={{ color: 'var(--text-3)' }}>{formatBytes(job.size_kb)}</span>
                      {job.findings_count > 0 && (
                        <span className="text-[10px] font-bold" style={{ color: risk.text }}>
                          {job.findings_count} findings
                        </span>
                      )}
                    </div>
                    <p className="text-[10px] font-mono mt-1" style={{ color: 'var(--text-3)' }}>{formatDate(job.created_at)}</p>
                  </div>

                  {/* Risk badge */}
                  <div className="flex flex-col items-end gap-2">
                    <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded"
                      style={{ backgroundColor: risk.bg, color: risk.text, border: `1px solid ${risk.border}` }}>
                      {job.risk_level}
                    </span>
                    <button
                      onClick={e => deleteJob(job.job_id, e)}
                      className="w-6 h-6 rounded flex items-center justify-center opacity-0 group-hover:opacity-100 transition-opacity btn-press"
                      style={{ color: 'var(--text-3)' }}
                      onMouseEnter={e => (e.currentTarget.style.color = 'var(--danger)')}
                      onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-3)')}
                    >
                      <Trash2 className="w-3.5 h-3.5" strokeWidth={1.5} />
                    </button>
                  </div>

                  <ChevronRight className="w-4 h-4 shrink-0 transition-transform"
                    style={{ color: 'var(--text-3)', transform: isSelected ? 'rotate(90deg)' : 'rotate(0deg)' }}
                    strokeWidth={1.5} />
                </motion.button>
              );
            })}
          </AnimatePresence>
        </div>
      </div>

      {/* ── Right: Job detail ── */}
      <div className="flex-1 overflow-y-auto">
        <AnimatePresence mode="wait">
          {!selectedJob ? (
            <motion.div
              key="empty"
              className="h-full flex flex-col items-center justify-center gap-4 text-center"
              initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
            >
              <FileSearch className="w-12 h-12" style={{ color: 'var(--text-3)' }} strokeWidth={1} />
              <div>
                <p className="text-sm font-semibold" style={{ color: 'var(--text-2)' }}>Select an analysis to view details</p>
                <p className="text-xs mt-1" style={{ color: 'var(--text-3)' }}>Click any entry from the history list on the left.</p>
              </div>
            </motion.div>
          ) : (
            <motion.div
              key={selectedJob.job_id}
              className="p-8"
              initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}
              transition={SPRING}
            >
              <JobDetail job={selectedJob} />
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </div>
  );
}

/* ─── Job detail panel ─────────────────────────────────── */
function JobDetail({ job }: { job: JobSummary }) {
  const risk = getRisk(job.risk_level);

  return (
    <div className="max-w-2xl">
      {/* Header */}
      <div className="mb-8">
        <div className="flex items-center gap-3 mb-3">
          <div className="w-12 h-12 rounded-xl flex items-center justify-center"
            style={{ backgroundColor: risk.bg, border: `1px solid ${risk.border}`, color: risk.text }}>
            {risk.icon}
          </div>
          <div>
            <h2 className="text-xl font-black" style={{ color: 'var(--text-1)' }}>{job.filename}</h2>
            <p className="text-xs font-mono" style={{ color: 'var(--text-3)' }}>{formatDate(job.created_at)}</p>
          </div>
        </div>
      </div>

      {/* Stats grid */}
      <div className="grid grid-cols-2 gap-4 mb-8">
        {[
          { label: 'File Type',    value: job.file_type },
          { label: 'Size',         value: formatBytes(job.size_kb) },
          { label: 'Risk Level',   value: job.risk_level.toUpperCase(), style: { color: risk.text } },
          { label: 'Findings',     value: String(job.findings_count), style: { color: job.findings_count > 0 ? 'var(--danger)' : 'var(--ok)' } },
          { label: 'Status',       value: job.status },
          { label: 'Duration',     value: formatDuration(job.created_at, job.finished_at) },
        ].map(({ label, value, style }) => (
          <div key={label} className="p-4 rounded-xl" style={{ backgroundColor: 'rgba(11,18,34,0.45)', border: '1px solid var(--border)' }}>
            <p className="text-[10px] font-mono uppercase tracking-widest mb-1.5" style={{ color: 'var(--text-3)' }}>{label}</p>
            <p className="text-base font-bold" style={style ?? { color: 'var(--text-1)' }}>{value}</p>
          </div>
        ))}
      </div>

      {/* SHA-256 */}
      {job.sha256 && (
        <div className="p-4 rounded-xl mb-4" style={{ backgroundColor: 'rgba(11,18,34,0.45)', border: '1px solid var(--border)' }}>
          <p className="text-[10px] font-mono uppercase tracking-widest mb-2" style={{ color: 'var(--text-3)' }}>SHA-256</p>
          <p className="text-[11px] font-mono break-all" style={{ color: 'var(--text-2)' }}>{job.sha256}</p>
        </div>
      )}

      {/* VirusTotal quick link */}
      {job.sha256 && (
        <a
          href={`https://www.virustotal.com/gui/file/${job.sha256}`}
          target="_blank" rel="noreferrer"
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-sm font-semibold transition-all btn-press"
          style={{ backgroundColor: 'rgba(45,165,212,0.08)', color: 'var(--accent)', border: '1px solid rgba(45,165,212,0.22)' }}
          onMouseEnter={e => (e.currentTarget.style.backgroundColor = 'rgba(45,165,212,0.15)')}
          onMouseLeave={e => (e.currentTarget.style.backgroundColor = 'rgba(45,165,212,0.08)')}
        >
          <BarChart3 className="w-4 h-4" strokeWidth={1.5} />
          View on VirusTotal
        </a>
      )}
    </div>
  );
}
