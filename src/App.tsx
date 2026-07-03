import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Shield, Zap, Search, Folder, Clock,
  Activity, AlertTriangle, Network, FileSearch,
  Server, Lock, RefreshCw, HardDrive, CheckCircle2, XCircle, ShieldAlert,
  Brain, Key, Eye, EyeOff, GitBranch, Cpu, Settings, Sparkles, Save,
} from 'lucide-react';
import { useJobStore } from './hooks/useJobStore';
import { useAnalysis } from './hooks/useAnalysis';
import { invoke } from '@tauri-apps/api/core';
import { open as openDialog } from '@tauri-apps/plugin-dialog';
import Dashboard from './components/Dashboard';
import HistoryView from './components/HistoryView';
import TelemetryView from './components/TelemetryView';

/* ─── Spring presets ──────────────────────────────────────────── */
const SPRING = { type: 'spring' as const, stiffness: 260, damping: 24 };
const SPRING_SNAPPY = { type: 'spring' as const, stiffness: 400, damping: 32 };

const staggerContainer = {
  hidden: {},
  visible: { transition: { staggerChildren: 0.09, delayChildren: 0.08 } },
};

const fadeUp = {
  hidden: { opacity: 0, y: 18 },
  visible: { opacity: 1, y: 0, transition: SPRING },
};

/* ─── LLM settings type ───────────────────────────────────────── */
type LlmProvider = 'gemini' | 'ollama' | 'custom';
interface LlmConfig {
  provider: LlmProvider;
  apiKey: string;
  endpoint: string;
  model: string;
}
const DEFAULT_LLM: LlmConfig = { provider: 'gemini', apiKey: '', endpoint: '', model: '' };
const LLM_KEY = 'alastor_llm_settings';
function loadLlm(): LlmConfig {
  try { return { ...DEFAULT_LLM, ...JSON.parse(localStorage.getItem(LLM_KEY) || '{}') }; } catch { return DEFAULT_LLM; }
}
function saveLlm(cfg: LlmConfig) { localStorage.setItem(LLM_KEY, JSON.stringify(cfg)); }

/* ─── Tabs ────────────────────────────────────────────────────── */
const TABS = ['Analysis', 'History', 'Telemetry', 'System'] as const;
type Tab = (typeof TABS)[number];

/* ─── Analysis types ──────────────────────────────────────────── */
export type AnalysisMode = 'static' | 'dynamic' | 'full';

type IsolationProviderKind =
  | 'auto'
  | 'vmware'
  | 'kvm'
  | 'hyperv'
  | 'windowsSandbox'
  | 'firejail'
  | 'gvisor';

interface IsolationProfile {
  provider?: IsolationProviderKind;
  vmConfigPath?: string;
  vmName?: string;
  snapshotName?: string;
  guestUsername?: string;
  guestPasswordEnv?: string;
  guestStagingDir?: string;
  guestResultsDir?: string;
  guestCommand?: string;
  timeoutSecs?: number;
  allowContainerFallback?: boolean;
  randomizeFingerprint?: boolean;
}

interface ProviderStatus {
  kind: IsolationProviderKind;
  label: string;
  available: boolean;
  binary?: string | null;
  requiresConfig: boolean;
  fallback: boolean;
  detail: string;
}

interface IsolationPreflight {
  hostOs: string;
  dynamicReady: boolean;
  recommendedProvider?: IsolationProviderKind | null;
  providers: ProviderStatus[];
  warnings: string[];
}

interface SystemInfo {
  os: string;
  os_version: string;
  arch: string;
  sandbox_mode: string;
  features: string[];
  jobs_analyzed: number;
  alastor_version: string;
}

const DEFAULT_ISOLATION_PROFILE: IsolationProfile = {
  provider: 'auto',
  timeoutSecs: 300,
  allowContainerFallback: true,
  randomizeFingerprint: true,
};

/* ─── App Shell ───────────────────────────────────────────────── */
export default function App() {
  const [activeTab, setActiveTab] = useState<Tab>('Analysis');
  const [time, setTime] = useState('');
  const [filePath, setFilePath] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [analysisMode, setAnalysisMode] = useState<AnalysisMode>('static');
  const [isolationProfile, setIsolationProfile] = useState<IsolationProfile>(DEFAULT_ISOLATION_PROFILE);
  const [isolationPreflight, setIsolationPreflight] = useState<IsolationPreflight | null>(null);
  const [systemInfo, setSystemInfo] = useState<SystemInfo | null>(null);
  const [isPreflightLoading, setIsPreflightLoading] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const { currentJobId, setCurrentJobId } = useJobStore();
  const analysisState = useAnalysis(currentJobId);

  // Clock
  useEffect(() => {
    const tick = () => setTime(new Date().toTimeString().slice(0, 8));
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);

  // Preflight on mount
  useEffect(() => {
    let mounted = true;
    const load = async () => {
      setIsPreflightLoading(true);
      try {
        const [preflight, sysInfo] = await Promise.all([
          invoke<IsolationPreflight>('preflight_isolation'),
          invoke<SystemInfo>('get_system_info').catch(err => {
            console.error('get_system_info error:', err);
            return null;
          }),
        ]);
        if (mounted) {
          setIsolationPreflight(preflight);
          if (sysInfo) setSystemInfo(sysInfo);
        }
      } catch (err) {
        console.error('preflight error:', err);
      } finally {
        if (mounted) setIsPreflightLoading(false);
      }
    };
    load();
    return () => { mounted = false; };
  }, []);

  const refreshIsolationPreflight = async () => {
    setIsPreflightLoading(true);
    try {
      const [preflight, sysInfo] = await Promise.all([
        invoke<IsolationPreflight>('preflight_isolation'),
        invoke<SystemInfo>('get_system_info').catch(() => null),
      ]);
      setIsolationPreflight(preflight);
      if (sysInfo) setSystemInfo(sysInfo);
      setSubmitError(null);
    } catch (err) {
      const msg = typeof err === 'string' ? err : String(err);
      setSubmitError(msg);
    } finally {
      setIsPreflightLoading(false);
    }
  };

  const handleBrowse = async () => {
    try {
      const selected = await openDialog({
        multiple: false,
        title: 'Select target file',
        filters: [
          { name: 'All Supported Files', extensions: ['exe', 'dll', 'sys', 'bin', 'elf', 'sh', 'py', 'vbs', 'bat', 'ps1', 'zip', 'rar', '7z', 'tar', 'gz', 'pdf', 'doc', 'docx', 'xls', 'xlsx'] },
          { name: 'Executables', extensions: ['exe', 'dll', 'sys', 'bin', 'elf', 'sh', 'py', 'vbs', 'bat', 'ps1'] },
          { name: 'Archives', extensions: ['zip', 'rar', '7z', 'tar', 'gz'] },
          { name: 'Documents', extensions: ['pdf', 'doc', 'docx', 'xls', 'xlsx'] },
          { name: 'All Files', extensions: ['*'] },
        ],
      });
      if (selected && typeof selected === 'string') {
        setFilePath(selected);
        setSubmitError(null);
      }
    } catch (err) {
      console.error('Browse error:', err);
    }
  };

  const handleBrowseVmConfig = async () => {
    try {
      const selected = await openDialog({
        multiple: false,
        title: 'Select VM configuration',
        filters: [
          { name: 'VMware / KVM configs', extensions: ['vmx', 'xml'] },
          { name: 'VMware VMX', extensions: ['vmx'] },
          { name: 'KVM libvirt XML', extensions: ['xml'] },
          { name: 'All Files', extensions: ['*'] },
        ],
      });
      if (selected && typeof selected === 'string') {
        setIsolationProfile((current) => ({ ...current, vmConfigPath: selected }));
      }
    } catch (err) {
      console.error('VM config browse error:', err);
    }
  };

  const handleExecute = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!filePath) return;
    setIsSubmitting(true);
    setSubmitError(null);
    try {
      const jobId = await invoke<string>('submit_job', {
        filePath,
        analysisType: analysisMode,
        isolation: analysisMode === 'static' ? undefined : isolationProfile,
      });
      setCurrentJobId(jobId);
      setActiveTab('Analysis');
    } catch (err) {
      const msg = typeof err === 'string' ? err : String(err);
      setSubmitError(msg);
      console.error('submit_job error:', err);
    } finally {
      setIsSubmitting(false);
    }
  };

  // Determine status bar state
  const isRunning = !!currentJobId && !!analysisState.status && analysisState.status !== 'Done' && analysisState.status !== 'Error';
  const statusLabel = !currentJobId ? 'Standby'
    : analysisState.status === 'Done' ? 'Done'
    : analysisState.status === 'Error' ? 'Error'
    : analysisState.status ?? 'Standby';
  const statusColor = !currentJobId ? 'var(--ok)'
    : analysisState.status === 'Error' ? 'var(--danger)'
    : analysisState.status === 'Done' ? 'var(--ok)'
    : 'var(--accent)';

  return (
    <div className="flex flex-col h-full font-sans relative" style={{ backgroundColor: 'var(--void)', color: 'var(--text-1)' }}>

      {/* ── Header ─────────────────────────────────── */}
      <header
        className="h-14 flex items-center justify-between px-6 shrink-0 backdrop-blur-xl relative z-20"
        style={{
          backgroundColor: 'rgba(11, 18, 34, 0.72)',
          borderBottom: '1px solid var(--border)',
          boxShadow: 'inset 0 -1px 0 rgba(255,255,255,0.03)',
        }}
      >
        {/* Brand */}
        <div className="flex items-center gap-3">
          <Shield className="w-5 h-5" style={{ color: 'var(--accent)' }} strokeWidth={1.5} />
          <span className="text-sm font-bold tracking-[0.18em] uppercase" style={{ color: 'var(--text-1)' }}>
            Alastor
          </span>
          <span
            className="text-[10px] font-mono px-1.5 py-0.5 rounded uppercase tracking-widest"
            style={{ color: 'var(--text-3)', border: '1px solid var(--border-hi)' }}
          >
            v{systemInfo?.alastor_version || '2.1'}
          </span>
        </div>

        {/* Nav tabs */}
        <nav className="flex items-center gap-0.5 p-1 rounded-lg" style={{ backgroundColor: 'var(--surface)', border: '1px solid var(--border)' }}>
          {TABS.map((tab) => (
            <button
              key={tab}
              id={`nav-${tab.toLowerCase()}`}
              onClick={() => setActiveTab(tab)}
              className="relative px-4 py-1.5 text-[11px] font-semibold tracking-wider rounded-md transition-colors"
            >
              <span className="relative z-10" style={{ color: activeTab === tab ? 'var(--text-1)' : 'var(--text-3)' }}>
                {tab.toUpperCase()}
              </span>
              {activeTab === tab && (
                <motion.div
                  layoutId="navPill"
                  className="absolute inset-0 rounded-md"
                  style={{
                    backgroundColor: 'var(--accent-dim)',
                    border: '1px solid rgba(45, 165, 212, 0.22)',
                    boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.06)',
                  }}
                  transition={SPRING_SNAPPY}
                />
              )}
            </button>
          ))}
        </nav>

        {/* Clock */}
        <span className="text-[11px] font-mono tabular-nums" style={{ color: 'var(--text-3)' }}>
          {time}
        </span>
      </header>

      {/* ── Main content ───────────────────────────── */}
      <main className="flex-1 overflow-hidden relative z-10">
        {activeTab === 'Analysis' && !currentJobId && (
          <HeroView
            filePath={filePath}
            setFilePath={setFilePath}
            isSubmitting={isSubmitting}
            analysisMode={analysisMode}
            setAnalysisMode={setAnalysisMode}
            isolationProfile={isolationProfile}
            setIsolationProfile={setIsolationProfile}
            isolationPreflight={isolationPreflight}
            isPreflightLoading={isPreflightLoading}
            submitError={submitError}
            onBrowse={handleBrowse}
            onBrowseVmConfig={handleBrowseVmConfig}
            onRefreshPreflight={refreshIsolationPreflight}
            onSubmit={handleExecute}
          />
        )}
        {activeTab === 'Analysis' && currentJobId && <Dashboard state={analysisState} />}
        {activeTab === 'History' && <HistoryView />}
        {activeTab === 'Telemetry' && <TelemetryView analysisState={analysisState} />}
        {activeTab === 'System' && <SystemView info={systemInfo} />}
      </main>

      {/* ── Status Bar ─────────────────────────────── */}
      <footer
        className="h-9 flex items-center justify-between px-6 shrink-0 relative z-20"
        style={{ backgroundColor: 'var(--surface)', borderTop: '1px solid var(--border)' }}
      >
        <div className="flex items-center gap-5">
          <div className="flex items-center gap-2">
            <div
              className={`w-2 h-2 rounded-full ${isRunning ? 'status-pulse' : ''}`}
              style={{ backgroundColor: statusColor }}
            />
            <span className="text-[10px] font-semibold uppercase tracking-widest" style={{ color: statusColor }}>
              {statusLabel}
            </span>
          </div>

          <div className="w-px h-3" style={{ backgroundColor: 'var(--border)' }} />

          <MiniBar label="Findings" pct={Math.min(analysisState.findings.length * 10, 100)} color="var(--danger)" suffix={String(analysisState.findings.length)} />

          {analysisState.imports.length > 0 && (
            <>
              <div className="w-px h-3" style={{ backgroundColor: 'var(--border)' }} />
              <MiniBar label="Imports" pct={Math.min(analysisState.imports.length, 100)} color="var(--accent)" suffix={String(analysisState.imports.length)} />
            </>
          )}

          {analysisState.threatIntel.length > 0 && (
            <>
              <div className="w-px h-3" style={{ backgroundColor: 'var(--border)' }} />
              <span className="text-[10px] font-mono uppercase tracking-widest" style={{
                color: analysisState.threatIntel.some(t => t.verdict === 'malicious') ? 'var(--danger)' : 'var(--ok)',
              }}>
                {analysisState.threatIntel.some(t => t.verdict === 'malicious') ? '⚠ Malicious' : '✓ Clean'}
              </span>
            </>
          )}
        </div>

        {currentJobId && (
          <button
            id="btn-clear"
            onClick={() => setCurrentJobId(null)}
            className="text-[10px] font-mono uppercase tracking-wider btn-press transition-colors"
            style={{ color: 'var(--text-3)' }}
            onMouseEnter={(e) => (e.currentTarget.style.color = 'var(--danger)')}
            onMouseLeave={(e) => (e.currentTarget.style.color = 'var(--text-3)')}
          >
            ✕ Clear Session
          </button>
        )}
      </footer>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════
   HERO VIEW
   ═══════════════════════════════════════════════════════════════════ */
interface HeroProps {
  filePath: string;
  setFilePath: (v: string) => void;
  isSubmitting: boolean;
  analysisMode: AnalysisMode;
  setAnalysisMode: (m: AnalysisMode) => void;
  isolationProfile: IsolationProfile;
  setIsolationProfile: React.Dispatch<React.SetStateAction<IsolationProfile>>;
  isolationPreflight: IsolationPreflight | null;
  isPreflightLoading: boolean;
  submitError: string | null;
  onBrowse: () => void;
  onBrowseVmConfig: () => void;
  onRefreshPreflight: () => void;
  onSubmit: (e: React.FormEvent) => void;
}

function HeroView({
  filePath, setFilePath, isSubmitting, analysisMode, setAnalysisMode,
  isolationProfile, setIsolationProfile, isolationPreflight,
  isPreflightLoading, submitError, onBrowse, onBrowseVmConfig,
  onRefreshPreflight, onSubmit,
}: HeroProps) {
  const isolationRequired = analysisMode !== 'static';
  const isolationUnavailable = isolationRequired && isolationPreflight && !isolationPreflight.dynamicReady;

  return (
    <div className="h-full grid grid-cols-1 lg:grid-cols-[1fr_380px]">

      {/* ── Left ─────────────────────────────── */}
      <motion.div
        className="flex flex-col justify-center px-8 lg:px-16 py-10"
        variants={staggerContainer}
        initial="hidden"
        animate="visible"
      >
        {/* Badge */}
        <motion.div variants={fadeUp} className="mb-8">
          <span
            className="inline-flex items-center gap-2 text-[10px] font-mono font-semibold px-3 py-1.5 rounded-full uppercase tracking-[0.12em]"
            style={{
              color: 'var(--accent)',
              backgroundColor: 'var(--accent-lo)',
              border: '1px solid rgba(45, 165, 212, 0.2)',
            }}
          >
            <span className="w-1.5 h-1.5 rounded-full status-pulse" style={{ backgroundColor: 'var(--accent)' }} />
            Isolated Analysis Engine · Standby
          </span>
        </motion.div>

        {/* Headline */}
        <motion.h1
          variants={fadeUp}
          className="text-4xl md:text-5xl font-black tracking-tighter leading-[1.05] mb-5"
          style={{ color: 'var(--text-1)' }}
        >
          Dissect.{'\n'}
          <span style={{ color: 'var(--accent)' }}>Expose.</span>
          <br />Neutralize.
        </motion.h1>

        {/* Description */}
        <motion.p
          variants={fadeUp}
          className="text-base leading-relaxed max-w-[54ch] mb-6"
          style={{ color: 'var(--text-2)' }}
        >
          Deep static analysis with PE/ELF parsing, YARA-lite rules, import risk classification,
          string IOC extraction, and VirusTotal threat intel. Dynamic execution is forced through
          a disposable VM or controlled sandbox.
        </motion.p>

        {/* ── Analysis Mode Toggle ─────────── */}
        <motion.div variants={fadeUp} className="mb-8">
          <p className="text-[10px] font-mono uppercase tracking-widest mb-2.5" style={{ color: 'var(--text-3)' }}>
            Analysis Mode
          </p>
          <div
            className="inline-flex items-center gap-1 p-1 rounded-xl"
            style={{ backgroundColor: 'var(--surface)', border: '1px solid var(--border)' }}
          >
            {([
              { value: 'static',  label: 'Static',       hint: 'PE/ELF deep parse, entropy, hashes, YARA, threat intel' },
              { value: 'dynamic', label: 'Dynamic Safe',  hint: 'Isolated VM/container execution' },
              { value: 'full',    label: 'Full',          hint: 'Static + isolated dynamic' },
            ] as { value: AnalysisMode; label: string; hint: string }[]).map((m) => (
              <button
                key={m.value}
                id={`mode-${m.value}`}
                title={m.hint}
                onClick={() => setAnalysisMode(m.value)}
                className="relative px-5 py-2 rounded-lg text-[11px] font-bold uppercase tracking-widest transition-colors"
                style={{ color: analysisMode === m.value ? 'var(--text-1)' : 'var(--text-3)' }}
              >
                {analysisMode === m.value && (
                  <motion.div
                    layoutId="modePill"
                    className="absolute inset-0 rounded-lg"
                    style={{
                      backgroundColor: 'var(--accent-dim)',
                      border: '1px solid rgba(45, 165, 212, 0.28)',
                      boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.06)',
                    }}
                    transition={SPRING_SNAPPY}
                  />
                )}
                <span className="relative z-10">{m.label}</span>
              </button>
            ))}
          </div>
          <p className="mt-2 text-[11px] font-mono" style={{ color: 'var(--text-3)' }}>
            {analysisMode === 'static'  && 'PE/ELF headers, imports, sections, strings, YARA-lite, VirusTotal + MalwareBazaar.'}
            {analysisMode === 'dynamic' && 'Executes only through an isolated disposable environment.'}
            {analysisMode === 'full'    && 'Deep static scan plus isolated dynamic execution. Bare-metal is blocked.'}
          </p>
        </motion.div>

        <IsolationPanel
          mode={analysisMode}
          profile={isolationProfile}
          setProfile={setIsolationProfile}
          preflight={isolationPreflight}
          loading={isPreflightLoading}
          onBrowseVmConfig={onBrowseVmConfig}
          onRefreshPreflight={onRefreshPreflight}
        />

        {/* Input */}
        <motion.form variants={fadeUp} onSubmit={onSubmit} className="w-full max-w-2xl">
          <div className="gradient-border">
            <div
              className="flex items-center rounded-2xl overflow-hidden input-ring backdrop-blur-md"
              style={{ backgroundColor: 'rgba(6, 10, 18, 0.88)', border: '1px solid var(--border)' }}
            >
              <div className="pl-5 pr-3" style={{ color: 'var(--text-3)' }}>
                <Search className="w-[18px] h-[18px]" strokeWidth={1.5} />
              </div>

              <input
                id="file-input"
                type="text"
                value={filePath}
                onChange={(e) => setFilePath(e.target.value)}
                placeholder="Target path, e.g. C:\suspect.exe"
                className="w-full bg-transparent font-mono text-sm py-4 focus:outline-none tracking-wide"
                style={{ color: 'var(--text-1)', caretColor: 'var(--accent)' }}
              />

              <button
                id="btn-browse"
                type="button"
                title="Browse for file"
                onClick={onBrowse}
                className="p-4 transition-colors btn-press"
                style={{ color: 'var(--text-3)', borderLeft: '1px solid var(--border)' }}
                onMouseEnter={(e) => (e.currentTarget.style.color = 'var(--text-1)')}
                onMouseLeave={(e) => (e.currentTarget.style.color = 'var(--text-3)')}
              >
                <Folder className="w-4 h-4" strokeWidth={1.5} />
              </button>

              <motion.button
                id="btn-execute"
                type="submit"
                disabled={isSubmitting || !filePath || !!isolationUnavailable}
                whileHover={{ scale: 1.02 }}
                whileTap={{ scale: 0.97 }}
                className="m-1.5 py-3 px-7 rounded-xl flex items-center gap-2 text-xs font-bold uppercase tracking-widest shrink-0 transition-all disabled:opacity-40 disabled:cursor-not-allowed"
                style={{
                  color: 'var(--accent)',
                  backgroundColor: 'var(--accent-dim)',
                  border: '1px solid rgba(45, 165, 212, 0.35)',
                  boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.06)',
                }}
              >
                {isSubmitting ? (
                  <div className="w-4 h-4 border-2 rounded-full animate-spin" style={{ borderColor: 'var(--accent)', borderTopColor: 'transparent' }} />
                ) : (
                  <Zap className="w-4 h-4" strokeWidth={1.5} />
                )}
                {isSubmitting ? 'Init...' : isolationRequired ? 'Analyze in Isolation' : 'Run Static'}
              </motion.button>
            </div>
          </div>

          {submitError && (
            <motion.p
              initial={{ opacity: 0, y: -4 }}
              animate={{ opacity: 1, y: 0 }}
              className="mt-2 text-[11px] font-mono px-1"
              style={{ color: 'var(--danger)' }}
            >
              Error: {submitError}
            </motion.p>
          )}

          <p className="mt-3 text-[11px] font-mono" style={{ color: 'var(--text-3)' }}>
            Never run Dynamic or Full analysis on bare metal. Isolation is enforced by the backend.
          </p>
        </motion.form>
      </motion.div>

      {/* ── Right: Capabilities panel ────────────── */}
      <motion.aside
        className="hidden lg:flex flex-col justify-center p-8 gap-4"
        style={{ borderLeft: '1px solid var(--border)' }}
        initial={{ opacity: 0, x: 24 }}
        animate={{ opacity: 1, x: 0 }}
        transition={{ duration: 0.5, delay: 0.25, ease: [0.16, 1, 0.3, 1] }}
      >
        <p className="text-[10px] font-mono uppercase tracking-widest mb-1" style={{ color: 'var(--text-3)' }}>
          Engine Capabilities
        </p>

        {CAPS.map((c) => (
          <div
            key={c.label}
            className="cap-card flex items-start gap-4 p-4 rounded-xl"
            style={{
              border: '1px solid var(--border)',
              backgroundColor: 'rgba(11, 18, 34, 0.45)',
              boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.03)',
            }}
          >
            <div
              className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0"
              style={{ backgroundColor: c.bg }}
            >
              <c.icon className="w-4 h-4" style={{ color: c.fg }} strokeWidth={1.5} />
            </div>
            <div>
              <p className="text-sm font-semibold mb-0.5" style={{ color: 'var(--text-1)' }}>{c.label}</p>
              <p className="text-[11px] leading-snug" style={{ color: 'var(--text-3)' }}>{c.desc}</p>
            </div>
          </div>
        ))}
      </motion.aside>
    </div>
  );
}

/* ─── Capability data ─────────────────────────────────────────── */
interface IsolationPanelProps {
  mode: AnalysisMode;
  profile: IsolationProfile;
  setProfile: React.Dispatch<React.SetStateAction<IsolationProfile>>;
  preflight: IsolationPreflight | null;
  loading: boolean;
  onBrowseVmConfig: () => void;
  onRefreshPreflight: () => void;
}

const PROVIDER_OPTIONS: { value: IsolationProviderKind; label: string }[] = [
  { value: 'auto', label: 'Auto' },
  { value: 'vmware', label: 'VMware .vmx' },
  { value: 'kvm', label: 'KVM XML' },
  { value: 'hyperv', label: 'Hyper-V' },
  { value: 'windowsSandbox', label: 'Windows Sandbox' },
  { value: 'firejail', label: 'Firejail' },
  { value: 'gvisor', label: 'gVisor' },
];

function IsolationPanel({
  mode, profile, setProfile, preflight, loading,
  onBrowseVmConfig, onRefreshPreflight,
}: IsolationPanelProps) {
  if (mode === 'static') return null;

  const detected = preflight?.providers.filter((provider) => provider.available) ?? [];
  const unavailable = preflight && !preflight.dynamicReady;
  const updateProfile = (patch: Partial<IsolationProfile>) => {
    setProfile((current) => ({ ...current, ...patch }));
  };

  return (
    <motion.div
      variants={fadeUp}
      className="mb-7 w-full max-w-2xl rounded-xl p-4"
      style={{
        backgroundColor: 'rgba(212, 149, 42, 0.05)',
        border: '1px solid rgba(212, 149, 42, 0.24)',
        boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.04)',
      }}
    >
      <div className="flex items-start justify-between gap-4 mb-4">
        <div className="flex items-start gap-3">
          <ShieldAlert className="w-5 h-5 mt-0.5 shrink-0" style={{ color: 'var(--warn)' }} strokeWidth={1.5} />
          <div>
            <p className="text-xs font-bold uppercase tracking-widest" style={{ color: 'var(--warn)' }}>
              Forced Isolation
            </p>
            <p className="text-[12px] leading-relaxed mt-1" style={{ color: 'var(--text-2)' }}>
              Dynamic and Full modes will not execute on the host OS. Configure a clean VM snapshot or approved fallback.
            </p>
          </div>
        </div>
        <button
          type="button"
          title="Refresh isolation preflight"
          onClick={onRefreshPreflight}
          className="w-8 h-8 rounded-lg flex items-center justify-center btn-press shrink-0"
          style={{ color: 'var(--text-2)', border: '1px solid var(--border)', backgroundColor: 'rgba(11,18,34,0.52)' }}
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <FieldShell label="Provider" icon={<Server strokeWidth={1.5} />}>
          <select
            value={profile.provider ?? 'auto'}
            onChange={(e) => updateProfile({ provider: e.target.value as IsolationProviderKind })}
            className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
            style={{ color: 'var(--text-1)' }}
          >
            {PROVIDER_OPTIONS.map((provider) => (
              <option key={provider.value} value={provider.value}>{provider.label}</option>
            ))}
          </select>
        </FieldShell>

        <FieldShell label="Timeout" icon={<Clock strokeWidth={1.5} />}>
          <input
            type="number" min={30} max={1800}
            value={profile.timeoutSecs ?? 300}
            onChange={(e) => updateProfile({ timeoutSecs: Number(e.target.value) })}
            className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
            style={{ color: 'var(--text-1)' }}
          />
        </FieldShell>

        <FieldShell label="VM Config" icon={<HardDrive strokeWidth={1.5} />} wide>
          <div className="flex items-center gap-2">
            <input
              value={profile.vmConfigPath ?? ''}
              onChange={(e) => updateProfile({ vmConfigPath: e.target.value })}
              placeholder=".vmx or .xml"
              className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
              style={{ color: 'var(--text-1)' }}
            />
            <button
              type="button"
              title="Browse VM configuration"
              onClick={onBrowseVmConfig}
              className="w-7 h-7 rounded-md flex items-center justify-center btn-press shrink-0"
              style={{ color: 'var(--text-3)', border: '1px solid var(--border)' }}
            >
              <Folder className="w-3.5 h-3.5" strokeWidth={1.5} />
            </button>
          </div>
        </FieldShell>

        <FieldShell label="VM Name" icon={<Server strokeWidth={1.5} />}>
          <input
            value={profile.vmName ?? ''}
            onChange={(e) => updateProfile({ vmName: e.target.value })}
            placeholder="Hyper-V or libvirt domain"
            className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
            style={{ color: 'var(--text-1)' }}
          />
        </FieldShell>

        <FieldShell label="Snapshot" icon={<RefreshCw strokeWidth={1.5} />}>
          <input
            value={profile.snapshotName ?? ''}
            onChange={(e) => updateProfile({ snapshotName: e.target.value })}
            placeholder="clean-baseline"
            className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
            style={{ color: 'var(--text-1)' }}
          />
        </FieldShell>

        <FieldShell label="Guest User" icon={<Lock strokeWidth={1.5} />}>
          <input
            value={profile.guestUsername ?? ''}
            onChange={(e) => updateProfile({ guestUsername: e.target.value })}
            placeholder="analyst"
            className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
            style={{ color: 'var(--text-1)' }}
          />
        </FieldShell>

        <FieldShell label="Password Env" icon={<Lock strokeWidth={1.5} />}>
          <input
            value={profile.guestPasswordEnv ?? ''}
            onChange={(e) => updateProfile({ guestPasswordEnv: e.target.value })}
            placeholder="ALASTOR_GUEST_PASSWORD"
            className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
            style={{ color: 'var(--text-1)' }}
          />
        </FieldShell>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-2">
        {(detected.length ? detected : preflight?.providers ?? []).map((provider) => (
          <span
            key={provider.kind}
            className="inline-flex items-center gap-1.5 text-[10px] font-mono px-2 py-1 rounded-md"
            style={{
              color: provider.available ? 'var(--ok)' : 'var(--text-3)',
              border: `1px solid ${provider.available ? 'rgba(46,196,134,0.24)' : 'var(--border)'}`,
              backgroundColor: provider.available ? 'rgba(46,196,134,0.06)' : 'rgba(80,100,140,0.04)',
            }}
            title={provider.detail}
          >
            {provider.available ? <CheckCircle2 className="w-3 h-3" /> : <XCircle className="w-3 h-3" />}
            {provider.label}
          </span>
        ))}
        {unavailable && (
          <span className="text-[10px] font-mono" style={{ color: 'var(--danger)' }}>
            No isolation backend detected.
          </span>
        )}
      </div>
    </motion.div>
  );
}

function FieldShell({ label, icon, children, wide }: { label: string; icon: React.ReactNode; children: React.ReactNode; wide?: boolean }) {
  return (
    <label className={wide ? 'md:col-span-2' : ''}>
      <span className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-widest mb-1.5" style={{ color: 'var(--text-3)' }}>
        <span className="w-3.5 h-3.5">{icon}</span>
        {label}
      </span>
      <span
        className="block rounded-lg px-3 py-2"
        style={{ backgroundColor: 'rgba(6,10,18,0.66)', border: '1px solid var(--border)' }}
      >
        {children}
      </span>
    </label>
  );
}

const CAPS = [
  {
    icon: FileSearch,
    label: 'Deep Static Engine',
    desc: 'PE/ELF full parse: imports, sections, entropy, disasm, YARA-lite (10+ rules).',
    bg: 'rgba(45, 165, 212, 0.08)', fg: 'var(--accent)',
  },
  {
    icon: Activity,
    label: 'Threat Intelligence',
    desc: 'VirusTotal + MalwareBazaar hash lookups. Family, tags, detection ratio.',
    bg: 'rgba(46, 196, 134, 0.08)', fg: 'var(--ok)',
  },
  {
    icon: AlertTriangle,
    label: 'Heuristic Engine',
    desc: 'Behavioral scoring across MITRE ATT&CK technique signatures.',
    bg: 'rgba(212, 71, 92, 0.08)', fg: 'var(--danger)',
  },
  {
    icon: Network,
    label: 'Isolation Policy',
    desc: 'Dynamic runs forced through disposable VM. Windows Sandbox auto-detected.',
    bg: 'rgba(212, 149, 42, 0.08)', fg: 'var(--warn)',
  },
  {
    icon: GitBranch,
    label: 'IDA-Style Graph View',
    desc: 'CFG basic blocks, API call proximity graph, behavior timeline + AI insight.',
    bg: 'rgba(168, 85, 247, 0.08)', fg: '#a855f7',
  },
  {
    icon: Brain,
    label: 'AI Threat Analysis',
    desc: 'LLM-powered security assessment via Gemini, Ollama or custom endpoint.',
    bg: 'rgba(236, 72, 153, 0.08)', fg: '#ec4899',
  },
];

/* ─── MiniBar ─────────────────────────────────────────────────── */
function MiniBar({ label, pct, color, suffix }: { label: string; pct: number; color: string; suffix?: string }) {
  return (
    <div className="flex items-center gap-2">
      <span className="text-[10px] font-mono uppercase" style={{ color: 'var(--text-3)' }}>{label}</span>
      <div className="w-16 h-1 rounded-full overflow-hidden" style={{ backgroundColor: 'var(--border)' }}>
        <div className="h-full rounded-full transition-all" style={{ width: `${Math.min(pct, 100)}%`, backgroundColor: color }} />
      </div>
      <span className="text-[10px] font-mono" style={{ color: 'var(--text-2)' }}>{suffix ?? `${pct}%`}</span>
    </div>
  );
}

/* ─── SystemView ─────────────────────────────────────────────── */
function SystemView({ info }: { info: SystemInfo | null }) {
  const [llm, setLlm] = useState<LlmConfig>(loadLlm);
  const [showKey, setShowKey] = useState(false);
  const [saved, setSaved] = useState(false);
  const [activeSection, setActiveSection] = useState<'info' | 'llm'>('info');

  const handleSaveLlm = () => {
    saveLlm(llm);
    setSaved(true);
    setTimeout(() => setSaved(false), 2200);
  };

  const PROVIDER_LABELS: Record<LlmProvider, { label: string; placeholder: { endpoint: string; model: string; keyLabel: string } }> = {
    gemini: { label: 'Google Gemini', placeholder: { endpoint: 'https://generativelanguage.googleapis.com/v1beta', model: 'gemini-2.0-flash', keyLabel: 'Gemini API Key' } },
    ollama: { label: 'Ollama (Local)', placeholder: { endpoint: 'http://localhost:11434', model: 'llama3', keyLabel: 'Not required' } },
    custom: { label: 'Custom OpenAI-compat', placeholder: { endpoint: 'https://api.example.com/v1', model: 'gpt-4o', keyLabel: 'API Key' } },
  };
  const prov = PROVIDER_LABELS[llm.provider];

  if (!info) {
    return (
      <div className="h-full flex items-center justify-center">
        <div className="flex flex-col items-center gap-3 text-center">
          <div className="w-8 h-8 border-2 rounded-full animate-spin" style={{ borderColor: 'var(--accent)', borderTopColor: 'transparent' }} />
          <p className="text-sm" style={{ color: 'var(--text-3)' }}>Loading system info...</p>
        </div>
      </div>
    );
  }

  return (
    <motion.div
      className="p-8 lg:p-12 h-full overflow-y-auto"
      variants={staggerContainer}
      initial="hidden"
      animate="visible"
    >
      {/* Header */}
      <motion.div variants={fadeUp} className="mb-8 flex items-start justify-between flex-wrap gap-4">
        <div>
          <span
            className="inline-flex items-center gap-2 text-[10px] font-mono font-semibold px-3 py-1.5 rounded-full uppercase tracking-[0.12em] mb-3"
            style={{ color: 'var(--text-2)', backgroundColor: 'var(--surface)', border: '1px solid var(--border)' }}
          >
            <Server className="w-3.5 h-3.5" />
            Diagnostics &amp; Engine Data
          </span>
          <h2 className="text-3xl font-black tracking-tight" style={{ color: 'var(--text-1)' }}>System &amp; Configuration</h2>
        </div>

        {/* Section switcher */}
        <div className="flex gap-1 p-1 rounded-xl" style={{ backgroundColor: 'var(--surface)', border: '1px solid var(--border)' }}>
          {(['info', 'llm'] as const).map(sec => (
            <button key={sec} onClick={() => setActiveSection(sec)}
              className="relative flex items-center gap-2 px-4 py-2 rounded-lg text-[11px] font-semibold tracking-wide"
            >
              {activeSection === sec && (
                <motion.div layoutId="sysTabPill" className="absolute inset-0 rounded-lg"
                  style={{
                    backgroundColor: sec === 'llm' ? 'rgba(168,85,247,0.15)' : 'var(--accent-dim)',
                    border: `1px solid ${sec === 'llm' ? 'rgba(168,85,247,0.3)' : 'rgba(45,165,212,0.22)'}`,
                  }}
                  transition={{ type: 'spring', stiffness: 400, damping: 32 }}
                />
              )}
              <span className="relative z-10" style={{ color: sec === 'llm' ? (activeSection === sec ? '#a855f7' : 'var(--text-3)') : (activeSection === sec ? 'var(--accent)' : 'var(--text-3)') }}>
                {sec === 'info' ? <Settings className="w-3.5 h-3.5" /> : <Brain className="w-3.5 h-3.5" />}
              </span>
              <span className="relative z-10" style={{ color: activeSection === sec ? 'var(--text-1)' : 'var(--text-3)' }}>
                {sec === 'info' ? 'System Info' : 'AI / LLM Config'}
              </span>
            </button>
          ))}
        </div>
      </motion.div>

      <AnimatePresence mode="wait">
        {activeSection === 'info' ? (
          <motion.div key="info" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5 mb-10">
              <SysCard title="Operating System" value={`${info.os} ${info.os_version !== 'Unknown' ? info.os_version : ''}`} icon={<HardDrive className="w-5 h-5" strokeWidth={1.5} />} />
              <SysCard title="Architecture" value={info.arch} icon={<Cpu className="w-5 h-5" strokeWidth={1.5} />} />
              <SysCard title="Sandbox Target" value={info.sandbox_mode} icon={<Shield className="w-5 h-5" strokeWidth={1.5} />} />
              <SysCard title="Jobs Analyzed" value={info.jobs_analyzed.toString()} icon={<Activity className="w-5 h-5" strokeWidth={1.5} />} />
              <SysCard title="Alastor Version" value={`v${info.alastor_version}`} icon={<CheckCircle2 className="w-5 h-5" strokeWidth={1.5} />} />
              <SysCard title="Engine Status" value="Standby" icon={<Shield className="w-5 h-5" strokeWidth={1.5} />} accent="var(--ok)" />
            </div>

            <div className="max-w-3xl mb-8">
              <h3 className="text-xs font-bold uppercase tracking-widest mb-4" style={{ color: 'var(--text-3)' }}>Enabled Features &amp; Capabilities</h3>
              <div className="flex flex-wrap gap-2.5">
                {info.features.map(f => (
                  <span key={f} className="px-3.5 py-1.5 text-[11px] font-mono rounded-lg tracking-wide"
                    style={{ backgroundColor: 'rgba(46,196,134,0.08)', color: 'var(--ok)', border: '1px solid rgba(46,196,134,0.2)' }}>
                    {f}
                  </span>
                ))}
                {info.features.length === 0 && (
                  <span className="text-sm italic" style={{ color: 'var(--text-3)' }}>No additional capabilities detected.</span>
                )}
              </div>
            </div>

            {/* Graph feature callout */}
            <div className="max-w-3xl p-5 rounded-2xl" style={{ background: 'linear-gradient(135deg, rgba(168,85,247,0.08), rgba(45,165,212,0.05))', border: '1px solid rgba(168,85,247,0.2)' }}>
              <div className="flex items-center gap-3 mb-4">
                <div className="w-9 h-9 rounded-xl flex items-center justify-center" style={{ backgroundColor: 'rgba(168,85,247,0.15)', border: '1px solid rgba(168,85,247,0.3)' }}>
                  <GitBranch className="w-5 h-5" style={{ color: '#a855f7' }} strokeWidth={1.5} />
                </div>
                <div>
                  <p className="text-sm font-bold" style={{ color: 'var(--text-1)' }}>IDA Pro-Style Graph Analysis</p>
                  <p className="text-[11px]" style={{ color: 'var(--text-3)' }}>Available in Dashboard → Graph tab after running analysis</p>
                </div>
              </div>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                {[
                  { icon: <GitBranch className="w-3.5 h-3.5" />, label: 'Control Flow Graph', color: '#2da5d4' },
                  { icon: <Network className="w-3.5 h-3.5" />, label: 'API Call Graph', color: '#2ec482' },
                  { icon: <Activity className="w-3.5 h-3.5" />, label: 'Behavior Timeline', color: '#d4954a' },
                  { icon: <Brain className="w-3.5 h-3.5" />, label: 'AI Insight', color: '#a855f7' },
                ].map(({ icon, label, color }) => (
                  <div key={label} className="flex items-center gap-2 px-3 py-2.5 rounded-xl"
                    style={{ backgroundColor: 'rgba(11,18,34,0.5)', border: '1px solid var(--border)' }}>
                    <span style={{ color }}>{icon}</span>
                    <span className="text-[10px] font-semibold" style={{ color: 'var(--text-2)' }}>{label}</span>
                  </div>
                ))}
              </div>
            </div>
          </motion.div>
        ) : (
          <motion.div key="llm" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}
            className="max-w-2xl"
          >
            <div className="p-6 rounded-2xl mb-6" style={{ background: 'linear-gradient(135deg, rgba(168,85,247,0.07), rgba(45,165,212,0.04))', border: '1px solid rgba(168,85,247,0.2)' }}>
              <div className="flex items-center gap-3 mb-5">
                <div className="w-10 h-10 rounded-xl flex items-center justify-center" style={{ backgroundColor: 'rgba(168,85,247,0.15)', border: '1px solid rgba(168,85,247,0.3)' }}>
                  <Sparkles className="w-5 h-5" style={{ color: '#a855f7' }} strokeWidth={1.5} />
                </div>
                <div>
                  <p className="font-bold" style={{ color: 'var(--text-1)' }}>AI / LLM Configuration</p>
                  <p className="text-xs" style={{ color: 'var(--text-3)' }}>Powers the Graph → AI Insight panel. Settings are saved locally.</p>
                </div>
              </div>

              {/* Provider selector */}
              <div className="mb-5">
                <p className="text-[10px] font-mono uppercase tracking-widest mb-2.5" style={{ color: 'var(--text-3)' }}>Provider</p>
                <div className="flex gap-2">
                  {(['gemini', 'ollama', 'custom'] as LlmProvider[]).map(p => (
                    <button key={p}
                      onClick={() => setLlm(l => ({ ...l, provider: p }))}
                      className="flex-1 py-2.5 rounded-xl text-[11px] font-bold uppercase tracking-wide transition-all"
                      style={{
                        backgroundColor: llm.provider === p ? 'rgba(168,85,247,0.2)' : 'rgba(11,18,34,0.5)',
                        border: `1px solid ${llm.provider === p ? 'rgba(168,85,247,0.5)' : 'var(--border)'}`,
                        color: llm.provider === p ? '#a855f7' : 'var(--text-3)',
                      }}
                    >
                      {p === 'gemini' ? '✦ Gemini' : p === 'ollama' ? '🦙 Ollama' : '⚡ Custom'}
                    </button>
                  ))}
                </div>
                <p className="text-[11px] mt-2 font-mono" style={{ color: 'var(--text-3)' }}>{prov.label}</p>
              </div>

              {/* Fields */}
              <div className="space-y-4">
                <div>
                  <p className="text-[10px] font-mono uppercase tracking-widest mb-1.5 flex items-center gap-1.5" style={{ color: 'var(--text-3)' }}>
                    <Key className="w-3 h-3" />{prov.placeholder.keyLabel}
                  </p>
                  <div className="flex items-center gap-2 rounded-xl px-3 py-2.5" style={{ backgroundColor: 'rgba(6,10,18,0.7)', border: '1px solid var(--border)' }}>
                    <input
                      type={showKey ? 'text' : 'password'}
                      value={llm.apiKey}
                      onChange={e => setLlm(l => ({ ...l, apiKey: e.target.value }))}
                      placeholder={llm.provider === 'ollama' ? 'Not required for local Ollama' : 'Paste API key here...'}
                      disabled={llm.provider === 'ollama'}
                      className="flex-1 bg-transparent font-mono text-sm focus:outline-none"
                      style={{ color: 'var(--text-1)', opacity: llm.provider === 'ollama' ? 0.4 : 1 }}
                    />
                    <button onClick={() => setShowKey(s => !s)} className="p-1 transition-colors" style={{ color: 'var(--text-3)' }}>
                      {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <div>
                  <p className="text-[10px] font-mono uppercase tracking-widest mb-1.5 flex items-center gap-1.5" style={{ color: 'var(--text-3)' }}>
                    <Server className="w-3 h-3" />API Endpoint
                  </p>
                  <div className="rounded-xl px-3 py-2.5" style={{ backgroundColor: 'rgba(6,10,18,0.7)', border: '1px solid var(--border)' }}>
                    <input
                      type="text"
                      value={llm.endpoint}
                      onChange={e => setLlm(l => ({ ...l, endpoint: e.target.value }))}
                      placeholder={prov.placeholder.endpoint}
                      className="w-full bg-transparent font-mono text-sm focus:outline-none"
                      style={{ color: 'var(--text-1)' }}
                    />
                  </div>
                </div>

                <div>
                  <p className="text-[10px] font-mono uppercase tracking-widest mb-1.5 flex items-center gap-1.5" style={{ color: 'var(--text-3)' }}>
                    <Brain className="w-3 h-3" />Model
                  </p>
                  <div className="rounded-xl px-3 py-2.5" style={{ backgroundColor: 'rgba(6,10,18,0.7)', border: '1px solid var(--border)' }}>
                    <input
                      type="text"
                      value={llm.model}
                      onChange={e => setLlm(l => ({ ...l, model: e.target.value }))}
                      placeholder={prov.placeholder.model}
                      className="w-full bg-transparent font-mono text-sm focus:outline-none"
                      style={{ color: 'var(--text-1)' }}
                    />
                  </div>
                </div>
              </div>

              <div className="mt-5 flex items-center gap-3">
                <motion.button
                  onClick={handleSaveLlm}
                  whileHover={{ scale: 1.02 }} whileTap={{ scale: 0.97 }}
                  className="flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-bold transition-all"
                  style={{
                    backgroundColor: saved ? 'rgba(46,196,134,0.15)' : 'rgba(168,85,247,0.15)',
                    border: `1px solid ${saved ? 'rgba(46,196,134,0.4)' : 'rgba(168,85,247,0.4)'}`,
                    color: saved ? 'var(--ok)' : '#a855f7',
                  }}
                >
                  {saved ? <CheckCircle2 className="w-4 h-4" /> : <Save className="w-4 h-4" />}
                  {saved ? 'Saved!' : 'Save Configuration'}
                </motion.button>
                <p className="text-[11px] font-mono" style={{ color: 'var(--text-3)' }}>Stored in browser localStorage</p>
              </div>
            </div>

            <div className="space-y-3">
              <p className="text-xs font-bold uppercase tracking-widest" style={{ color: 'var(--text-3)' }}>Quick Setup</p>
              {[
                { icon: '✦', title: 'Gemini (Cloud)', desc: 'Get a free API key at aistudio.google.com — use model: gemini-2.0-flash', color: '#a855f7' },
                { icon: '🦙', title: 'Ollama (Local, Free)', desc: 'Install Ollama, run: ollama pull llama3. No API key required.', color: '#2da5d4' },
                { icon: '⚡', title: 'Custom OpenAI-compatible', desc: 'Any OpenAI-compat API. Set base URL + key + model name.', color: '#2ec482' },
              ].map(tip => (
                <div key={tip.title} className="flex items-start gap-3 p-4 rounded-xl"
                  style={{ backgroundColor: 'rgba(11,18,34,0.45)', border: '1px solid var(--border)' }}>
                  <span className="text-xl leading-none mt-0.5">{tip.icon}</span>
                  <div>
                    <p className="text-sm font-semibold mb-0.5" style={{ color: 'var(--text-1)' }}>{tip.title}</p>
                    <p className="text-[11px]" style={{ color: 'var(--text-3)' }}>{tip.desc}</p>
                  </div>
                </div>
              ))}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}


function SysCard({ title, value, icon, accent }: { title: string; value: string; icon: React.ReactNode; accent?: string }) {
  return (
    <motion.div
      variants={fadeUp}
      className="p-5 rounded-xl flex flex-col justify-between gap-4"
      style={{
        backgroundColor: 'rgba(11, 18, 34, 0.45)',
        border: '1px solid var(--border)',
        boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.03)',
      }}
    >
      <div className="flex items-center gap-4">
        <div
          className="w-10 h-10 rounded-lg flex items-center justify-center shrink-0"
          style={{ backgroundColor: accent ? `${accent}12` : 'rgba(45, 165, 212, 0.08)', color: accent ?? 'var(--accent)' }}
        >
          {icon}
        </div>
        <div>
          <p className="text-[10px] font-mono uppercase tracking-widest mb-1" style={{ color: 'var(--text-3)' }}>{title}</p>
          <p className="text-lg font-semibold" style={{ color: accent ?? 'var(--text-1)' }}>{value}</p>
        </div>
      </div>
    </motion.div>
  );
}
