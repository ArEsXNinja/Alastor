import { useEffect, useReducer } from 'react';
import { listen, UnlistenFn } from '@tauri-apps/api/event';

export type JobStatus = 'Queued' | 'Bootstrapping' | 'StaticScan' | 'Executing' | 'MemoryDump' | 'Teardown' | 'Done' | 'Error';

export interface LogEvent {
    ts: number;
    level: string;
    msg: string;
}

export interface Finding {
    id: string;
    sev: string;
    category: string;
    title: string;
    detail: string;
    offset: number | null;
}

export interface SyscallEvent {
    ts: number;
    name: string;
    args: string;
    ret: string;
    flagged: boolean;
}

export interface NetworkEvent {
    ts: number;
    direction: string;
    dst: string;
    proto: string;
    blocked: boolean;
}

export interface EntropyChart {
    blocks: number[];
}

export interface PeSection {
    name: string;
    virtual_address: number;
    raw_size: number;
    entropy: number;
    characteristics: string;
    flagged: boolean;
    flag_reason: string;
}

export interface ImportEntry {
    dll: string;
    function: string;
    risk_category: string;
    risk_score: number;
}

export interface ExportEntry {
    name: string;
    ordinal: number;
    address: number;
}

export interface StringHit {
    offset: number;
    encoding: string;
    value: string;
    flagged: boolean;
    flag_reason: string;
}

export interface DisasmLine {
    offset: number;
    bytes: string;
    mnemonic: string;
    operands: string;
    flagged: boolean;
}

export interface ThreatIntelResult {
    source: string;
    queried_hash: string;
    verdict: string;
    detection_ratio: string;
    malware_family: string | null;
    tags: string[];
    permalink: string | null;
    error: string | null;
}

export interface Job {
    job_id: string;
    filename: string;
    size: number;
    status: JobStatus;
    logs: LogEvent[];
    findings: Finding[];
    syscalls: SyscallEvent[];
    network_events: NetworkEvent[];
}

export interface AnalysisState {
    logs: LogEvent[];
    findings: Finding[];
    syscalls: SyscallEvent[];
    networkEvents: NetworkEvent[];
    status: JobStatus | null;
    entropy: number[];
    sections: PeSection[];
    imports: ImportEntry[];
    exports: ExportEntry[];
    strings: StringHit[];
    disasm: DisasmLine[];
    threatIntel: ThreatIntelResult[];
}

type AnalysisAction =
    | { type: 'LOG'; payload: LogEvent }
    | { type: 'FINDING'; payload: Finding }
    | { type: 'SYSCALL'; payload: SyscallEvent }
    | { type: 'NETWORK'; payload: NetworkEvent }
    | { type: 'STATUS'; payload: JobStatus }
    | { type: 'ENTROPY'; payload: EntropyChart }
    | { type: 'SECTIONS'; payload: PeSection[] }
    | { type: 'IMPORTS'; payload: ImportEntry[] }
    | { type: 'EXPORTS'; payload: ExportEntry[] }
    | { type: 'STRINGS'; payload: StringHit[] }
    | { type: 'DISASM'; payload: DisasmLine[] }
    | { type: 'THREAT_INTEL'; payload: ThreatIntelResult[] }
    | { type: 'DONE'; payload: Job }
    | { type: 'RESET' };

const initialState: AnalysisState = {
    logs: [],
    findings: [],
    syscalls: [],
    networkEvents: [],
    status: null,
    entropy: [],
    sections: [],
    imports: [],
    exports: [],
    strings: [],
    disasm: [],
    threatIntel: [],
};

function analysisReducer(state: AnalysisState, action: AnalysisAction): AnalysisState {
    switch (action.type) {
        case 'LOG':
            return { ...state, logs: [...state.logs, action.payload] };
        case 'FINDING':
            return { ...state, findings: [...state.findings, action.payload] };
        case 'SYSCALL':
            return { ...state, syscalls: [...state.syscalls, action.payload] };
        case 'NETWORK':
            return { ...state, networkEvents: [...state.networkEvents, action.payload] };
        case 'STATUS':
            return { ...state, status: action.payload };
        case 'ENTROPY':
            return { ...state, entropy: action.payload.blocks };
        case 'SECTIONS':
            return { ...state, sections: action.payload };
        case 'IMPORTS':
            return { ...state, imports: action.payload };
        case 'EXPORTS':
            return { ...state, exports: action.payload };
        case 'STRINGS':
            return { ...state, strings: action.payload };
        case 'DISASM':
            return { ...state, disasm: action.payload };
        case 'THREAT_INTEL':
            return { ...state, threatIntel: action.payload };
        case 'DONE':
            return {
                ...state,
                logs: action.payload.logs,
                findings: action.payload.findings,
                syscalls: action.payload.syscalls,
                networkEvents: action.payload.network_events,
                status: action.payload.status,
            };
        case 'RESET':
            return initialState;
        default:
            return state;
    }
}

export function useAnalysis(jobId: string | null) {
    const [state, dispatch] = useReducer(analysisReducer, initialState);

    useEffect(() => {
        if (!jobId) {
            dispatch({ type: 'RESET' });
            return;
        }

        let unlistenFuncs: UnlistenFn[] = [];

        const setupListeners = async () => {
            unlistenFuncs.push(await listen<LogEvent>('job:log', (e) => dispatch({ type: 'LOG', payload: e.payload })));
            unlistenFuncs.push(await listen<Finding>('job:finding', (e) => dispatch({ type: 'FINDING', payload: e.payload })));
            unlistenFuncs.push(await listen<SyscallEvent>('job:syscall', (e) => dispatch({ type: 'SYSCALL', payload: e.payload })));
            unlistenFuncs.push(await listen<NetworkEvent>('job:network', (e) => dispatch({ type: 'NETWORK', payload: e.payload })));
            unlistenFuncs.push(await listen<JobStatus>('job:status', (e) => dispatch({ type: 'STATUS', payload: e.payload })));
            unlistenFuncs.push(await listen<EntropyChart>('job:entropy_chart', (e) => dispatch({ type: 'ENTROPY', payload: e.payload })));
            unlistenFuncs.push(await listen<PeSection[]>('job:sections', (e) => dispatch({ type: 'SECTIONS', payload: e.payload })));
            unlistenFuncs.push(await listen<ImportEntry[]>('job:imports', (e) => dispatch({ type: 'IMPORTS', payload: e.payload })));
            unlistenFuncs.push(await listen<ExportEntry[]>('job:exports', (e) => dispatch({ type: 'EXPORTS', payload: e.payload })));
            unlistenFuncs.push(await listen<StringHit[]>('job:strings', (e) => dispatch({ type: 'STRINGS', payload: e.payload })));
            unlistenFuncs.push(await listen<DisasmLine[]>('job:disasm', (e) => dispatch({ type: 'DISASM', payload: e.payload })));
            unlistenFuncs.push(await listen<ThreatIntelResult[]>('job:threat_intel', (e) => dispatch({ type: 'THREAT_INTEL', payload: e.payload })));
        };

        setupListeners();

        return () => {
            unlistenFuncs.forEach((fn) => fn());
        };
    }, [jobId]);

    return state;
}
