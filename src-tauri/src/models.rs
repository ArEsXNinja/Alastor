use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum JobStatus {
    Queued,
    Bootstrapping,
    StaticScan,
    Executing,
    MemoryDump,
    Teardown,
    Done,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn score(&self) -> u32 {
        match self {
            Severity::Critical => 5,
            Severity::High => 4,
            Severity::Medium => 3,
            Severity::Low => 2,
            Severity::Info => 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEvent {
    pub ts: u64,
    pub level: String, // "info" | "ok" | "warn" | "danger"
    pub msg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub sev: Severity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallEvent {
    pub ts: u64,
    pub name: String,
    pub args: String,
    pub ret: String,
    pub flagged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub ts: u64,
    pub direction: String,
    pub dst: String,
    pub proto: String,
    pub blocked: bool,
}

/// A parsed PE/ELF section with entropy and flags
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u64,
    pub raw_size: u64,
    pub entropy: f64,
    pub characteristics: String,
    pub flagged: bool,      // writable+executable, suspicious name, etc.
    pub flag_reason: String,
}

/// A single import (DLL + function) with risk classification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportEntry {
    pub dll: String,
    pub function: String,
    pub risk_category: String, // "benign" | "file_io" | "network" | "process" | "registry" | "crypto" | "injection" | "anti_debug"
    pub risk_score: u8,        // 0-10
}

/// An exported symbol
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportEntry {
    pub name: String,
    pub ordinal: u32,
    pub address: u64,
}

/// An extracted ASCII or wide string
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringHit {
    pub offset: u64,
    pub encoding: String, // "ascii" | "wide"
    pub value: String,
    pub flagged: bool,
    pub flag_reason: String,
}

/// Result of a threat intel API lookup
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelResult {
    pub source: String,        // "VirusTotal" | "MalwareBazaar"
    pub queried_hash: String,
    pub verdict: String,       // "clean" | "malicious" | "suspicious" | "unknown" | "error"
    pub detection_ratio: String, // e.g. "3/72" or "N/A"
    pub malware_family: Option<String>,
    pub tags: Vec<String>,
    pub permalink: Option<String>,
    pub error: Option<String>,
}

/// Quick disassembly of the entry point / .text section start
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisasmLine {
    pub offset: u64,
    pub bytes: String,  // hex
    pub mnemonic: String,
    pub operands: String,
    pub flagged: bool,
}

/// Extended metadata after full static analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobMetadata {
    pub md5: String,
    pub sha256: String,
    pub file_type: String,
    pub entropy: f64,
    pub arch: String,
    pub is_pe: bool,
    pub is_elf: bool,
    pub is_macho: bool,
    pub size_kb: f64,
    // PE/ELF deep data
    pub sections: Vec<PeSection>,
    pub imports: Vec<ImportEntry>,
    pub exports: Vec<ExportEntry>,
    pub strings: Vec<StringHit>,
    pub disasm: Vec<DisasmLine>,
    pub threat_intel: Vec<ThreatIntelResult>,
    // Risk summary
    pub risk_score: u32,
    pub risk_level: String,   // "clean" | "low" | "medium" | "high" | "critical"
    pub compiler_hint: String,
    pub packer_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub job_id: String,
    pub filename: String,
    pub size: u64,
    pub status: JobStatus,
    pub created_at: u64,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub error: Option<String>,
    pub logs: Vec<LogEvent>,
    pub findings: Vec<Finding>,
    pub syscalls: Vec<SyscallEvent>,
    pub network_events: Vec<NetworkEvent>,
    pub metadata: Option<JobMetadata>,
}

/// Lightweight job summary for history view
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSummary {
    pub job_id: String,
    pub filename: String,
    pub file_type: String,
    pub size_kb: f64,
    pub status: JobStatus,
    pub created_at: u64,
    pub finished_at: Option<u64>,
    pub findings_count: usize,
    pub risk_level: String,
    pub sha256: String,
}

/// Live system metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub cpu_usage: f32,
    pub memory_used_mb: u64,
    pub memory_total_mb: u64,
    pub jobs_analyzed: u64,
    pub active_job: bool,
    pub engine_status: String, // "Standby" | "Scanning" | "Executing" | "Error"
}
