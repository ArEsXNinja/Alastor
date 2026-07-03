use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;

use crate::isolation::{
    run_isolated_dynamic, AnalysisMode, IsolationProfile, IsolationRuntime,
};
use crate::models::{
    DisasmLine, ExportEntry, Finding, ImportEntry, Job, JobMetadata, JobStatus, JobSummary,
    LogEvent, PeSection, Severity, StringHit, ThreatIntelResult,
};

pub type JobStore = Arc<Mutex<HashMap<String, Job>>>;

// ─── Win32 API risk classification ──────────────────────────────────────
#[derive(Debug, Clone, Copy)]
enum ApiRisk {
    Benign,
    FileIo,
    Network,
    Process,
    Registry,
    Crypto,
    Injection,
    AntiDebug,
    Evasion,
}

impl ApiRisk {
    fn category(&self) -> &'static str {
        match self {
            ApiRisk::Benign => "benign",
            ApiRisk::FileIo => "file_io",
            ApiRisk::Network => "network",
            ApiRisk::Process => "process",
            ApiRisk::Registry => "registry",
            ApiRisk::Crypto => "crypto",
            ApiRisk::Injection => "injection",
            ApiRisk::AntiDebug => "anti_debug",
            ApiRisk::Evasion => "evasion",
        }
    }
    fn score(&self) -> u8 {
        match self {
            ApiRisk::Benign => 0,
            ApiRisk::FileIo => 2,
            ApiRisk::Network => 4,
            ApiRisk::Process => 4,
            ApiRisk::Registry => 3,
            ApiRisk::Crypto => 5,
            ApiRisk::Injection => 9,
            ApiRisk::AntiDebug => 7,
            ApiRisk::Evasion => 8,
        }
    }
}

fn classify_api(func: &str) -> ApiRisk {
    let f = func.to_ascii_lowercase();
    // Injection — highest priority
    if ["virtualallocex", "writeprocessmemory", "createremotethread",
        "ntcreatethreadex", "queueuserapc", "setwindowshookex",
        "ntunmapviewofsection", "rtlcreateuserthread"].iter().any(|s| f.contains(s)) {
        return ApiRisk::Injection;
    }
    // Anti-debug
    if ["isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
        "outputdebugstring", "debugactiveprocess"].iter().any(|s| f.contains(s)) {
        return ApiRisk::AntiDebug;
    }
    // Evasion
    if ["sleep", "settimer", "gettickcountt", "createtoolhelp32snapshot",
        "process32first", "module32first", "virtualprotect"].iter().any(|s| f.contains(s)) {
        return ApiRisk::Evasion;
    }
    // Crypto
    if ["cryptencrypt", "cryptdecrypt", "cryptimportkey", "cryptgenkey",
        "bcryptencrypt", "bcryptdecrypt", "bcryptgeneratekeypair"].iter().any(|s| f.contains(s)) {
        return ApiRisk::Crypto;
    }
    // Network
    if ["wsastartup", "socket", "connect", "send", "recv", "bind", "listen",
        "internetopen", "internetconnect", "httpsendrequesta", "httpopenrequesta",
        "winHttpopen", "winhttpsendrequest", "dnsquery", "gethostbyname",
        "getaddrinfo"].iter().any(|s| f.contains(s)) {
        return ApiRisk::Network;
    }
    // Process
    if ["createprocess", "openprocess", "terminateprocess", "shellexecute",
        "createthread", "suspendthread", "resumethread"].iter().any(|s| f.contains(s)) {
        return ApiRisk::Process;
    }
    // Registry
    if ["regsetvalue", "regcreatekey", "regopenkey", "regdeletekey",
        "regqueryvalue"].iter().any(|s| f.contains(s)) {
        return ApiRisk::Registry;
    }
    // File I/O
    if ["createfile", "writefile", "readfile", "deletefile", "movefile",
        "copyfile", "findFirstFile", "setfileattribute"].iter().any(|s| f.contains(s)) {
        return ApiRisk::FileIo;
    }
    ApiRisk::Benign
}

// ─── String extraction ────────────────────────────────────────────────────
const MIN_STR_LEN: usize = 5;

/// Suspicious string patterns (regex-lite approach)
fn flag_string(s: &str) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    // C2 / network indicators
    if (lower.contains("http://") || lower.contains("https://") || lower.contains("ftp://"))
        && lower.len() > 10 { return Some("Possible C2 URL".into()); }
    if lower.contains("\\software\\microsoft\\windows\\currentversion\\run") {
        return Some("Persistence: Run key path".into());
    }
    if lower.contains(".onion") { return Some("Tor hidden service address".into()); }
    if lower.contains("cmd.exe") || lower.contains("powershell") {
        return Some("Shell command reference".into());
    }
    if lower.contains("ransom") || lower.contains("decrypt") || lower.contains("bitcoin") {
        return Some("Ransomware keyword".into());
    }
    if lower.contains("\\\\") && (lower.contains("admin$") || lower.contains("ipc$")) {
        return Some("Lateral movement: network share path".into());
    }
    // IP address pattern (rough)
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        return Some("Hardcoded IP address".into());
    }
    None
}

fn extract_ascii_strings(data: &[u8]) -> Vec<StringHit> {
    let mut results = Vec::new();
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        if b >= 0x20 && b < 0x7f {
            if start.is_none() { start = Some(i); }
        } else {
            if let Some(s) = start.take() {
                let len = i - s;
                if len >= MIN_STR_LEN {
                    let value = String::from_utf8_lossy(&data[s..i]).into_owned();
                    let flag_reason = flag_string(&value).unwrap_or_default();
                    results.push(StringHit {
                        offset: s as u64,
                        encoding: "ascii".into(),
                        value,
                        flagged: !flag_reason.is_empty(),
                        flag_reason,
                    });
                }
            }
        }
    }
    results
}

fn extract_wide_strings(data: &[u8]) -> Vec<StringHit> {
    let mut results = Vec::new();
    let words: Vec<u16> = data.chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();

    let mut start = None;
    for (i, &w) in words.iter().enumerate() {
        if w >= 0x20 && w < 0x7f {
            if start.is_none() { start = Some(i); }
        } else {
            if let Some(s) = start.take() {
                let len = i - s;
                if len >= MIN_STR_LEN {
                    let value: String = words[s..i].iter().map(|&c| c as u8 as char).collect();
                    let flag_reason = flag_string(&value).unwrap_or_default();
                    results.push(StringHit {
                        offset: (s * 2) as u64,
                        encoding: "wide".into(),
                        value,
                        flagged: !flag_reason.is_empty(),
                        flag_reason,
                    });
                }
            }
        }
    }
    results
}

// ─── YARA-lite heuristics ─────────────────────────────────────────────────
struct YaraRule {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    category: &'static str,
    description: &'static str,
    required: &'static [&'static str],
    detail_fmt: &'static str,
}

const YARA_RULES: &[YaraRule] = &[
    YaraRule {
        id: "Y001",
        title: "Process Injection Triad",
        severity: Severity::Critical,
        category: "injection",
        description: "VirtualAllocEx + WriteProcessMemory + CreateRemoteThread",
        required: &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
        detail_fmt: "All three process injection APIs are imported. Classic shellcode injection pattern.",
    },
    YaraRule {
        id: "Y002",
        title: "Ransomware Crypto API",
        severity: Severity::Critical,
        category: "ransomware",
        description: "CryptEncrypt + file enumeration APIs",
        required: &["CryptEncrypt", "FindFirstFileW", "MoveFileW"],
        detail_fmt: "Crypto + file iteration + rename: ransomware-style file encryption signature.",
    },
    YaraRule {
        id: "Y003",
        title: "Keylogger Hook",
        severity: Severity::High,
        category: "keylogger",
        description: "SetWindowsHookEx + GetAsyncKeyState",
        required: &["SetWindowsHookEx", "GetAsyncKeyState"],
        detail_fmt: "Keyboard hooking APIs: possible keylogger.",
    },
    YaraRule {
        id: "Y004",
        title: "Persistence via Registry",
        severity: Severity::High,
        category: "persistence",
        description: "RegSetValueEx with Run key string",
        required: &["RegSetValueExW"],
        detail_fmt: "Registry write API imported; check for Run key strings in extracted strings.",
    },
    YaraRule {
        id: "Y005",
        title: "Anti-Debug Tripwire",
        severity: Severity::Medium,
        category: "anti_debug",
        description: "IsDebuggerPresent + NtQueryInformationProcess",
        required: &["IsDebuggerPresent", "NtQueryInformationProcess"],
        detail_fmt: "Multiple anti-debugging techniques detected.",
    },
    YaraRule {
        id: "Y006",
        title: "Network Beaconing",
        severity: Severity::High,
        category: "network",
        description: "WinHttp + InternetConnect APIs",
        required: &["WinHttpOpen", "WinHttpConnect"],
        detail_fmt: "WinHTTP client API imported: possible C2 beacon or data exfiltration.",
    },
    YaraRule {
        id: "Y007",
        title: "APC Injection",
        severity: Severity::Critical,
        category: "injection",
        description: "QueueUserAPC process injection",
        required: &["QueueUserAPC", "OpenProcess", "VirtualAllocEx"],
        detail_fmt: "APC injection triad: process hollowing or shellcode injection via APC queue.",
    },
    YaraRule {
        id: "Y008",
        title: "Process Hollowing Candidate",
        severity: Severity::Critical,
        category: "injection",
        description: "CreateProcess + NtUnmapViewOfSection",
        required: &["CreateProcessW", "NtUnmapViewOfSection"],
        detail_fmt: "Process hollowing indicators: suspended process creation + unmapping.",
    },
    YaraRule {
        id: "Y009",
        title: "Credential Harvesting",
        severity: Severity::High,
        category: "credential_access",
        description: "ReadProcessMemory targeting LSASS",
        required: &["ReadProcessMemory", "OpenProcess", "LsaOpenPolicy"],
        detail_fmt: "Memory reading + LSASS policy access: possible credential dumping.",
    },
    YaraRule {
        id: "Y010",
        title: "DNS-based C2",
        severity: Severity::High,
        category: "network",
        description: "DnsQuery_A DNS resolution for C2",
        required: &["DnsQuery_A"],
        detail_fmt: "Direct DNS query API: possible DNS tunneling or C2 hostname resolution.",
    },
];

fn run_yara_rules(imports: &[ImportEntry]) -> Vec<Finding> {
    let import_set: std::collections::HashSet<String> =
        imports.iter().map(|i| i.function.to_ascii_lowercase()).collect();

    let mut findings = Vec::new();
    for rule in YARA_RULES {
        let matched = rule.required.iter().filter(|&&r| {
            import_set.contains(&r.to_ascii_lowercase())
        }).count();
        if matched >= rule.required.len().min(2) || (rule.required.len() == 1 && matched == 1) {
            findings.push(Finding {
                id: Uuid::new_v4().to_string(),
                sev: rule.severity.clone(),
                category: rule.category.to_string(),
                title: format!("[{}] {}", rule.id, rule.title),
                detail: rule.detail_fmt.to_string(),
                offset: None,
            });
        }
    }
    findings
}

// ─── Shannon entropy ──────────────────────────────────────────────────────
fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() { return 0.0; }
    let mut freq = [0u64; 256];
    for &byte in data { freq[byte as usize] += 1; }
    let len = data.len() as f64;
    freq.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / len;
        -p * p.log2()
    }).sum()
}

fn entropy_blocks(data: &[u8]) -> Vec<f64> {
    const BLOCKS: usize = 64;
    if data.is_empty() { return Vec::new(); }
    let block_size = (data.len() / BLOCKS).max(1);
    data.chunks(block_size).take(BLOCKS).map(shannon_entropy).collect()
}

// ─── Disassembly (iced-x86) ──────────────────────────────────────────────
fn disasm_bytes(data: &[u8], base_rva: u64, is_64bit: bool) -> Vec<DisasmLine> {
    use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter, Instruction};

    let bytes = &data[..data.len().min(512)];
    let bit_mode = if is_64bit { 64 } else { 32 };
    let mut decoder = Decoder::with_ip(bit_mode, bytes, base_rva, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_digit_separator("");
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_small_hex_numbers_in_decimal(false);

    let mut lines = Vec::new();
    let mut instr = Instruction::default();
    while decoder.can_decode() && lines.len() < 64 {
        decoder.decode_out(&mut instr);
        let ip = instr.ip();
        let start = (ip - base_rva) as usize;
        let end = start + instr.len();
        let raw = &bytes[start..end.min(bytes.len())];
        let hex_bytes = raw.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");

        let mut output = String::new();
        formatter.format(&instr, &mut output);

        // Split "mnemonic operands"
        let parts: Vec<&str> = output.splitn(2, ' ').collect();
        let mnemonic = parts.first().unwrap_or(&"").trim().to_string();
        let operands = parts.get(1).map(|s| s.trim().to_string()).unwrap_or_default();

        // Flag suspicious mnemonics
        let flagged = matches!(mnemonic.as_str(), "int3" | "sysenter" | "syscall" | "rdtsc" | "cpuid");

        lines.push(DisasmLine {
            offset: ip,
            bytes: hex_bytes,
            mnemonic,
            operands,
            flagged,
        });
    }
    lines
}

// ─── Threat Intel ─────────────────────────────────────────────────────────
async fn query_malwarebazaar(sha256: &str) -> ThreatIntelResult {
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .build() {
        Ok(c) => c,
        Err(e) => return ThreatIntelResult {
            source: "MalwareBazaar".into(),
            queried_hash: sha256.to_string(),
            verdict: "error".into(),
            detection_ratio: "N/A".into(),
            malware_family: None,
            tags: vec![],
            permalink: None,
            error: Some(e.to_string()),
        },
    };

    let params = [("query", "get_info"), ("hash", sha256)];
    match client.post("https://mb-api.abuse.ch/api/v1/")
        .form(&params)
        .send()
        .await
    {
        Ok(resp) => {
            match resp.json::<serde_json::Value>().await {
                Ok(json) => {
                    let query_status = json["query_status"].as_str().unwrap_or("no_results");
                    if query_status == "ok" {
                        let data = &json["data"][0];
                        let family = data["signature"].as_str().map(str::to_string);
                        let tags: Vec<String> = data["tags"].as_array()
                            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                            .unwrap_or_default();
                        ThreatIntelResult {
                            source: "MalwareBazaar".into(),
                            queried_hash: sha256.to_string(),
                            verdict: "malicious".into(),
                            detection_ratio: "Known Malware".into(),
                            malware_family: family,
                            tags,
                            permalink: Some(format!("https://bazaar.abuse.ch/sample/{}/", sha256)),
                            error: None,
                        }
                    } else {
                        ThreatIntelResult {
                            source: "MalwareBazaar".into(),
                            queried_hash: sha256.to_string(),
                            verdict: "unknown".into(),
                            detection_ratio: "0/0".into(),
                            malware_family: None,
                            tags: vec![],
                            permalink: None,
                            error: Some("Not found in MalwareBazaar".into()),
                        }
                    }
                }
                Err(e) => ThreatIntelResult {
                    source: "MalwareBazaar".into(),
                    queried_hash: sha256.to_string(),
                    verdict: "error".into(),
                    detection_ratio: "N/A".into(),
                    malware_family: None,
                    tags: vec![],
                    permalink: None,
                    error: Some(format!("JSON parse error: {e}")),
                }
            }
        }
        Err(e) => ThreatIntelResult {
            source: "MalwareBazaar".into(),
            queried_hash: sha256.to_string(),
            verdict: "error".into(),
            detection_ratio: "N/A".into(),
            malware_family: None,
            tags: vec![],
            permalink: None,
            error: Some(format!("Request failed: {e}")),
        }
    }
}

async fn query_virustotal(sha256: &str, api_key: &str) -> ThreatIntelResult {
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build() {
        Ok(c) => c,
        Err(e) => return ThreatIntelResult {
            source: "VirusTotal".into(),
            queried_hash: sha256.to_string(),
            verdict: "error".into(),
            detection_ratio: "N/A".into(),
            malware_family: None,
            tags: vec![],
            permalink: None,
            error: Some(e.to_string()),
        },
    };

    let url = format!("https://www.virustotal.com/api/v3/files/{sha256}");
    match client.get(&url)
        .header("x-apikey", api_key)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status();
            match resp.json::<serde_json::Value>().await {
                Ok(json) => {
                    if status == 200 {
                        let attrs = &json["data"]["attributes"];
                        let malicious = attrs["last_analysis_stats"]["malicious"].as_u64().unwrap_or(0);
                        let total: u64 = attrs["last_analysis_stats"].as_object()
                            .map(|m| m.values().filter_map(|v| v.as_u64()).sum())
                            .unwrap_or(0);
                        let ratio = format!("{malicious}/{total}");
                        let verdict = if malicious == 0 { "clean" }
                            else if malicious < 5 { "suspicious" }
                            else { "malicious" };
                        let family = attrs["popular_threat_classification"]["suggested_threat_label"]
                            .as_str().map(str::to_string);
                        let tags: Vec<String> = attrs["tags"].as_array()
                            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                            .unwrap_or_default();
                        ThreatIntelResult {
                            source: "VirusTotal".into(),
                            queried_hash: sha256.to_string(),
                            verdict: verdict.to_string(),
                            detection_ratio: ratio,
                            malware_family: family,
                            tags,
                            permalink: Some(format!("https://www.virustotal.com/gui/file/{sha256}")),
                            error: None,
                        }
                    } else if status == 404 {
                        ThreatIntelResult {
                            source: "VirusTotal".into(),
                            queried_hash: sha256.to_string(),
                            verdict: "unknown".into(),
                            detection_ratio: "N/A".into(),
                            malware_family: None,
                            tags: vec![],
                            permalink: Some(format!("https://www.virustotal.com/gui/file/{sha256}")),
                            error: Some("File not found in VirusTotal".into()),
                        }
                    } else {
                        ThreatIntelResult {
                            source: "VirusTotal".into(),
                            queried_hash: sha256.to_string(),
                            verdict: "error".into(),
                            detection_ratio: "N/A".into(),
                            malware_family: None,
                            tags: vec![],
                            permalink: None,
                            error: Some(format!("HTTP {status}")),
                        }
                    }
                }
                Err(e) => ThreatIntelResult {
                    source: "VirusTotal".into(),
                    queried_hash: sha256.to_string(),
                    verdict: "error".into(),
                    detection_ratio: "N/A".into(),
                    malware_family: None,
                    tags: vec![],
                    permalink: None,
                    error: Some(format!("JSON parse error: {e}")),
                }
            }
        }
        Err(e) => ThreatIntelResult {
            source: "VirusTotal".into(),
            queried_hash: sha256.to_string(),
            verdict: "error".into(),
            detection_ratio: "N/A".into(),
            malware_family: None,
            tags: vec![],
            permalink: None,
            error: Some(format!("Request failed: {e}")),
        }
    }
}

// ─── PE/ELF deep parsing via goblin ──────────────────────────────────────
fn parse_binary(
    data: &[u8],
    app: &AppHandle,
    state: &JobStore,
    job_id: &str,
) -> (Vec<PeSection>, Vec<ImportEntry>, Vec<ExportEntry>, Vec<DisasmLine>, String, String, String, Option<String>) {
    let mut sections = Vec::new();
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut disasm = Vec::new();
    let mut compiler_hint = "Unknown".to_string();
    let mut arch = "Unknown".to_string();
    let mut file_type_str = "Unknown/Data".to_string();
    let mut packer_hint: Option<String> = None;

    use goblin::Object;
    match Object::parse(data) {
        Ok(Object::PE(pe)) => {
            file_type_str = if pe.is_64 { "PE64 (x86-64)".into() } else { "PE32 (x86)".into() };
            arch = if pe.is_64 { "x86-64".into() } else { "x86".into() };

            // Compiler detection — PE signature is always 0x5A4D ('MZ')
            if pe.header.dos_header.signature == 0x5a4d {
                compiler_hint = "Microsoft Visual C/C++".into();
            }

            // Sections
            for section in &pe.sections {
                let name_raw = std::str::from_utf8(&section.name).unwrap_or("").trim_end_matches('\0').to_string();
                let offset = section.pointer_to_raw_data as usize;
                let size = section.size_of_raw_data as usize;
                let sec_data = if offset < data.len() {
                    &data[offset..data.len().min(offset + size)]
                } else { &[] };
                let sec_entropy = shannon_entropy(sec_data);

                // Flag: writable+executable
                const IMAGE_SCN_MEM_WRITE: u32 = 0x80000000;
                const IMAGE_SCN_MEM_EXECUTE: u32 = 0x20000000;
                let chars = section.characteristics;
                let wx = (chars & IMAGE_SCN_MEM_WRITE != 0) && (chars & IMAGE_SCN_MEM_EXECUTE != 0);
                let suspicious_name = [".00", ".rsrc1", "UPX", "ASPack", "PECompact", "MPRESS", "kkrunchy"]
                    .iter().any(|s| name_raw.to_ascii_uppercase().contains(&s.to_ascii_uppercase()));
                let high_entropy = sec_entropy > 7.2;
                let flagged = wx || suspicious_name || (high_entropy && name_raw != ".rsrc");
                let mut flag_reason = String::new();
                if wx { flag_reason.push_str("Writable+Executable; "); }
                if suspicious_name { flag_reason.push_str("Packer section name; "); packer_hint = Some(name_raw.clone()); }
                if high_entropy { flag_reason.push_str("High entropy (packed/encrypted); "); }

                // If .text section, disassemble
                if name_raw.eq_ignore_ascii_case(".text") && !sec_data.is_empty() {
                    disasm = disasm_bytes(sec_data, section.virtual_address as u64, pe.is_64);
                }

                sections.push(PeSection {
                    name: name_raw,
                    virtual_address: section.virtual_address as u64,
                    raw_size: section.size_of_raw_data as u64,
                    entropy: sec_entropy,
                    characteristics: format!("{:#010x}", chars),
                    flagged,
                    flag_reason: flag_reason.trim_end_matches("; ").to_string(),
                });
            }

            // Imports — use goblin's high-level Import list
            for imp in &pe.imports {
                let dll = imp.dll.to_string();
                let func_name = imp.name.to_string();
                let risk = classify_api(&func_name);
                imports.push(ImportEntry {
                    dll,
                    function: func_name,
                    risk_category: risk.category().to_string(),
                    risk_score: risk.score(),
                });
            }

            // Exports
            for (idx, export) in pe.exports.iter().enumerate() {
                exports.push(ExportEntry {
                    name: export.name.unwrap_or("?").to_string(),
                    ordinal: idx as u32,
                    address: export.rva as u64,
                });
            }

            emit_log(app, state, job_id, &format!("PE: {} sections, {} imports, {} exports",
                sections.len(), imports.len(), exports.len()), "info");
        }
        Ok(Object::Elf(elf)) => {
            file_type_str = format!("ELF{}", if elf.is_64 { "64" } else { "32" });
            arch = match elf.header.e_machine {
                goblin::elf::header::EM_386 => "x86",
                goblin::elf::header::EM_X86_64 => "x86-64",
                goblin::elf::header::EM_ARM => "ARM",
                goblin::elf::header::EM_AARCH64 => "ARM64",
                goblin::elf::header::EM_MIPS => "MIPS",
                _ => "Unknown",
            }.to_string();
            compiler_hint = "GCC/Clang (ELF)".into();

            for shdr in &elf.section_headers {
                let name = elf.shdr_strtab.get_at(shdr.sh_name).unwrap_or("?").to_string();
                let offset = shdr.sh_offset as usize;
                let size = shdr.sh_size as usize;
                let sec_data = if offset < data.len() {
                    &data[offset..data.len().min(offset + size)]
                } else { &[] };
                let entropy = shannon_entropy(sec_data);
                let flagged = entropy > 7.2 || name.starts_with(".upx");
                let flag_reason = if flagged { "High entropy or packer section".into() } else { String::new() };
                sections.push(PeSection {
                    name,
                    virtual_address: shdr.sh_addr,
                    raw_size: shdr.sh_size,
                    entropy,
                    characteristics: format!("{:#010x}", shdr.sh_flags),
                    flagged,
                    flag_reason,
                });
            }

            // Dynamic imports (PLT/GOT)
            for sym in &elf.dynsyms {
                if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                    if !name.is_empty() {
                        let risk = classify_api(name);
                        imports.push(ImportEntry {
                            dll: "libc / dynamic".into(),
                            function: name.to_string(),
                            risk_category: risk.category().to_string(),
                            risk_score: risk.score(),
                        });
                    }
                }
            }

            emit_log(app, state, job_id, &format!("ELF: {} sections, {} dynamic symbols",
                sections.len(), imports.len()), "info");
        }
        Ok(Object::Mach(mach)) => {
            file_type_str = "Mach-O".into();
            arch = "x86/ARM (Mach-O)".into();
            compiler_hint = "Apple Clang / XCode".into();
            emit_log(app, state, job_id, "Mach-O binary detected (limited deep parse on Windows)", "info");
            let _ = mach; // parsed but limited support
        }
        Ok(Object::Archive(_)) => {
            file_type_str = "Static Library Archive".into();
            emit_log(app, state, job_id, "Static library archive detected", "info");
        }
        Ok(Object::Unknown(magic)) => {
            file_type_str = if data.starts_with(b"PK") { "ZIP/Office Archive".into() }
                else if data.starts_with(b"%PDF") { "PDF Document".into() }
                else if data.starts_with(b"\x1f\x8b") { "GZip Archive".into() }
                else if data.starts_with(b"Rar!") { "RAR Archive".into() }
                else { format!("Unknown (magic={magic:#010x})") };
            emit_log(app, state, job_id, &format!("File type: {file_type_str}"), "info");
        }
        Err(e) => {
            emit_log(app, state, job_id, &format!("Binary parser warning: {e}"), "warn");
        }
        Ok(_) => {
            emit_log(app, state, job_id, "Unrecognized binary format", "info");
        }
    }

    (sections, imports, exports, disasm, compiler_hint, arch, file_type_str, packer_hint)
}

// ─── History persistence ──────────────────────────────────────────────────
fn history_dir(app: &AppHandle) -> PathBuf {
    app.path().app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("alastor"))
        .join("history")
}

fn save_job_history(app: &AppHandle, job: &Job) {
    let dir = history_dir(app);
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(format!("{}.json", job.job_id));
    if let Ok(json) = serde_json::to_string_pretty(job) {
        let _ = fs::write(path, json);
    }
}

#[tauri::command]
pub async fn load_history(app: AppHandle) -> Result<Vec<JobSummary>, String> {
    let dir = history_dir(&app);
    if !dir.exists() { return Ok(vec![]); }

    let mut summaries = Vec::new();
    let entries = fs::read_dir(&dir).map_err(|e| e.to_string())?;
    for entry in entries.flatten() {
        if entry.path().extension().and_then(|e| e.to_str()) != Some("json") { continue; }
        if let Ok(data) = fs::read(&entry.path()) {
            if let Ok(job) = serde_json::from_slice::<Job>(&data) {
                let (risk_level, file_type, sha256, size_kb) = if let Some(ref meta) = job.metadata {
                    (meta.risk_level.clone(), meta.file_type.clone(), meta.sha256.clone(), meta.size_kb)
                } else {
                    ("unknown".into(), "Unknown".into(), String::new(), 0.0)
                };
                summaries.push(JobSummary {
                    job_id: job.job_id.clone(),
                    filename: job.filename.clone(),
                    file_type,
                    size_kb,
                    status: job.status.clone(),
                    created_at: job.created_at,
                    finished_at: job.finished_at,
                    findings_count: job.findings.len(),
                    risk_level,
                    sha256,
                });
            }
        }
    }

    // Sort by created_at descending
    summaries.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(summaries)
}

#[tauri::command]
pub async fn get_history_job(app: AppHandle, job_id: String) -> Result<Job, String> {
    let path = history_dir(&app).join(format!("{job_id}.json"));
    let data = fs::read(&path).map_err(|e| format!("History job not found: {e}"))?;
    serde_json::from_slice(&data).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn delete_history_job(app: AppHandle, job_id: String) -> Result<(), String> {
    let path = history_dir(&app).join(format!("{job_id}.json"));
    if path.exists() {
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn clear_history(app: AppHandle) -> Result<(), String> {
    let dir = history_dir(&app);
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(())
}

// ─── Submit / Get / List / Delete jobs ───────────────────────────────────
#[tauri::command]
pub async fn submit_job(
    app: AppHandle,
    file_path: String,
    analysis_type: Option<String>,
    isolation: Option<IsolationProfile>,
    state: State<'_, JobStore>,
    isolation_runtime: State<'_, IsolationRuntime>,
) -> Result<String, String> {
    let mode = AnalysisMode::parse(analysis_type)?;
    let job_id = Uuid::new_v4().to_string();
    let filename = std::path::Path::new(&file_path)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let now = now_ts();

    let job = Job {
        job_id: job_id.clone(),
        filename,
        size: 0,
        status: JobStatus::Bootstrapping,
        created_at: now,
        started_at: Some(now),
        finished_at: None,
        error: None,
        logs: Vec::new(),
        findings: Vec::new(),
        syscalls: Vec::new(),
        network_events: Vec::new(),
        metadata: None,
    };

    {
        let mut store = state.lock().map_err(|_| "Job store is unavailable".to_string())?;
        store.insert(job_id.clone(), job);
    }

    let state_clone = state.inner().clone();
    let runtime_clone = isolation_runtime.inner().clone();
    let job_id_clone = job_id.clone();
    let isolation_profile = if mode.requires_isolation() {
        Some(isolation.unwrap_or_default())
    } else {
        None
    };

    tauri::async_runtime::spawn(async move {
        if let Err(err) = run_analysis_pipeline(
            app.clone(),
            job_id_clone.clone(),
            file_path,
            mode,
            isolation_profile,
            state_clone.clone(),
            runtime_clone,
        ).await {
            fail_job(&app, &state_clone, &job_id_clone, &err);
        }
    });

    Ok(job_id)
}

#[tauri::command]
pub async fn get_job(job_id: String, state: State<'_, JobStore>) -> Result<Job, String> {
    let store = state.lock().map_err(|_| "Job store is unavailable".to_string())?;
    store.get(&job_id).cloned().ok_or_else(|| "Job not found".to_string())
}

#[tauri::command]
pub async fn list_jobs(state: State<'_, JobStore>) -> Result<Vec<Job>, String> {
    let store = state.lock().map_err(|_| "Job store is unavailable".to_string())?;
    Ok(store.values().cloned().collect())
}

#[tauri::command]
pub async fn delete_job(job_id: String, state: State<'_, JobStore>) -> Result<(), String> {
    let mut store = state.lock().map_err(|_| "Job store is unavailable".to_string())?;
    store.remove(&job_id);
    Ok(())
}

// ─── Analysis pipeline ────────────────────────────────────────────────────
async fn run_analysis_pipeline(
    app: AppHandle,
    job_id: String,
    file_path: String,
    mode: AnalysisMode,
    isolation: Option<IsolationProfile>,
    state: JobStore,
    isolation_runtime: IsolationRuntime,
) -> Result<(), String> {
    emit_log(&app, &state, &job_id,
        &format!("[{}] Starting analysis: {}", mode.as_str().to_uppercase(), file_path),
        "info");

    if !mode.requires_isolation() {
        emit_log(&app, &state, &job_id, "Static mode: no executable content will be launched on host.", "ok");
    } else {
        emit_log(&app, &state, &job_id,
            "Dynamic/Full mode: execution forced through isolated VM/sandbox. Bare-metal blocked.", "warn");
    }

    // Static phase always runs (unless dynamic-only mode)
    if mode != AnalysisMode::Dynamic {
        run_static_phase(&app, &state, &job_id, &file_path).await?;
    }

    // Dynamic isolation phase
    if mode.requires_isolation() {
        set_status(&app, &state, &job_id, JobStatus::Executing);
        emit_log(&app, &state, &job_id,
            "Phase 2: Running dynamic analysis through the isolation controller...", "info");

        let result = run_isolated_dynamic(
            &file_path, &job_id,
            isolation.unwrap_or_default(),
            isolation_runtime,
        ).await?;

        for syscall in &result.syscalls { let _ = app.emit("job:syscall", syscall); }
        for event in &result.network_events { let _ = app.emit("job:network", event); }
        for finding in &result.findings { let _ = app.emit("job:finding", finding); }

        {
            let mut store = state.lock().map_err(|_| "Job store is unavailable".to_string())?;
            if let Some(job) = store.get_mut(&job_id) {
                job.findings.extend(result.findings);
                job.syscalls.extend(result.syscalls);
                job.network_events.extend(result.network_events);
            }
        }

        emit_log(&app, &state, &job_id,
            &format!("Isolated dynamic phase complete via {:?}. {}", result.provider, result.summary),
            "ok");
        set_status(&app, &state, &job_id, JobStatus::Teardown);
    }

    emit_log(&app, &state, &job_id, "Analysis complete. All phases finished.", "ok");
    set_status(&app, &state, &job_id, JobStatus::Done);

    {
        let mut store = state.lock().map_err(|_| "Job store is unavailable".to_string())?;
        if let Some(job) = store.get_mut(&job_id) {
            job.finished_at = Some(now_ts());
            // Save to history
            save_job_history(&app, job);
        }
    }

    Ok(())
}

// ─── Static analysis phase ────────────────────────────────────────────────
async fn run_static_phase(
    app: &AppHandle,
    state: &JobStore,
    job_id: &str,
    file_path: &str,
) -> Result<(), String> {
    set_status(app, state, job_id, JobStatus::StaticScan);
    emit_log(app, state, job_id, "Phase 1: Reading file from disk...", "info");

    // Read full file (up to 64 MB for analysis)
    let mut file = match fs::File::open(file_path) {
        Ok(f) => f,
        Err(e) => {
            emit_log(app, state, job_id, &format!("ERROR: Cannot open file: {e}"), "danger");
            return Err(e.to_string());
        }
    };

    let mut data = Vec::new();
    if let Err(e) = file.by_ref().take(64 * 1024 * 1024).read_to_end(&mut data) {
        emit_log(app, state, job_id, &format!("Warning: Partial read: {e}"), "warn");
    }

    let size_bytes = data.len();
    emit_log(app, state, job_id, &format!("File size: {} bytes ({:.2} KB)", size_bytes, size_bytes as f64 / 1024.0), "info");

    // Hashes
    let md5_hash = format!("{:x}", md5::compute(&data));
    let sha256_hash = {
        let mut hasher = Sha256::new();
        hasher.update(&data);
        hex::encode(hasher.finalize())
    };
    emit_log(app, state, job_id, &format!("MD5: {}", md5_hash), "ok");
    emit_log(app, state, job_id, &format!("SHA-256: {}", sha256_hash), "ok");

    // Overall entropy
    let entropy = shannon_entropy(&data);
    emit_log(app, state, job_id, &format!("Overall entropy: {:.4}/8.0", entropy), "info");
    if entropy > 7.0 {
        emit_finding(app, state, job_id, Finding {
            id: Uuid::new_v4().to_string(),
            sev: Severity::High,
            category: "entropy".into(),
            title: "High Entropy Detected".into(),
            detail: format!("Entropy {:.4}/8.0 — file is likely packed, encrypted, or compressed.", entropy),
            offset: None,
        });
    }

    // Entropy blocks for chart
    let _ = app.emit("job:entropy_chart", serde_json::json!({ "blocks": entropy_blocks(&data) }));

    // Deep binary parsing
    emit_log(app, state, job_id, "Parsing binary structure with deep analysis engine...", "info");
    let (sections, imports, exports, disasm, compiler_hint, arch, file_type_str, packer_hint) =
        parse_binary(&data, app, state, job_id);

    // Emit section data
    let _ = app.emit("job:sections", &sections);

    // Emit imports
    let _ = app.emit("job:imports", &imports);

    // Emit exports
    let _ = app.emit("job:exports", &exports);

    // Emit disasm
    let _ = app.emit("job:disasm", &disasm);

    // String extraction
    emit_log(app, state, job_id, "Extracting strings (ASCII + Wide)...", "info");
    let mut strings = extract_ascii_strings(&data);
    strings.extend(extract_wide_strings(&data));
    let flagged_strings = strings.iter().filter(|s| s.flagged).count();
    emit_log(app, state, job_id, &format!("Extracted {} strings ({} flagged)", strings.len(), flagged_strings), "info");

    for s in strings.iter().filter(|s| s.flagged) {
        emit_finding(app, state, job_id, Finding {
            id: Uuid::new_v4().to_string(),
            sev: Severity::Medium,
            category: "string_ioc".into(),
            title: format!("Suspicious String: {}", &s.value[..s.value.len().min(60)]),
            detail: format!("Offset 0x{:x} [{} encoding] — {}: {}", s.offset, s.encoding, s.flag_reason, s.value),
            offset: Some(s.offset),
        });
    }

    let _ = app.emit("job:strings", &strings);

    // YARA-lite rules
    emit_log(app, state, job_id, "Running YARA-lite heuristic rule engine...", "info");
    let yara_findings = run_yara_rules(&imports);
    let yara_count = yara_findings.len();
    for finding in &yara_findings {
        let _ = app.emit("job:finding", finding);
    }
    {
        let mut store = state.lock().map_err(|_| "Job store unavailable".to_string())?;
        if let Some(job) = store.get_mut(job_id) {
            job.findings.extend(yara_findings);
        }
    }
    emit_log(app, state, job_id, &format!("YARA-lite: {} rule(s) matched", yara_count), if yara_count > 0 { "warn" } else { "ok" });

    // Section anomalies
    for section in &sections {
        if section.flagged {
            emit_finding(app, state, job_id, Finding {
                id: Uuid::new_v4().to_string(),
                sev: Severity::High,
                category: "pe_section".into(),
                title: format!("Suspicious Section: {}", section.name),
                detail: format!("Entropy: {:.3}/8.0 | Characteristics: {} | Reason: {}", section.entropy, section.characteristics, section.flag_reason),
                offset: Some(section.virtual_address),
            });
        }
    }

    if let Some(ref packer) = packer_hint {
        emit_finding(app, state, job_id, Finding {
            id: Uuid::new_v4().to_string(),
            sev: Severity::High,
            category: "packer".into(),
            title: format!("Packer Detected: {}", packer),
            detail: format!("Section name '{}' matches known packer/protector signature.", packer),
            offset: None,
        });
    }

    // Import risk matrix
    let high_risk_imports: Vec<_> = imports.iter().filter(|i| i.risk_score >= 7).collect();
    if !high_risk_imports.is_empty() {
        emit_finding(app, state, job_id, Finding {
            id: Uuid::new_v4().to_string(),
            sev: Severity::High,
            category: "api_risk".into(),
            title: format!("{} High-Risk Win32 API Imports", high_risk_imports.len()),
            detail: high_risk_imports.iter().map(|i| format!("{}!{}", i.dll, i.function)).collect::<Vec<_>>().join(", "),
            offset: None,
        });
    }

    // Risk score calculation
    let all_findings = {
        let store = state.lock().map_err(|_| "Job store unavailable".to_string())?;
        store.get(job_id).map(|j| j.findings.clone()).unwrap_or_default()
    };
    let risk_score: u32 = all_findings.iter().map(|f| f.sev.score() * 10).sum();
    let risk_level = if risk_score == 0 { "clean" }
        else if risk_score < 20 { "low" }
        else if risk_score < 50 { "medium" }
        else if risk_score < 100 { "high" }
        else { "critical" }.to_string();

    emit_log(app, state, job_id, &format!("Risk level: {} (score: {})", risk_level.to_uppercase(), risk_score), 
        match risk_level.as_str() { "critical" | "high" => "danger", "medium" => "warn", _ => "ok" });

    // Threat intel lookups (async, non-blocking)
    emit_log(app, state, job_id, "Querying threat intelligence databases...", "info");
    let _sha256_clone = sha256_hash.clone();
    let app_clone = app.clone();
    let state_clone = state.clone();
    let job_id_owned = job_id.to_string();
    let intel_sha256 = sha256_hash.clone();

    tauri::async_runtime::spawn(async move {
        let mut results = Vec::new();

        // MalwareBazaar (always)
        let mb_result = query_malwarebazaar(&intel_sha256).await;
        let mb_verdict = mb_result.verdict.clone();
        results.push(mb_result);

        // VirusTotal if API key present
        if let Ok(vt_key) = std::env::var("VIRUSTOTAL_API_KEY") {
            if !vt_key.is_empty() {
                let vt_result = query_virustotal(&intel_sha256, &vt_key).await;
                results.push(vt_result);
            }
        }

        let _ = app_clone.emit("job:threat_intel", &results);

        let threat_summary = results.iter()
            .map(|r| format!("{}: {}", r.source, r.verdict))
            .collect::<Vec<_>>().join(" | ");
        emit_log(&app_clone, &state_clone, &job_id_owned,
            &format!("Threat intel: {}", threat_summary), 
            if mb_verdict == "malicious" { "danger" } else { "ok" });

        // Update metadata with threat intel
        if let Ok(mut store) = state_clone.lock() {
            if let Some(job) = store.get_mut(&job_id_owned) {
                if let Some(ref mut meta) = job.metadata {
                    meta.threat_intel = results;
                }
            }
        }
    });

    // Update job metadata
    {
        let mut store = state.lock().map_err(|_| "Job store unavailable".to_string())?;
        if let Some(job) = store.get_mut(job_id) {
            job.size = size_bytes as u64;
            job.metadata = Some(JobMetadata {
                md5: md5_hash,
                sha256: sha256_hash,
                file_type: file_type_str.clone(),
                entropy,
                arch: arch.clone(),
                is_pe: file_type_str.starts_with("PE"),
                is_elf: file_type_str.starts_with("ELF"),
                is_macho: file_type_str == "Mach-O",
                size_kb: size_bytes as f64 / 1024.0,
                sections: sections.clone(),
                imports: imports.clone(),
                exports: exports.clone(),
                strings,
                disasm,
                threat_intel: Vec::new(), // filled async above
                risk_score,
                risk_level,
                compiler_hint: compiler_hint.clone(),
                packer_hint,
            });
        }
    }

    emit_log(app, state, job_id, "Static analysis phase complete.", "ok");
    Ok(())
}

// ─── Helpers ──────────────────────────────────────────────────────────────
fn emit_log(app: &AppHandle, state: &JobStore, job_id: &str, msg: &str, level: &str) {
    let event = LogEvent { ts: now_ts(), level: level.to_string(), msg: msg.to_string() };
    if let Ok(mut store) = state.lock() {
        if let Some(job) = store.get_mut(job_id) {
            job.logs.push(event.clone());
        }
    }
    let _ = app.emit("job:log", &event);
}

fn emit_finding(app: &AppHandle, state: &JobStore, job_id: &str, finding: Finding) {
    if let Ok(mut store) = state.lock() {
        if let Some(job) = store.get_mut(job_id) {
            job.findings.push(finding.clone());
        }
    }
    let _ = app.emit("job:finding", &finding);
}

fn set_status(app: &AppHandle, state: &JobStore, job_id: &str, status: JobStatus) {
    if let Ok(mut store) = state.lock() {
        if let Some(job) = store.get_mut(job_id) {
            job.status = status.clone();
        }
    }
    let _ = app.emit("job:status", &status);
}

fn fail_job(app: &AppHandle, state: &JobStore, job_id: &str, err: &str) {
    emit_log(app, state, job_id, err, "danger");
    if let Ok(mut store) = state.lock() {
        if let Some(job) = store.get_mut(job_id) {
            job.status = JobStatus::Error;
            job.error = Some(err.to_string());
            job.finished_at = Some(now_ts());
        }
    }
    let _ = app.emit("job:status", &JobStatus::Error);
}

fn now_ts() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
