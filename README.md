# Alastor Isolated Analysis Engine

Alastor is a Tauri v2, React 19, and Rust desktop malware analysis tool. The current architecture is security-first: static analysis can run locally, but dynamic execution is forced through an isolated disposable environment.

**Never run Dynamic/Full analysis on bare metal. Always use isolated VM.** Dynamic execution on the analyst workstation is intentionally blocked by the backend.

## Architecture

Alastor separates host control from sample execution:

1. **Frontend UI**: React controls for Static, Dynamic Safe, and Full modes, plus one-click "Analyze in Isolation" workflow.
2. **Tauri command boundary**: Rust validates the requested mode and rejects unsafe or unknown modes before any execution path is selected.
3. **Static analyzer**: Reads local file metadata, hashes, headers, entropy, and structural indicators without launching the sample.
4. **Isolation controller**: Detects and controls VMware Workstation, KVM/libvirt, Hyper-V, or a lightweight fallback.
5. **Disposable guest**: Malware executes only inside the VM/container. The host stages the sample, starts the run, collects results, and reverts state.

## Frontend Features

- **Liquid Glass Dashboard**: Premium dark-mode UI with fluid tabs, custom status gauges, and a clean typography stack (Outfit & JetBrains Mono) backed by a customized style system (`src/index.css`).
- **Interactive CFG & Import Graphs**: Synthesizes basic blocks from assembly jump instruction structures (e.g. `jmp`, `jz`, `call`) and renders dynamic SVG-based control flow graphs and DLL dependencies with zoom, pan, and node exploration.
- **Persistent Job History**: Locally caches past binary analysis jobs to the user's local directory (`<app_data_dir>/history/`) for immediate reload, deletion, or retrieval.
- **Live System Telemetry**: Feeds live CPU load and memory pressure updates from the Tauri backend to the UI through clean SVG sparklines.

## Analysis Modes

- **Static**: Runs locally. Reads file bytes only; no process execution.
- **Dynamic Safe**: Requires an isolation provider. Executes the sample inside a disposable VM/container.
- **Full**: Runs static analysis locally, then runs isolated dynamic analysis.

Dynamic and Full modes fail closed when no usable isolation backend is configured.

## Key Files

- `src/App.tsx`: Main page controller, navigation shell, LLM configuration, and sample submit orchestrator.
- `src/components/Dashboard.tsx`: Multidimensional reports tab showing Overview (live logs), Imports, PE Sections, hex strings, assembly disassembly, and external lookup reports.
- `src/components/GraphView.tsx`: Interactive SVG control flow graph (CFG) rendering DLL nodes, basic block linkages, and hosting the LLM Insight Panel.
- `src/components/HistoryView.tsx`: Past runs manager providing search query filtering, risk level categorization, and individual task logs retrieval.
- `src/components/TelemetryView.tsx`: Host resource utilization screen visualizing CPU and memory gauges.
- `src/hooks/useAnalysis.ts`: Custom React states and listeners mapping backend Tauri analysis events.
- `src/hooks/useJobStore.ts`: Simple Zustand global key store for tracking selected job runs.
- `src-tauri/src/models.rs`: Unified model schemas for analysis results, static PE properties, and telemetry metrics.
- `src-tauri/src/isolation.rs`: VM/container provider detection, rate limiting, timeouts, sample staging, snapshot lifecycle, controller command execution.
- `src-tauri/src/commands/analysis.rs`: Secure command boundary, static phase, isolated dynamic handoff, job event emission, and JSON history file persistence.
- `src-tauri/src/commands/system.rs`: Reports OS, architecture, and live hardware CPU/memory metrics to the frontend telemetry interfaces.
- `src-tauri/src/lib.rs`: Registers the isolation runtime and Tauri commands.
- `src-tauri/capabilities/default.json`: Minimal webview permissions; shell/fs/opener permissions are not exposed to the frontend.

## Isolation Providers

Primary VM providers:

- **VMware Workstation Pro** via `vmrun`
- **KVM/QEMU** via `virsh` and libvirt domain snapshots
- **Hyper-V** via PowerShell, checkpoints, and PowerShell Direct / Guest Services

Secondary lightweight fallbacks:

- **Windows Sandbox** with generated `.wsb` policy and disabled networking
- **Firejail** on Linux with private filesystem, no network, dropped capabilities, and seccomp
- **gVisor** placeholder for future OCI bundle integration

VMs are the production-grade path. Container fallbacks share more host attack surface and should be limited to lower-risk workflows.

## VMware Setup

1. Install VMware Workstation Pro and verify `vmrun` is available in `PATH`.
2. Create a clean analysis VM with no sensitive host shares.
3. Install a minimal guest runner or configure guest credentials for `vmrun`.
4. Create a trusted clean snapshot, for example `clean-baseline`.
5. In Alastor Dynamic Safe/Full mode:
   - Provider: `VMware .vmx`
   - VM Config: path to the `.vmx`
   - Snapshot: `clean-baseline`
   - Guest User: analysis account
   - Password Env: environment variable containing the guest password, for example `ALASTOR_GUEST_PASSWORD`

Alastor creates a per-run snapshot, stages the sample into the guest, starts guest execution, enforces a timeout, stops the VM, and reverts to the pre-run snapshot.

## KVM / libvirt Setup

1. Install KVM/QEMU and libvirt.
2. Verify `virsh` can manage the analysis domain.
3. Prepare a clean domain or XML profile with isolated networking.
4. Enable `qemu-guest-agent` if using guest-exec collection.
5. In Alastor Dynamic Safe/Full mode:
   - Provider: `KVM XML`
   - VM Config: path to the libvirt `.xml` file, or VM Name: existing domain name
   - Guest Command: guest-side runner command template using `{sample}`, `{results}`, `{timeout}`, and `{job}`

Alastor defines or starts the domain, creates a snapshot, invokes guest execution through the agent path, then requests teardown and snapshot reversion.

## Hyper-V Setup

1. Enable Hyper-V and create a clean analysis VM.
2. Enable Guest Services or PowerShell Direct for file transfer and execution.
3. Create a non-admin guest analysis account where possible.
4. In Alastor Dynamic Safe/Full mode:
   - Provider: `Hyper-V`
   - VM Name: Hyper-V VM name
   - Guest User: guest analysis account
   - Password Env: environment variable containing the guest password

Alastor creates a checkpoint, copies the sample into the guest, starts an isolated guest command with a timeout, then requests checkpoint restore.

## LLM Security Insights

Alastor supports generating automated, structured security assessment reports using Large Language Models directly from the **Graph** tab. You can configure:
- **Google Gemini**: Integration via Gemini API keys, streaming answers using models like `gemini-2.0-flash`.
- **Ollama**: Connects to your local Ollama instance (defaulting to `http://localhost:11434`) running models like `llama3.2`.
- **Custom endpoint**: Connects to custom OpenAI-compatible API endpoints using standard bearer token auth headers.

The LLM is fed detailed context from the analysis state, including the heuristic findings, top 30 DLL imports, first 20 system calls (syscalls), network events, and threat intelligence lookups. It then generates:
1. An Executive Summary (overall threat assessment)
2. Threat Classification (e.g., identifiable malware family)
3. MITRE ATT&CK Techniques mapping
4. Key Indicators of Compromise (IOCs)
5. Recommended Remediation Actions

Configuration settings are entered via the **System** tab under **LLM Settings** and persist in local storage.

## Security Controls

- Dynamic/Full modes are forced through `run_isolated_dynamic`; the previous host process execution shim was removed.
- Static mode defaults to local read-only inspection.
- Tauri webview permissions are minimized to core and file-open dialog access.
- Guest passwords are read from environment variables, not stored in the UI config.
- Only one dynamic run can execute at a time.
- Dynamic runs are rate-limited and timeout-bounded.
- Controller processes use timeout enforcement and kill-on-drop.
- Samples are copied into per-job staging directories under the OS temp directory.
- Windows Sandbox fallback disables networking in the generated policy.
- Anti-evasion support starts with per-run fingerprint tokens and leaves provider-specific randomization hooks for future expansion.

## Remaining Risks

- VM escape vulnerabilities remain possible. Keep hypervisors patched and isolate analysis hosts from production networks.
- Guest instrumentation quality depends on the configured VM and guest runner.
- VMware/Hyper-V guest credential handling requires careful OS-level environment hygiene.
- Container fallbacks are not equivalent to VM isolation.
- Network detonation should use a controlled malware lab network or sinkhole, not a normal corporate or home network.
- Snapshot rollback does not replace offline backup of the golden image.

## Development

Prerequisites:

- Node.js >= 20.19.0
- Rust and Cargo stable
- Tauri v2 build prerequisites for your OS
- At least one supported isolation backend for Dynamic Safe/Full mode

Install dependencies:

```bash
npm install
```

Run the app:

```bash
npm run tauri dev
```

Build the frontend:

```bash
npm run build
```

Check the Rust backend:

```bash
cd src-tauri
cargo check
```

Build the production application:

```bash
npm run tauri build
```

## Deployment

Alastor uses `antigravity.yml` for CI/CD and release packaging:

- Rust and Node pre-flight checks
- Dependency validation
- Linux AppImage/deb and Windows NSIS/msi builds
- Tauri updater signing

Production deployments should include a documented golden-image process, VM snapshot rotation, and isolated network policy for every analysis environment.
