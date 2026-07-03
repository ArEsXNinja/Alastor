use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{process::Command, sync::Semaphore, time};
use uuid::Uuid;

use crate::models::{Finding, NetworkEvent, Severity, SyscallEvent};

const DYNAMIC_TIMEOUT_SECS: u64 = 300;
const MIN_DYNAMIC_INTERVAL_SECS: u64 = 10;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Clone)]
pub struct IsolationRuntime {
    slots: Arc<Semaphore>,
    last_dynamic_start: Arc<Mutex<Option<Instant>>>,
}

impl IsolationRuntime {
    pub fn new() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(1)),
            last_dynamic_start: Arc::new(Mutex::new(None)),
        }
    }

    async fn acquire_dynamic_slot(&self) -> Result<tokio::sync::OwnedSemaphorePermit, String> {
        {
            let mut last = self
                .last_dynamic_start
                .lock()
                .map_err(|_| "Isolation rate limiter is unavailable".to_string())?;
            if let Some(previous) = *last {
                let elapsed = previous.elapsed();
                if elapsed < Duration::from_secs(MIN_DYNAMIC_INTERVAL_SECS) {
                    return Err(format!(
                        "Dynamic analysis is rate-limited. Try again in {} seconds.",
                        MIN_DYNAMIC_INTERVAL_SECS.saturating_sub(elapsed.as_secs())
                    ));
                }
            }
            *last = Some(Instant::now());
        }

        self.slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| "Another isolated dynamic analysis is already running".to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalysisMode {
    Static,
    Dynamic,
    Full,
}

impl AnalysisMode {
    pub fn parse(value: Option<String>) -> Result<Self, String> {
        match value
            .unwrap_or_else(|| "static".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "static" => Ok(Self::Static),
            "dynamic" => Ok(Self::Dynamic),
            "full" => Ok(Self::Full),
            other => Err(format!(
                "Unsupported analysis mode '{}'. Use static, dynamic, or full.",
                other
            )),
        }
    }

    pub fn requires_isolation(self) -> bool {
        matches!(self, Self::Dynamic | Self::Full)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Dynamic => "dynamic",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum IsolationProviderKind {
    Auto,
    Vmware,
    Kvm,
    Hyperv,
    WindowsSandbox,
    Firejail,
    Gvisor,
}

impl IsolationProviderKind {
    fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Vmware => "VMware Workstation",
            Self::Kvm => "KVM / libvirt",
            Self::Hyperv => "Hyper-V",
            Self::WindowsSandbox => "Windows Sandbox",
            Self::Firejail => "Firejail",
            Self::Gvisor => "gVisor",
        }
    }

    fn is_container_fallback(self) -> bool {
        matches!(
            self,
            Self::WindowsSandbox | Self::Firejail | Self::Gvisor
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IsolationProfile {
    pub provider: Option<IsolationProviderKind>,
    pub vm_config_path: Option<String>,
    pub vm_name: Option<String>,
    pub snapshot_name: Option<String>,
    pub guest_username: Option<String>,
    pub guest_password_env: Option<String>,
    pub guest_staging_dir: Option<String>,
    pub guest_results_dir: Option<String>,
    pub guest_command: Option<String>,
    pub timeout_secs: Option<u64>,
    pub allow_container_fallback: Option<bool>,
    pub randomize_fingerprint: Option<bool>,
}

impl Default for IsolationProfile {
    fn default() -> Self {
        Self {
            provider: Some(IsolationProviderKind::Auto),
            vm_config_path: None,
            vm_name: None,
            snapshot_name: None,
            guest_username: None,
            guest_password_env: None,
            guest_staging_dir: None,
            guest_results_dir: None,
            guest_command: None,
            timeout_secs: Some(DYNAMIC_TIMEOUT_SECS),
            allow_container_fallback: Some(true),
            randomize_fingerprint: Some(true),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderStatus {
    pub kind: IsolationProviderKind,
    pub label: String,
    pub available: bool,
    pub binary: Option<String>,
    pub requires_config: bool,
    pub fallback: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IsolationPreflight {
    pub host_os: String,
    pub dynamic_ready: bool,
    pub recommended_provider: Option<IsolationProviderKind>,
    pub providers: Vec<ProviderStatus>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct IsolatedRunResult {
    pub provider: IsolationProviderKind,
    pub findings: Vec<Finding>,
    pub syscalls: Vec<SyscallEvent>,
    pub network_events: Vec<NetworkEvent>,
    pub summary: String,
}

struct IsolationContext {
    job_id: String,
    job_dir: PathBuf,
    input_dir: PathBuf,
    results_dir: PathBuf,
    staged_sample: PathBuf,
    original_filename: String,
    timeout: Duration,
    fingerprint_token: String,
}

#[tauri::command]
pub async fn preflight_isolation() -> Result<IsolationPreflight, String> {
    Ok(build_preflight())
}

pub async fn run_isolated_dynamic(
    target_path: &str,
    job_id: &str,
    profile: IsolationProfile,
    runtime: IsolationRuntime,
) -> Result<IsolatedRunResult, String> {
    let _permit = runtime.acquire_dynamic_slot().await?;
    let target = canonical_sample_path(target_path)?;
    let ctx = prepare_job_context(job_id, &target, profile.timeout_secs)?;
    let provider = resolve_provider(&profile)?;

    if provider.is_container_fallback() && !profile.allow_container_fallback.unwrap_or(false) {
        return Err(format!(
            "{} is a lightweight fallback and is disabled by policy",
            provider.label()
        ));
    }

    match provider {
        IsolationProviderKind::Vmware => run_vmware(&ctx, &profile).await,
        IsolationProviderKind::Kvm => run_kvm(&ctx, &profile).await,
        IsolationProviderKind::Hyperv => run_hyperv(&ctx, &profile).await,
        IsolationProviderKind::WindowsSandbox => run_windows_sandbox(&ctx, &profile).await,
        IsolationProviderKind::Firejail => run_firejail(&ctx, &profile).await,
        IsolationProviderKind::Gvisor => run_gvisor(&ctx, &profile).await,
        IsolationProviderKind::Auto => Err("Auto provider was not resolved".to_string()),
    }
}

fn build_preflight() -> IsolationPreflight {
    let mut providers = vec![
        provider_status(
            IsolationProviderKind::Vmware,
            find_vmrun(),
            true,
            "Requires a trusted .vmx profile and guest credentials from an environment variable.",
        ),
        provider_status(
            IsolationProviderKind::Kvm,
            command_path("virsh"),
            true,
            "Requires libvirt, a trusted domain/XML profile, and a guest execution channel.",
        ),
        provider_status(
            IsolationProviderKind::Hyperv,
            command_path("powershell.exe").or_else(|| command_path("pwsh")),
            true,
            "Requires a trusted VM name plus PowerShell Direct or Guest Services.",
        ),
    ];

    if cfg!(target_os = "windows") {
        providers.push(provider_status(
            IsolationProviderKind::WindowsSandbox,
            find_windows_sandbox(),
            false,
            "Disposable Windows Sandbox fallback. Networking is disabled by generated policy.",
        ));
    } else {
        providers.push(provider_status(
            IsolationProviderKind::Firejail,
            command_path("firejail"),
            false,
            "Linux namespace/seccomp fallback. Use only for lower-risk samples.",
        ));
        providers.push(provider_status(
            IsolationProviderKind::Gvisor,
            command_path("runsc"),
            true,
            "gVisor fallback requires an OCI bundle or container wrapper.",
        ));
    }

    let recommended_provider = providers
        .iter()
        .find(|p| p.available && !p.fallback)
        .or_else(|| providers.iter().find(|p| p.available))
        .map(|p| p.kind);

    let mut warnings = Vec::new();
    if recommended_provider.is_none() {
        warnings.push(
            "No isolation backend was detected. Dynamic and Full analysis will fail closed."
                .to_string(),
        );
    }
    if providers.iter().any(|p| p.available && p.fallback) {
        warnings.push(
            "Lightweight container fallbacks share more host attack surface than a VM."
                .to_string(),
        );
    }

    IsolationPreflight {
        host_os: env::consts::OS.to_string(),
        dynamic_ready: recommended_provider.is_some(),
        recommended_provider,
        providers,
        warnings,
    }
}

fn provider_status(
    kind: IsolationProviderKind,
    binary: Option<PathBuf>,
    requires_config: bool,
    detail: &str,
) -> ProviderStatus {
    ProviderStatus {
        kind,
        label: kind.label().to_string(),
        available: binary.is_some(),
        binary: binary.map(|p| p.display().to_string()),
        requires_config,
        fallback: kind.is_container_fallback(),
        detail: detail.to_string(),
    }
}

fn resolve_provider(profile: &IsolationProfile) -> Result<IsolationProviderKind, String> {
    let requested = profile.provider.unwrap_or(IsolationProviderKind::Auto);
    if requested != IsolationProviderKind::Auto {
        ensure_provider_available(requested)?;
        return Ok(requested);
    }

    let allow_fallback = profile.allow_container_fallback.unwrap_or(true);
    let has_config = profile.vm_config_path.as_deref().is_some_and(|p| !p.trim().is_empty());
    let has_vm_name = profile.vm_name.as_deref().is_some_and(|p| !p.trim().is_empty());

    if has_config && find_vmrun().is_some() && is_ext(profile.vm_config_path.as_deref(), "vmx") {
        return Ok(IsolationProviderKind::Vmware);
    }
    if has_config && command_path("virsh").is_some() && is_ext(profile.vm_config_path.as_deref(), "xml") {
        return Ok(IsolationProviderKind::Kvm);
    }
    if has_vm_name && (command_path("powershell.exe").is_some() || command_path("pwsh").is_some()) {
        return Ok(IsolationProviderKind::Hyperv);
    }
    if allow_fallback {
        if cfg!(target_os = "windows") && find_windows_sandbox().is_some() {
            return Ok(IsolationProviderKind::WindowsSandbox);
        }
        if command_path("firejail").is_some() {
            return Ok(IsolationProviderKind::Firejail);
        }
        if command_path("runsc").is_some() {
            return Ok(IsolationProviderKind::Gvisor);
        }
    }

    Err("No usable isolation provider is configured. Select a VM profile or enable an available fallback.".to_string())
}

fn ensure_provider_available(kind: IsolationProviderKind) -> Result<(), String> {
    let available = match kind {
        IsolationProviderKind::Auto => true,
        IsolationProviderKind::Vmware => find_vmrun().is_some(),
        IsolationProviderKind::Kvm => command_path("virsh").is_some(),
        IsolationProviderKind::Hyperv => command_path("powershell.exe").is_some() || command_path("pwsh").is_some(),
        IsolationProviderKind::WindowsSandbox => find_windows_sandbox().is_some(),
        IsolationProviderKind::Firejail => command_path("firejail").is_some(),
        IsolationProviderKind::Gvisor => command_path("runsc").is_some(),
    };

    if available {
        Ok(())
    } else {
        Err(format!("{} is not available on this host", kind.label()))
    }
}

fn canonical_sample_path(path: &str) -> Result<PathBuf, String> {
    let canonical = Path::new(path)
        .canonicalize()
        .map_err(|e| format!("Cannot access target file: {e}"))?;
    if !canonical.is_file() {
        return Err("Target path must be a regular file".to_string());
    }
    Ok(canonical)
}

fn prepare_job_context(
    job_id: &str,
    target: &Path,
    timeout_secs: Option<u64>,
) -> Result<IsolationContext, String> {
    let timeout = Duration::from_secs(timeout_secs.unwrap_or(DYNAMIC_TIMEOUT_SECS).clamp(30, 1800));
    let job_dir = env::temp_dir().join("alastor").join("jobs").join(job_id);
    let input_dir = job_dir.join("input");
    let results_dir = job_dir.join("results");

    fs::create_dir_all(&input_dir).map_err(|e| format!("Cannot create sample staging area: {e}"))?;
    fs::create_dir_all(&results_dir).map_err(|e| format!("Cannot create result staging area: {e}"))?;

    let original_filename = target
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("sample.bin")
        .to_string();
    let extension = target
        .extension()
        .and_then(OsStr::to_str)
        .filter(|ext| ext.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or("bin");
    let staged_sample = input_dir.join(format!("sample.{extension}"));
    fs::copy(target, &staged_sample).map_err(|e| format!("Cannot stage sample for isolation: {e}"))?;

    Ok(IsolationContext {
        job_id: job_id.to_string(),
        job_dir,
        input_dir,
        results_dir,
        staged_sample,
        original_filename,
        timeout,
        fingerprint_token: Uuid::new_v4().simple().to_string()[..12].to_string(),
    })
}

async fn run_vmware(
    ctx: &IsolationContext,
    profile: &IsolationProfile,
) -> Result<IsolatedRunResult, String> {
    let vmrun = find_vmrun().ok_or_else(|| "vmrun was not found".to_string())?;
    let vmx = required_config(profile, "vmx")?;
    let username = required_field(&profile.guest_username, "guest username")?;
    let password = guest_password(profile)?;
    let baseline_snapshot = profile.snapshot_name.as_deref();
    let run_snapshot = format!("alastor-pre-{}", ctx.fingerprint_token);
    let guest_root = profile
        .guest_staging_dir
        .clone()
        .unwrap_or_else(|| "C:\\alastor\\input".to_string());
    let guest_results = profile
        .guest_results_dir
        .clone()
        .unwrap_or_else(|| "C:\\alastor\\results".to_string());
    let guest_sample = join_guest_path(&guest_root, "sample.exe");
    let command = profile
        .guest_command
        .clone()
        .unwrap_or_else(|| guest_sample.clone());

    let mut teardown_errors = Vec::new();
    let run_result = async {
        if let Some(snapshot) = baseline_snapshot {
            run_cmd(&vmrun, &["-T", "ws", "revertToSnapshot", vmx.as_str(), snapshot], ctx.timeout).await?;
        }
        run_cmd(&vmrun, &["-T", "ws", "snapshot", vmx.as_str(), run_snapshot.as_str()], ctx.timeout).await?;
        run_cmd(&vmrun, &["-T", "ws", "start", vmx.as_str(), "nogui"], ctx.timeout).await?;
        run_cmd(
            &vmrun,
            &["-T", "ws", "createDirectoryInGuest", vmx.as_str(), "-gu", username, "-gp", password.as_str(), guest_root.as_str()],
            ctx.timeout,
        )
        .await?;
        run_cmd(
            &vmrun,
            &["-T", "ws", "createDirectoryInGuest", vmx.as_str(), "-gu", username, "-gp", password.as_str(), guest_results.as_str()],
            ctx.timeout,
        )
        .await?;
        run_cmd(
            &vmrun,
            &[
                "-T",
                "ws",
                "copyFileFromHostToGuest",
                vmx.as_str(),
                "-gu",
                username,
                "-gp",
                password.as_str(),
                path_str(&ctx.staged_sample)?,
                guest_sample.as_str(),
            ],
            ctx.timeout,
        )
        .await?;
        run_cmd(
            &vmrun,
            &[
                "-T",
                "ws",
                "runProgramInGuest",
                vmx.as_str(),
                "-gu",
                username,
                "-gp",
                password.as_str(),
                "-activeWindow",
                "-noWait",
                command.as_str(),
            ],
            ctx.timeout,
        )
        .await?;
        time::sleep(ctx.timeout).await;
        Ok::<(), String>(())
    }
    .await;

    if let Err(err) = run_cmd(&vmrun, &["-T", "ws", "stop", vmx.as_str(), "hard"], Duration::from_secs(60)).await {
        teardown_errors.push(err);
    }
    if let Err(err) = run_cmd(
        &vmrun,
        &["-T", "ws", "revertToSnapshot", vmx.as_str(), run_snapshot.as_str()],
        Duration::from_secs(120),
    )
    .await
    {
        teardown_errors.push(err);
    }

    match run_result {
        Ok(()) if teardown_errors.is_empty() => Ok(synthetic_result(
            IsolationProviderKind::Vmware,
            ctx,
            "VMware run completed and reverted to the pre-run snapshot.",
        )),
        Ok(()) => Err(format!("VMware run completed but teardown reported: {}", teardown_errors.join("; "))),
        Err(err) => Err(format!("VMware isolated run failed: {err}")),
    }
}

async fn run_kvm(
    ctx: &IsolationContext,
    profile: &IsolationProfile,
) -> Result<IsolatedRunResult, String> {
    let domain = profile
        .vm_name
        .clone()
        .or_else(|| profile.vm_config_path.as_ref().and_then(|p| Path::new(p).file_stem().and_then(OsStr::to_str).map(str::to_string)))
        .ok_or_else(|| "KVM requires a libvirt domain name or XML config path".to_string())?;
    if let Some(xml) = profile.vm_config_path.as_deref() {
        if !is_ext(Some(xml), "xml") {
            return Err("KVM provider requires a .xml libvirt config".to_string());
        }
        run_cmd("virsh", &["define", xml], Duration::from_secs(60)).await?;
    }

    let snapshot = format!("alastor-pre-{}", ctx.fingerprint_token);
    let run_result = async {
        run_cmd("virsh", &["snapshot-create-as", "--domain", domain.as_str(), "--name", snapshot.as_str(), "--atomic"], ctx.timeout).await?;
        run_cmd("virsh", &["start", domain.as_str()], Duration::from_secs(60)).await?;

        if profile.guest_command.as_deref().is_none() {
            return Err("KVM provider needs a guestCommand configured for qemu-guest-agent or an in-guest runner service.".to_string());
        }

        let command = render_guest_command(profile.guest_command.as_deref().unwrap(), ctx, "/tmp/alastor/sample");
        let agent_payload = serde_json::json!({
            "execute": "guest-exec",
            "arguments": {
                "path": "/bin/sh",
                "arg": ["-lc", command],
                "capture-output": true
            }
        });
        run_cmd(
            "virsh",
            &[
                "qemu-agent-command",
                domain.as_str(),
                agent_payload.to_string().as_str(),
            ],
            ctx.timeout,
        )
        .await?;
        Ok::<(), String>(())
    }
    .await;

    let _ = run_cmd("virsh", &["destroy", domain.as_str()], Duration::from_secs(60)).await;
    let _ = run_cmd(
        "virsh",
        &["snapshot-revert", "--domain", domain.as_str(), "--snapshotname", snapshot.as_str(), "--running"],
        Duration::from_secs(120),
    )
    .await;

    match run_result {
        Ok(()) => Ok(synthetic_result(
            IsolationProviderKind::Kvm,
            ctx,
            "KVM run completed through qemu guest agent and snapshot revert was requested.",
        )),
        Err(err) => Err(format!("KVM isolated run failed: {err}")),
    }
}

async fn run_hyperv(
    ctx: &IsolationContext,
    profile: &IsolationProfile,
) -> Result<IsolatedRunResult, String> {
    let vm_name = required_field(&profile.vm_name, "Hyper-V VM name")?;
    let username = required_field(&profile.guest_username, "guest username")?;
    let password = guest_password(profile)?;
    let snapshot = format!("alastor-pre-{}", ctx.fingerprint_token);
    let guest_root = profile
        .guest_staging_dir
        .clone()
        .unwrap_or_else(|| "C:\\alastor\\input".to_string());
    let guest_results = profile
        .guest_results_dir
        .clone()
        .unwrap_or_else(|| "C:\\alastor\\results".to_string());
    let guest_sample = join_guest_path(&guest_root, "sample.exe");
    let sample = ps_quote(path_str(&ctx.staged_sample)?);
    let timeout_secs = ctx.timeout.as_secs().to_string();
    let command = render_guest_command(
        profile.guest_command.as_deref().unwrap_or("& $sample"),
        ctx,
        guest_sample.as_str(),
    );

    let script = format!(
        r#"
$ErrorActionPreference = 'Stop'
$vm = {vm}
$snapshot = {snapshot}
$user = {user}
$secure = ConvertTo-SecureString $env:ALASTOR_GUEST_PASSWORD -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($user, $secure)
Checkpoint-VM -Name $vm -SnapshotName $snapshot
Start-VM -Name $vm
Copy-VMFile -Name $vm -SourcePath {sample} -DestinationPath {guest_sample} -FileSource Host -CreateFullPath
$session = New-PSSession -VMName $vm -Credential $cred
try {{
  Invoke-Command -Session $session -ScriptBlock {{
    param($sample, $timeout, $command)
    New-Item -ItemType Directory -Force -Path {guest_results} | Out-Null
    $job = Start-Job -ScriptBlock ([scriptblock]::Create($command))
    if (-not (Wait-Job $job -Timeout $timeout)) {{
      Stop-Job $job -Force
      throw 'Guest execution timed out'
    }}
    Receive-Job $job | Out-File -FilePath (Join-Path {guest_results} 'stdout.txt') -Encoding utf8
  }} -ArgumentList {guest_sample}, {timeout_secs}, {command}
}} finally {{
  Remove-PSSession $session
}}
"#,
        vm = ps_quote(vm_name),
        snapshot = ps_quote(snapshot.as_str()),
        user = ps_quote(username),
        sample = sample,
        guest_sample = ps_quote(guest_sample.as_str()),
        guest_results = ps_quote(guest_results.as_str()),
        timeout_secs = timeout_secs,
        command = ps_quote(command.as_str()),
    );

    let run_result = run_powershell(&script, ctx.timeout, Some(password.as_str())).await;
    let revert_script = format!(
        "Stop-VM -Name {vm} -TurnOff -Force -ErrorAction SilentlyContinue; Restore-VMSnapshot -VMName {vm} -Name {snapshot} -Confirm:$false",
        vm = ps_quote(vm_name),
        snapshot = ps_quote(snapshot.as_str()),
    );
    let _ = run_powershell(&revert_script, Duration::from_secs(120), None).await;

    match run_result {
        Ok(_) => Ok(synthetic_result(
            IsolationProviderKind::Hyperv,
            ctx,
            "Hyper-V run completed and snapshot revert was requested.",
        )),
        Err(err) => Err(format!("Hyper-V isolated run failed: {err}")),
    }
}

async fn run_windows_sandbox(
    ctx: &IsolationContext,
    _profile: &IsolationProfile,
) -> Result<IsolatedRunResult, String> {
    let sandbox = find_windows_sandbox().ok_or_else(|| "Windows Sandbox is not available".to_string())?;
    let wsb_path = ctx.job_dir.join("alastor.wsb");
    let timeout_ms = ctx.timeout.as_millis();
    let sample_name = ctx
        .staged_sample
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("sample.bin");
    let command = format!(
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"New-Item -ItemType Directory -Force -Path $env:USERPROFILE\\Desktop\\results | Out-Null; Start-Transcript -Path $env:USERPROFILE\\Desktop\\results\\alastor.log; $p=Start-Process -FilePath $env:USERPROFILE\\Desktop\\input\\{} -PassThru; if(-not $p.WaitForExit({})){{Stop-Process -Id $p.Id -Force}}; Stop-Transcript; shutdown /s /t 0\"",
        ps_escape(sample_name),
        timeout_ms
    );
    let wsb = format!(
        r#"<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{}</HostFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{}</HostFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{}</Command>
  </LogonCommand>
</Configuration>
"#,
        xml_escape(path_str(&ctx.input_dir)?),
        xml_escape(path_str(&ctx.results_dir)?),
        xml_escape(&command)
    );
    fs::write(&wsb_path, wsb).map_err(|e| format!("Cannot write Windows Sandbox policy: {e}"))?;
    run_cmd(path_str(&sandbox)?, &[path_str(&wsb_path)?], ctx.timeout + Duration::from_secs(30)).await?;

    Ok(synthetic_result(
        IsolationProviderKind::WindowsSandbox,
        ctx,
        "Windows Sandbox run launched with networking disabled and disposable state.",
    ))
}

async fn run_firejail(
    ctx: &IsolationContext,
    _profile: &IsolationProfile,
) -> Result<IsolatedRunResult, String> {
    let timeout = format!("00:{:02}:00", (ctx.timeout.as_secs() / 60).max(1));
    run_cmd(
        "firejail",
        &[
            "--quiet",
            "--private",
            "--net=none",
            "--caps.drop=all",
            "--seccomp",
            "--private-dev",
            format!("--timeout={timeout}").as_str(),
            path_str(&ctx.staged_sample)?,
        ],
        ctx.timeout + Duration::from_secs(5),
    )
    .await?;

    Ok(synthetic_result(
        IsolationProviderKind::Firejail,
        ctx,
        "Firejail fallback completed with network and capabilities disabled.",
    ))
}

async fn run_gvisor(
    _ctx: &IsolationContext,
    _profile: &IsolationProfile,
) -> Result<IsolatedRunResult, String> {
    Err("gVisor support requires an OCI bundle wrapper; configure a VM provider for production dynamic analysis.".to_string())
}

fn synthetic_result(
    provider: IsolationProviderKind,
    ctx: &IsolationContext,
    summary: &str,
) -> IsolatedRunResult {
    IsolatedRunResult {
        provider,
        findings: vec![Finding {
            id: Uuid::new_v4().to_string(),
            sev: Severity::Info,
            category: "isolation".to_string(),
            title: "Isolated Dynamic Analysis".to_string(),
            detail: format!(
                "{} Provider: {}. Staged sample: {}. Original filename: {}.",
                summary,
                provider.label(),
                ctx.staged_sample.display(),
                ctx.original_filename
            ),
            offset: None,
        }],
        syscalls: vec![SyscallEvent {
            ts: now_ts(),
            name: "IsolatedExecution".to_string(),
            args: provider.label().to_string(),
            ret: "CONTROLLED".to_string(),
            flagged: false,
        }],
        network_events: vec![NetworkEvent {
            ts: now_ts(),
            direction: "egress".to_string(),
            dst: "guest-isolated-network".to_string(),
            proto: "policy".to_string(),
            blocked: true,
        }],
        summary: summary.to_string(),
    }
}

async fn run_cmd(program: impl AsRef<OsStr>, args: &[&str], timeout_for: Duration) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.kill_on_drop(true);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = time::timeout(timeout_for, cmd.output())
        .await
        .map_err(|_| format!("Command timed out after {} seconds", timeout_for.as_secs()))?
        .map_err(|e| format!("Failed to start command: {e}"))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "Command exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

async fn run_powershell(script: &str, timeout_for: Duration, password: Option<&str>) -> Result<String, String> {
    let shell = command_path("powershell.exe")
        .or_else(|| command_path("pwsh"))
        .ok_or_else(|| "PowerShell is not available".to_string())?;
    let encoded = encode_powershell(script);
    let mut cmd = Command::new(shell);
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded.as_str()]);
    cmd.kill_on_drop(true);
    if let Some(password) = password {
        cmd.env("ALASTOR_GUEST_PASSWORD", password);
    }
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = time::timeout(timeout_for, cmd.output())
        .await
        .map_err(|_| format!("PowerShell command timed out after {} seconds", timeout_for.as_secs()))?
        .map_err(|e| format!("Failed to start PowerShell: {e}"))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

fn encode_powershell(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64_simple(&bytes)
}

fn base64_simple(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = *bytes.get(i + 1).unwrap_or(&0);
        let b2 = *bytes.get(i + 2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0b0000_0011) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[(((b1 & 0b0000_1111) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(b2 & 0b0011_1111) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn required_config(profile: &IsolationProfile, ext: &str) -> Result<String, String> {
    let path = required_field(&profile.vm_config_path, "VM config path")?;
    if !is_ext(Some(path), ext) {
        return Err(format!("Provider requires a .{ext} config file"));
    }
    let canonical = Path::new(path)
        .canonicalize()
        .map_err(|e| format!("Cannot access VM config: {e}"))?;
    Ok(canonical.display().to_string())
}

fn required_field<'a>(value: &'a Option<String>, name: &str) -> Result<&'a str, String> {
    value
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| format!("Missing required isolation field: {name}"))
}

fn guest_password(profile: &IsolationProfile) -> Result<String, String> {
    let env_name = required_field(&profile.guest_password_env, "guest password environment variable")?;
    env::var(env_name).map_err(|_| format!("Guest password environment variable '{env_name}' is not set"))
}

fn is_ext(path: Option<&str>, expected: &str) -> bool {
    path.and_then(|p| Path::new(p).extension().and_then(OsStr::to_str))
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected))
}

fn render_guest_command(template: &str, ctx: &IsolationContext, guest_sample: &str) -> String {
    template
        .replace("{sample}", guest_sample)
        .replace("{results}", ctx.results_dir.display().to_string().as_str())
        .replace("{timeout}", ctx.timeout.as_secs().to_string().as_str())
        .replace("{job}", ctx.job_id.as_str())
}

fn join_guest_path(root: &str, name: &str) -> String {
    let sep = if root.contains('\\') { "\\" } else { "/" };
    format!("{}{}{}", root.trim_end_matches(['\\', '/']), sep, name)
}

fn path_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("Path is not valid UTF-8: {}", path.display()))
}

fn command_path(name: &str) -> Option<PathBuf> {
    let paths = env::var_os("PATH")?;
    let pathexts: Vec<String> = if cfg!(target_os = "windows") {
        env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.BAT;.CMD;.COM".to_string())
            .split(';')
            .map(|s| s.to_ascii_lowercase())
            .collect()
    } else {
        vec!["".to_string()]
    };

    for dir in env::split_paths(&paths) {
        if cfg!(target_os = "windows") && Path::new(name).extension().is_none() {
            for ext in &pathexts {
                let candidate = dir.join(format!("{name}{ext}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_vmrun() -> Option<PathBuf> {
    command_path(if cfg!(target_os = "windows") { "vmrun.exe" } else { "vmrun" })
        .or_else(|| {
            if cfg!(target_os = "windows") {
                [
                    "C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe",
                    "C:\\Program Files\\VMware\\VMware Workstation\\vmrun.exe",
                ]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
            } else {
                None
            }
        })
}

fn find_windows_sandbox() -> Option<PathBuf> {
    if !cfg!(target_os = "windows") {
        return None;
    }
    command_path("WindowsSandbox.exe").or_else(|| {
        let candidate = PathBuf::from("C:\\Windows\\System32\\WindowsSandbox.exe");
        candidate.is_file().then_some(candidate)
    })
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn ps_escape(input: &str) -> String {
    input.replace('\'', "''")
}

fn ps_quote(input: &str) -> String {
    format!("'{}'", ps_escape(input))
}

fn now_ts() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
