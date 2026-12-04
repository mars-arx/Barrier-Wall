#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

<#
.SYNOPSIS
    Barrier Wall — Phase 1 Master Build, Diverse Double-Compile (DDC), Verification
    & Simulated m.M.A.R.r.s.s. Golden-Image Hash Orchestrator.
.NOTES
    Orchestration only: never acts as an in-ring authority and never clears POST_RECOVERY_HOLD.
    IP Posture (SOFTWALL_06_IP_TIMING): LOCKED — Defensive Open Publication.
#>

param(
    [int]$SeedCount = 100000,
    [string]$TlaToolsJar = ""
)

$RepoRoot = Split-Path -Parent $PSScriptRoot
Write-Host "=== BARRIER WALL PHASE 1 VERIFICATION RUNNER ===" -ForegroundColor Cyan
Write-Host "Repo Root      : $RepoRoot"
Write-Host "Seed Budget    : $SeedCount"
Write-Host "IP Posture     : DEFENSIVE_OPEN_PUBLICATION (SOFTWALL_06_IP_TIMING LOCKED)"
Write-Host "Control Pool   : 0 / 127 Allocated (UNASSIGNED_REJECT)"

# 1. Cerberus C99 Build + Multi-Compiler Diverse Double-Compiling (DDC)
$CerberusSrc = Join-Path $RepoRoot "cerberus\barrier_wall_cerberus.c"
$OutLib = if ($IsLinux) { Join-Path $RepoRoot "cerberus\libbarrier_wall_cerberus.so" } else { Join-Path $RepoRoot "cerberus\barrier_wall_cerberus.dll" }

$Gcc = Get-Command gcc -ErrorAction SilentlyContinue
$Clang = Get-Command clang -ErrorAction SilentlyContinue
if ($null -ne $Gcc) {
    Write-Host "[1/5] Compiling Cerberus C99 with GCC (strict zero-VLA, bounded stack)..." -ForegroundColor Yellow
    & gcc -std=c99 -O2 -shared -fPIC -Wall -Wextra -Werror -Wswitch-enum -Wvla -Wstack-usage=4096 $CerberusSrc -o $OutLib
    $GccHash = (Get-FileHash -Algorithm SHA256 $OutLib).Hash
    Write-Host "      GCC Artifact SHA-256: $GccHash" -ForegroundColor Green
} else {
    Write-Warning "GCC not found in PATH — install MinGW-w64 or GCC to build Cerberus C."
}

if ($null -ne $Clang) {
    $ClangLib = "$OutLib.clang"
    Write-Host "[1b]  Diverse Double-Compiling Cerberus C99 with Clang..." -ForegroundColor Yellow
    & clang -std=c99 -O2 -shared -fPIC -Wall -Wextra -Werror -Wswitch-enum -Wvla $CerberusSrc -o $ClangLib
    $ClangHash = (Get-FileHash -Algorithm SHA256 $ClangLib).Hash
    Write-Host "      Clang Artifact SHA-256: $ClangHash" -ForegroundColor Green
}

# 2. Optional CBMC Formal Bounded Model Check on Cerberus C
$Cbmc = Get-Command cbmc -ErrorAction SilentlyContinue
if ($null -ne $Cbmc) {
    Write-Host "[2/5] Running CBMC bounded memory & overflow verification on Cerberus C..." -ForegroundColor Yellow
    & cbmc $CerberusSrc --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --unwind 65
} else {
    Write-Host "[2/5] CBMC not installed in PATH (optional local formal C check skipped)." -ForegroundColor DarkYellow
}

# 3. Minerva C# (.NET 8) Independent Backup Sentinel Build & Self-Check
$Dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
if ($null -ne $Dotnet) {
    Write-Host "[3/5] Building & running Minerva C# (.NET 8) strict static-buffer sentinel..." -ForegroundColor Yellow
    & dotnet run --project (Join-Path $RepoRoot "minerva\BarrierWallMinerva.csproj") --configuration Release
} else {
    Write-Host "[3/5] dotnet SDK not found in PATH (install .NET 8 SDK to verify Minerva C#)." -ForegroundColor DarkYellow
}

# 4. Phase 0 Formal Model Check (Python BFS Pre-Screen + Optional Java TLC)
Write-Host "[4/5] Running Phase 0 Layer 2 exhaustive BFS pre-screen..." -ForegroundColor Yellow
& python3 (Join-Path $RepoRoot "harness\layer_two_model_check.py")
if ($TlaToolsJar -ne "" -and (Test-Path $TlaToolsJar)) {
    Write-Host "[4b]  Running Java TLC over BarrierWallLayerTwo.tla..." -ForegroundColor Yellow
    & java -XX:+UseParallelGC -cp $TlaToolsJar tlc2.TLC -workers auto `
        -config (Join-Path $RepoRoot "formal\BarrierWallLayerTwo.cfg") `
        (Join-Path $RepoRoot "formal\BarrierWallLayerTwo.tla")
}

# 5. Python Causal-Tick SIMULATION_HARNESS (ACCEPTANCE_01..07 + N Fault-Injected Seeds)
if (Test-Path $OutLib) {
    Write-Host "[5/5] Running Python SIMULATION_HARNESS ($SeedCount deterministic seeds)..." -ForegroundColor Yellow
    & python3 (Join-Path $RepoRoot "harness\simulation_harness.py") --lib $OutLib --seeds $SeedCount
    $BundlePath = Join-Path $RepoRoot "evidence\sample_forensic_bundle.json"
    $BundleHash = (Get-FileHash -Algorithm SHA256 $BundlePath).Hash
    Write-Host "      Forensic Bundle SHA-256: $BundleHash" -ForegroundColor Green
}

Write-Host "=== RUNNER COMPLETE | REMEMBER: SIMULATION_QUALIFIED != PHYSICAL_QUALIFIED ===" -ForegroundColor Cyan
