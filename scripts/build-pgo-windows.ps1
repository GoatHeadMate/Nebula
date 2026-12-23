<#
.SYNOPSIS
    Automated 3-stage PGO Release build script for Nebula on Windows MSVC.
.DESCRIPTION
    Uses ONLY pure offline in-memory training (`--inmem-only --train`, `--train`)
    with ZERO Windows network socket I/O, and passes explicit `--target`.
#>
param(
    [switch]$Mimalloc,
    [string]$OutDir = "target-pgo\out",
    [string]$BaseTargetDir = "target-pgo"
)

$ErrorActionPreference = "Stop"

$hostTarget = (& rustc -vV | Select-String '^host:').ToString().Split(':')[1].Trim()
$sysroot = (& rustc --print sysroot).Trim()
$llvmProfdata = Get-ChildItem -Path $sysroot -Recurse -Filter "llvm-profdata.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
if (-not $llvmProfdata) {
    throw "llvm-profdata.exe not found under $sysroot. Run: rustup component add llvm-tools-preview"
}

$variant = if ($Mimalloc) { "mimalloc" } else { "system" }
$featArgs = if ($Mimalloc) { @("--features", "mimalloc") } else { @() }

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $rawDir = Join-Path $repoRoot "$BaseTargetDir\profraw-$variant"
    $merged = Join-Path $repoRoot "$BaseTargetDir\merged-$variant.profdata"
    $instDir = Join-Path $repoRoot "$BaseTargetDir\inst-$variant"
    $useDir = Join-Path $repoRoot "$BaseTargetDir\use-$variant"
    $absOut = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $repoRoot $OutDir }

    New-Item -ItemType Directory -Force -Path $rawDir, $absOut, (Join-Path $absOut "examples") | Out-Null
    Get-ChildItem -Path $rawDir -Filter "*.profraw" -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force

    Write-Host "[build-pgo-win] Stage 1/3: Instrumented build ($variant, target=$hostTarget)..."
    $env:RUSTFLAGS = "-Cprofile-generate=$rawDir"
    $env:CARGO_TARGET_DIR = $instDir
    & cargo build --release --target $hostTarget -p nebula-cli --bin nebula @featArgs
    if ($LASTEXITCODE -ne 0) { throw "instrumented nebula build failed" }
    & cargo build --release --target $hostTarget -p nebula-runtime --example hot_paths @featArgs
    if ($LASTEXITCODE -ne 0) { throw "instrumented hot_paths build failed" }
    & cargo build --release --target $hostTarget -p nebula-tun --example tun_bench @featArgs
    if ($LASTEXITCODE -ne 0) { throw "instrumented tun_bench build failed" }
    & cargo build --release --target $hostTarget -p nebula-outbound --example crypto_bench @featArgs
    if ($LASTEXITCODE -ne 0) { throw "instrumented crypto_bench build failed" }

    Write-Host "[build-pgo-win] Stage 2/3: Pure offline in-memory training (ZERO network I/O)..."
    $env:LLVM_PROFILE_FILE = Join-Path $rawDir "nebula-%p-%m.profraw"
    & (Join-Path $instDir "$hostTarget\release\examples\hot_paths.exe") --train | Out-Null
    & (Join-Path $instDir "$hostTarget\release\examples\tun_bench.exe") --train | Out-Null
    & (Join-Path $instDir "$hostTarget\release\examples\crypto_bench.exe") --inmem-only --train | Out-Null
    & (Join-Path $instDir "$hostTarget\release\nebula.exe") check --config configs/nebula.example.toml | Out-Null

    $rawFiles = Get-ChildItem -Path $rawDir -Filter "*.profraw" | Where-Object { $_.Length -gt 0 } | ForEach-Object { $_.FullName }
    if (-not $rawFiles) { throw "No non-empty .profraw files generated in $rawDir" }
    & $llvmProfdata merge -o $merged @rawFiles
    if ($LASTEXITCODE -ne 0) { throw "llvm-profdata merge failed" }

    Write-Host "[build-pgo-win] Stage 3/3: PGO Release build ($variant, target=$hostTarget)..."
    $env:RUSTFLAGS = "-Cprofile-use=$merged -Cllvm-args=-pgo-warn-missing-function"
    $env:CARGO_TARGET_DIR = $useDir
    & cargo build --release --target $hostTarget -p nebula-cli --bin nebula @featArgs
    if ($LASTEXITCODE -ne 0) { throw "PGO nebula build failed" }

    Copy-Item -Force (Join-Path $useDir "$hostTarget\release\nebula.exe") (Join-Path $absOut "nebula.exe")
    Write-Host "[build-pgo-win] Done! Output: $(Join-Path $absOut 'nebula.exe')"
} finally {
    Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
    Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue
    Remove-Item Env:LLVM_PROFILE_FILE -ErrorAction SilentlyContinue
    Pop-Location
}
