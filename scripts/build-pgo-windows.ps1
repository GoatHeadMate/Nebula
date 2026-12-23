<#
.SYNOPSIS
    Automated 3-stage PGO Release build script for Nebula on Windows MSVC.
.DESCRIPTION
    Uses only safe, non-stress offline in-memory benchmarks for PGO profile training
    (never runs high-concurrency Windows loopback floods).
#>
param(
    [switch]$Mimalloc,
    [string]$OutDir = "target-pgo\out",
    [string]$BaseTargetDir = "target-pgo"
)

$ErrorActionPreference = "Stop"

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
    Get-ChildItem -Path $rawDir -Filter "*.profraw" -ErrorAction SilentlyContinue | Remove-Item -Force

    Write-Host "[build-pgo-win] Stage 1/3: Instrumented build ($variant)..."
    $env:RUSTFLAGS = "-Cprofile-generate=$rawDir"
    $env:CARGO_TARGET_DIR = $instDir
    & cargo build --release -p nebula-cli --bin nebula @featArgs
    if ($LASTEXITCODE -ne 0) { throw "instrumented nebula build failed" }
    & cargo build --release -p nebula-runtime --example hot_paths @featArgs
    if ($LASTEXITCODE -ne 0) { throw "instrumented hot_paths build failed" }
    & cargo build --release -p nebula-tun --example tun_bench @featArgs
    if ($LASTEXITCODE -ne 0) { throw "instrumented tun_bench build failed" }
    & cargo build --release -p nebula-outbound --example crypto_bench @featArgs
    if ($LASTEXITCODE -ne 0) { throw "instrumented crypto_bench build failed" }

    Write-Host "[build-pgo-win] Stage 2/3: Safe offline in-memory training..."
    $env:LLVM_PROFILE_FILE = Join-Path $rawDir "nebula-%p-%m.profraw"
    $env:CRYPTO_BENCH_MIB = "128"
    & (Join-Path $instDir "release\examples\hot_paths.exe") | Out-Null
    & (Join-Path $instDir "release\examples\tun_bench.exe") | Out-Null
    & (Join-Path $instDir "release\examples\crypto_bench.exe") | Out-Null
    & (Join-Path $instDir "release\nebula.exe") check --config configs/nebula.example.toml | Out-Null

    $rawFiles = Get-ChildItem -Path $rawDir -Filter "*.profraw" | ForEach-Object { $_.FullName }
    if (-not $rawFiles) { throw "No .profraw files generated in $rawDir" }
    & $llvmProfdata merge -o $merged @rawFiles
    if ($LASTEXITCODE -ne 0) { throw "llvm-profdata merge failed" }

    Write-Host "[build-pgo-win] Stage 3/3: PGO Release build ($variant)..."
    $env:RUSTFLAGS = "-Cprofile-use=$merged -Cllvm-args=-pgo-warn-missing-function"
    $env:CARGO_TARGET_DIR = $useDir
    & cargo build --release -p nebula-cli --bin nebula @featArgs
    if ($LASTEXITCODE -ne 0) { throw "PGO nebula build failed" }

    Copy-Item -Force (Join-Path $useDir "release\nebula.exe") (Join-Path $absOut "nebula.exe")
    Write-Host "[build-pgo-win] Done! Output: $(Join-Path $absOut 'nebula.exe')"
} finally {
    Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
    Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue
    Remove-Item Env:LLVM_PROFILE_FILE -ErrorAction SilentlyContinue
    Remove-Item Env:CRYPTO_BENCH_MIB -ErrorAction SilentlyContinue
    Pop-Location
}
