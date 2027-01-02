$ErrorActionPreference = 'Stop'
$timings = [ordered]@{}
$overall = [Diagnostics.Stopwatch]::StartNew()
# Test log for the honest live-gate summary (CI-INTEROP-1, owner decision
# 27.12): the Tests step tees its output here; the finally block renders
# the skip summary into the step summary.
$testLogRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { (Get-Location).Path }
$testLog = Join-Path $testLogRoot 'core-test.log'

function Invoke-Timed([string] $Name, [scriptblock] $Command) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        & $Command
        if ($LASTEXITCODE -ne 0) {
            throw "$Name failed with exit code $LASTEXITCODE"
        }
    } finally {
        $timer.Stop()
        $timings[$Name] = [Math]::Round($timer.Elapsed.TotalSeconds, 1)
    }
}

try {
    if ($env:BUILD_MODE -eq 'FAST') {
        if ($env:RUSTC_WRAPPER -ne 'sccache') {
            throw 'FAST mode requires the sccache Rust compiler wrapper'
        }
        sccache --zero-stats
        if ($LASTEXITCODE -ne 0) { throw 'Unable to start sccache' }
    }
    $setupSeconds = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [long]$env:CI_START
    $package = (cargo metadata --no-deps --format-version 1 --locked | ConvertFrom-Json).packages |
        Where-Object name -eq 'aeris-core'
    if ($LASTEXITCODE -ne 0 -or -not $package.rust_version) {
        throw 'Unable to determine the minimum supported Rust version'
    }
    $minimum = $package.rust_version
    $rustVersion = (rustc --version)
    $cargoVersion = (cargo --version)
    Invoke-Timed 'Minimum Rust' {
        rustup toolchain install $minimum --profile minimal
        if ($LASTEXITCODE -ne 0) { throw 'Minimum Rust installation failed' }
        cargo "+$minimum" check --workspace --all-targets --locked
    }
    Invoke-Timed 'Formatting' { cargo fmt --all -- --check }
    Invoke-Timed 'Clippy' { cargo clippy --workspace --all-targets --locked -- -D warnings }
    Invoke-Timed 'Tests' {
        # --show-output surfaces gated tests' self-skip markers (the
        # harness captures them by default); the teed log feeds the honest
        # live-gate summary below (CI-INTEROP-1, owner decision 27.12).
        # EAP=Continue precedent: tools/run-xray-interop.ps1 (native stderr
        # must not throw under the script-wide Stop policy).
        $ErrorActionPreference = 'Continue'
        cargo test --workspace --locked -- --show-output 2>&1 |
            Tee-Object -FilePath $testLog |
            Out-Host
    }
    Invoke-Timed 'Release build' { cargo build --workspace --release --locked --target x86_64-pc-windows-msvc }
    Invoke-Timed 'CLI smoke' {
        $root = Join-Path $env:RUNNER_TEMP 'aeris-smoke'
        New-Item -ItemType Directory -Force (Join-Path $root 'cli') | Out-Null
        Copy-Item target/x86_64-pc-windows-msvc/release/aeris-core.exe $root
        Copy-Item target/x86_64-pc-windows-msvc/release/aeris.exe $root
        Copy-Item cli/aeris.cmd (Join-Path $root 'cli')
        $env:PATH = (Join-Path $root 'cli') + ';' + $env:PATH
        Push-Location $env:RUNNER_TEMP
        try {
            $expected = & (Join-Path $root 'aeris-core.exe') version
            if ($LASTEXITCODE -ne 0 -or $expected -notmatch '^Aeris Core \S+$') {
                throw 'Core version check failed'
            }
            # M-28: `aeris` resolves through cli/aeris.cmd to the product
            # CLI aeris.exe (D-60 single user entry point); it prints the
            # bare workspace version, so compare with the core's version
            # suffix (both are CARGO_PKG_VERSION of the same workspace pin).
            $result = aeris version
            $coreVersion = ($expected -split ' ')[-1]
            if ($LASTEXITCODE -ne 0 -or $result -ne $coreVersion) {
                throw 'CLI smoke test failed'
            }
        } finally {
            Pop-Location
        }
    }
} finally {
    $overall.Stop()
    $cargoCache = if ($env:BUILD_MODE -eq 'CLEAN') { 'disabled' } elseif ($env:CARGO_CACHE_HIT -eq 'true') { 'exact hit' } else { 'miss' }
    $sccache = if ($env:BUILD_MODE -ne 'FAST') { 'disabled' } elseif ($env:SCCACHE_HIT -eq 'true') { 'exact hit' } elseif ($env:SCCACHE_HIT -eq 'false') { 'compatible fallback' } else { 'miss' }
    @(
        '## Core CI'
        ''
        "- Mode: $env:BUILD_MODE"
        "- Rust: $rustVersion"
        "- Cargo: $cargoVersion"
        "- Setup: $setupSeconds s"
        "- Cargo download cache: $cargoCache"
        "- sccache archive: $sccache"
        '- Component: Core and CLI built together; no prebuilt component restored.'
        '- Packaging: not performed.'
        ''
        '| Stage | Seconds |'
        '| --- | ---: |'
    ) | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
    foreach ($stage in $timings.GetEnumerator()) {
        "| $($stage.Key) | $($stage.Value) |" | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
    }
    "| Validation/build total | $([Math]::Round($overall.Elapsed.TotalSeconds, 1)) |" |
        Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
    if (Test-Path $testLog) {
        # Honest live-gate summary (CI-INTEROP-1): hosted runners have no
        # AERIS_* stands, so gated tests self-skip; the summary must state
        # what was NOT executed (a skipped gate is not a PASS, AGENTS §3.4).
        $testOutput = @(Get-Content $testLog)
        $ignored = 0
        foreach ($line in $testOutput) {
            if ($line -match 'test result:.*?(\d+) ignored') { $ignored += [int]$Matches[1] }
        }
        # AUD-T8-01: маркерное семейство шире одного «skip:» — стенды
        # исторически печатали также «SKIPPED:»/«skipped:»/«... skipped»
        # (основной маркер «skip:» задокументирован TESTING.md §1.1).
        # Регулярка ловит ВСЁ семейство: честная сводка не теряет
        # самопропуски ни в одном написании (иначе — «none detected»
        # при реально самоскипнувшихся гейтах).
        $skipLines = @($testOutput |
            Where-Object { $_ -match '(?i)\bskip(?:ped)?\b' } |
            ForEach-Object { $_.Trim() } |
            Sort-Object -Unique)
        '' | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
        '### Live gates (honest skips, CI-INTEROP-1)' | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
        '' | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
        '- Tests run with --show-output; gated tests self-skip without their AERIS_* environment.' |
            Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
        "- Ignored tests (#[ignore]): $ignored" | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
        if ($skipLines.Count -gt 0) {
            "- Self-skipped live/stand gates: $($skipLines.Count) distinct reasons:" |
                Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
            foreach ($line in $skipLines) {
                "    - $line" | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
            }
        } else {
            '- Self-skipped live/stand gates: none detected.' | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
        }
        '- Hosted CI provides no AERIS_* stands: the gates listed above were NOT executed. Green CI does not certify interop/driver coverage.' |
            Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
    }
    if ($env:BUILD_MODE -eq 'FAST') {
        '### sccache statistics' | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
        if (Get-Command sccache -ErrorAction SilentlyContinue) {
            sccache --version | ForEach-Object { "    $_" } | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
            sccache --stop-server | ForEach-Object { "    $_" } | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
        } else {
            '    sccache unavailable' | Add-Content -Encoding utf8 $env:GITHUB_STEP_SUMMARY
        }
    }
}
