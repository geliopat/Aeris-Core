# Builds the Xray-core binary from the pinned baseline (upstream/sources.json)
# and runs the interop tests against a real server (VLESS-over-TLS,
# VLESS-over-XHTTP h1 packet-up, VLESS-over-XHTTP/3, VLESS UDP, VLESS-over-
# XHTTP stream-up/stream-one, VMess-over-TLS TCP/UDP, GUN/grpc, A1 REALITY/
# TLS protocol compositions: VMess+REALITY, Trojan+REALITY, SS2022+REALITY,
# SS2022+TLS, A3 VMess NTP-time skew proofs). The reference is used as a
# black-box server only; nothing is ported into Aeris (clean room).
#
# Usage:
#   pwsh tools/run-xray-interop.ps1 [-XraySrc <dir>] [-SkipBuild]
#
# The checkout revision is verified against the pinned baseline before
# building; the binary lands in target/interop/ (git-ignored).

[CmdletBinding()]
param(
    [string]$XraySrc = (Join-Path $env:TEMP "aeris-xray-src"),
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot

# 1. Pinned baseline from sources.json (single source of truth).
# NOTE: sources.json may carry MULTIPLE XTLS/Xray-core entries (e.g. the
# test-only h2 stand oracle pinned at an old tag, role "test-only oracle").
# The interop baseline is the MAIN-ref entry; require exactly one match and
# fail loudly on ambiguity (incident 26.12: two entries made $baseline an
# array, the interpolation joined two hashes, and the revision check threw).
$sources = Get-Content (Join-Path $repoRoot "upstream\sources.json") -Raw | ConvertFrom-Json
$xray = @($sources | Where-Object { $_.repository -eq "XTLS/Xray-core" -and $_.ref -eq "main" })
if ($xray.Count -ne 1 -or -not $xray[0].baseline) {
    throw "XTLS/Xray-core main-ref baseline not found (or ambiguous: $($xray.Count) matches) in upstream/sources.json"
}
$baseline = $xray[0].baseline
Write-Host "Pinned Xray-core baseline: $baseline"

# 2. Checkout at the exact baseline (shallow) and verify the revision.
if (-not (Test-Path (Join-Path $XraySrc ".git"))) {
    New-Item -ItemType Directory -Force -Path $XraySrc | Out-Null
    Push-Location $XraySrc
    git init 2>&1 | Out-Null
    git remote add origin "https://github.com/XTLS/Xray-core"
    Pop-Location
}
Push-Location $XraySrc
# git writes progress to stderr; under `ErrorActionPreference = "Stop"`
# PowerShell surfaces any stderr line as a terminating NativeCommandError.
# Keep the strict preference for our own failures, tolerate git chatter.
$ErrorActionPreference = "Continue"
git fetch --depth 1 origin $baseline 2>&1 | Out-Null
git checkout -f FETCH_HEAD 2>&1 | Out-Null
$head = (git rev-parse HEAD).Trim()
$ErrorActionPreference = "Stop"
if ($head -ne $baseline) {
    Pop-Location
    throw "checkout HEAD $head does not match pinned baseline $baseline"
}
Write-Host "Checkout verified: $head"

# 3. Build the server binary.
if (-not $SkipBuild) {
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        Pop-Location
        throw "Go toolchain not found; install Go to build the Xray interop server"
    }
    $binPath = Join-Path $repoRoot "target\interop\xray.exe"
    New-Item -ItemType Directory -Force -Path (Split-Path $binPath) | Out-Null
    go build -o $binPath ./main
    if ($LASTEXITCODE -ne 0) {
        Pop-Location
        throw "go build failed with exit code $LASTEXITCODE"
    }
    Write-Host "Built: $binPath"
}
Pop-Location

# 4. Run the interop tests (they read AERIS_XRAY_BIN and skip without it).
$env:AERIS_XRAY_BIN = Join-Path $repoRoot "target\interop\xray.exe"
if (-not (Test-Path $env:AERIS_XRAY_BIN)) {
    throw "server binary not found: $($env:AERIS_XRAY_BIN) (drop -SkipBuild or build first)"
}

# 4a. VLESS over TLS (direct TCP).
Write-Host "`n=== VLESS over TLS interop ===" -ForegroundColor Cyan
cargo test -p aeris-vless --test xray_server -- --nocapture
$vlessExit = $LASTEXITCODE

# 4b. VLESS over XHTTP (packet-up mode, plain HTTP over TCP).
Write-Host "`n=== VLESS over XHTTP (h1) interop ===" -ForegroundColor Cyan
# --test-threads=1: тесты поднимают Xray-процесс; параллельный старт гоняет
# free_port/конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-xhttp-transport --test xhttp_server -- --nocapture --test-threads=1
$xhttpExit = $LASTEXITCODE

# 4c. VLESS over XHTTP/3 (QUIC + TLS + ALPN h3).
Write-Host "`n=== VLESS over XHTTP/3 (h3) interop ===" -ForegroundColor Cyan
# --test-threads=1: оба теста поднимают Xray-процесс; параллельный старт
# гоняет free_port/конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-xhttp-transport --test xhttp_h3_server -- --nocapture --test-threads=1
$h3Exit = $LASTEXITCODE

# 4d. VLESS UDP (Command=0x02, length-prefixed datagrams) over TCP+TLS.
Write-Host "`n=== VLESS UDP interop ===" -ForegroundColor Cyan
cargo test -p aeris-vless --test xray_udp_server -- --nocapture
$udpExit = $LASTEXITCODE

# 4e. VLESS over XHTTP stream modes (stream-one + stream-up) over TLS.
Write-Host "`n=== VLESS over XHTTP (stream modes) interop ===" -ForegroundColor Cyan
# --test-threads=1: тесты поднимают Xray-процесс; параллельный старт гоняет
# free_port/конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-xhttp-transport --test xhttp_stream_server -- --nocapture --test-threads=1
$streamExit = $LASTEXITCODE

# 4f. Connection orchestration layer: VLESS over TCP+TLS (hand-built NodeSpec
#     + config-file driven), via aeris-connect::connect_node.
Write-Host "`n=== aeris-connect VLESS over TCP+TLS interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test tcp_tls_interop -- --nocapture
$connectExit = $LASTEXITCODE

# 4g. Connection orchestration layer: VLESS over XHTTP packet-up over TLS,
#     via aeris-connect::connect_xhttp.
Write-Host "`n=== aeris-connect VLESS over XHTTP+TLS interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test xhttp_interop -- --nocapture
$connectXhttpExit = $LASTEXITCODE

# 4h. aeris-reality: TLS 1.3 handshake + VLESS data-path over REALITY with the
#     live HMAC certificate verifier (transport module).
Write-Host "`n=== aeris-reality REALITY interop (live HMAC) ===" -ForegroundColor Cyan
# --test-threads=1: два теста поднимают по Xray-процессу; параллельный старт
# гоняет free_port и конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-reality --test xray_reality_server -- --nocapture --test-threads=1
$realityExit = $LASTEXITCODE

# 4i. Full config->connect path over REALITY: proxy JSON with reality-opts ->
#     NodeSpec::from_proxy_json -> connect_reality -> real Xray.
Write-Host "`n=== aeris-connect VLESS over REALITY full-path interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test reality_interop -- --nocapture
$connectRealityExit = $LASTEXITCODE

# 4j. VLESS Vision flow (xtls-rprx-vision): proxy JSON with flow ->
#     connect_node with Vision framing -> real Xray VisionReader/Writer.
Write-Host "`n=== aeris-connect VLESS Vision flow interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test vision_interop -- --nocapture
$visionExit = $LASTEXITCODE

# 4k. Full config->connect path over XHTTP stream-one + REALITY (owner
#     production shape): proxy JSON -> NodeSpec -> connect_xhttp_reality ->
#     Chromium h2 over the REALITY record layer -> real Xray.
Write-Host "`n=== aeris-connect VLESS over XHTTP+REALITY interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test xhttp_reality_interop -- --test-threads=1 --nocapture
$connectXhttpRealityExit = $LASTEXITCODE

# 4l. XHTTP stream-up over REALITY (split GET/POST topology paired by
#     session id on path): connect_xhttp_reality_stream_up -> real Xray
#     mode=stream-up inbound -> freedom -> byte-exact echo on the download
#     stream (2-byte VLESS response header prefix stripped by the caller).
Write-Host "`n=== aeris-connect VLESS over XHTTP stream-up+REALITY interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test xhttp_reality_streamup_interop -- --test-threads=1 --nocapture
$connectXhttpStreamUpExit = $LASTEXITCODE

# 4m. XHTTP packet-up over REALITY (GET + numbered POST seq=0 paired by
#     session id on path): connect_xhttp_reality_packet_up -> real Xray
#     mode=packet-up inbound -> byte-exact echo (2-byte response header
#     contract identical to stream-up, verified 23.12).
Write-Host "`n=== aeris-connect VLESS over XHTTP packet-up+REALITY interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test xhttp_reality_packetup_interop -- --test-threads=1 --nocapture
$connectXhttpPacketUpExit = $LASTEXITCODE

# 4m2. XHTTP PERSISTENT SESSION over REALITY (паритет-фоллоу-аут 3;
#     дизайн утверждён владельцем 01.01): connect_node ->
#     dial_node_stream -> connect_xhttp_session (рекорд-памп КАЖДОЙ
#     ноги: TCP -> reality_dial -> owned-туннель -> те же h2-драйверы)
#     -> реальный Xray. Покрытие: stream-one (auto — прод-форма
#     владельца), stream-up и packet-up (явные режимы — эталонная
#     семантика: auto+reality не резолвится в них); VLESS-фрейминг
#     СВЕРХУ сессии (полный прод-стек).
Write-Host "`n=== aeris-connect VLESS over XHTTP SESSION+REALITY interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test xhttp_reality_session_interop -- --test-threads=1 --nocapture
$connectXhttpSessionExit = $LASTEXITCODE

# 4n. VMess dispatch slice (PROTO-02, P1 slice A): Mihomo-style profile ->
#     VmessNodeSpec::from_proxy_json -> connect_vmess / connect_vmess_udp ->
#     real Xray VMess inbound (AEAD, alterId=0; legacy removed in v26.x) ->
#     freedom echo. Xray's VMess inbound has no XUDP-frame/packet-addr
#     support — those session types are oracle-proven at wire level.
Write-Host "`n=== aeris-connect VMess over TCP+TLS interop ===" -ForegroundColor Cyan
# --test-threads=1: оба теста поднимают Xray-процесс; параллельный старт
# гоняет free_port/конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-connect --test vmess_interop -- --test-threads=1 --nocapture
$vmessExit = $LASTEXITCODE

# 4o. Trojan dispatch slice (PROTO-02, P1 slice B): Mihomo-style profile ->
#     TrojanNodeSpec::from_proxy_json -> connect_trojan / connect_trojan_udp ->
#     real Xray Trojan inbound (TLS) -> freedom echo.
Write-Host "`n=== aeris-connect Trojan over TCP+TLS interop ===" -ForegroundColor Cyan
# --test-threads=1: тесты поднимают Xray-процесс; параллельный старт
# гоняет free_port/конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-connect --test trojan_interop -- --test-threads=1 --nocapture
$trojanExit = $LASTEXITCODE

# 4p. Shadowsocks 2022 dispatch slice (PROTO-02, P1 slice C): Mihomo-style
#     profile -> Shadowsocks2022NodeSpec::from_proxy_json -> connect_shadowsocks2022 /
#     connect_shadowsocks2022_udp -> real Xray ss2022 inbound (raw TCP / UDP,
#     NO TLS — SIP022 carries its own AEAD) -> freedom echo. Coverage: three
#     standard 2022 methods (AES-128/256-GCM, ChaCha20-Poly1305) TCP+UDP echo
#     round-trips + wrong-PSK rejection + udp-flag fail-closed.
Write-Host "`n=== aeris-connect Shadowsocks 2022 interop ===" -ForegroundColor Cyan
# --test-threads=1: тесты поднимают Xray-процесс; параллельный старт
# гоняет free_port/конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-connect --test ss2022_interop -- --test-threads=1 --nocapture
$ss2022Exit = $LASTEXITCODE

# 4q. P2 срез H транспорты (PROTO-02): VLESS/VMess/Trojan над WebSocket +
#     VLESS над HTTPUpgrade — против реального Xray (пин-базлайн cb0b20e);
#     VLESS над plain http — против инлайн mock (legacy http транспорт
#     УДАЛЁН из Xray 26, мигрирован в XHTTP stream-one; серверная точность
#     формата покрыта оракл-векторами plain_http / aeris-websocket).
Write-Host "`n=== aeris-connect WS/HTTPUpgrade/plain-HTTP interop ===" -ForegroundColor Cyan
# --test-threads=1: тесты поднимают Xray-процесс; параллельный старт
# гоняет free_port/конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-connect --test ws_http_interop -- --test-threads=1 --nocapture
$wsHttpExit = $LASTEXITCODE

# 4r. P2 срез I GUN/grpc (PROTO-02): VLESS/VMess/Trojan над GUN-транспортом
#     (крейт aeris-gun) — против реального Xray grpc-инбаунда (пин-базлайн
#     cb0b20e). Xray 26.x: grpc-транспорт переписан на grpc-go — h2-путь
#     /<serviceName>/Tun, фрейминг Hunk{data=1}; провод совпал с mihomo
#     transport/gun @ af0c8cd6. Покрыто: три протокола + кастомный сервис
#     (сквозная проверка grpc-opts) + 1 MiB (дисциплина возврата ёмкости h2).
Write-Host "`n=== aeris-connect GUN (grpc) interop ===" -ForegroundColor Cyan
# --test-threads=1: тесты поднимают Xray-процесс; параллельный старт гоняет
# free_port/конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-connect --test grpc_interop -- --test-threads=1 --nocapture
$grpcExit = $LASTEXITCODE

# 4s. A1 REALITY/TLS compositions (парити-программа, матрица композиций
#     против реального Xray): VMess+REALITY, Trojan+REALITY, SS2022+REALITY,
#     SS2022+TLS — dialer-level обёртки поверх протокольных хендшейков.
#     REALITY на стороне Xray — обёртка ТРАНСПОРТНОГО уровня
#     (transport/internet/raw/hub.go:112 `reality.Server`): протокол
#     инбаунда не важен. mihomo `ShadowSocksOption` reality/tls-полей не
#     имеет — SS2022-композиции задокументированное расширение сверх
#     mihomo-поверхности (основание — Xray-эталон, AGENTS §2). Покрытие:
#     VMess/Trojan — TCP-эхо + UDP-ассоциация (команды 2/3); SS2022+
#     REALITY — ×3 метода + неверный PSK; SS2022+TLS — ×3 метода.
#     SIP022-датаграммы SS2022 не ездят поверх TLS/REALITY-стрима
#     (решение среза); XUDP-фреймы VMess — серверной поддержки нет
#     в инбаунде Xray v26 (прецедент vmess_interop.rs).
Write-Host "`n=== aeris-connect VMess+REALITY composition interop ===" -ForegroundColor Cyan
# --test-threads=1: каждый тест поднимает Xray-процесс; параллельный старт
# гоняет free_port/конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-connect --test reality_compose_interop vmess_reality_interop -- --test-threads=1 --nocapture
$composeVmessExit = $LASTEXITCODE

Write-Host "`n=== aeris-connect Trojan+REALITY composition interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test reality_compose_interop trojan_reality_interop -- --test-threads=1 --nocapture
$composeTrojanExit = $LASTEXITCODE

Write-Host "`n=== aeris-connect SS2022+REALITY composition interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test reality_compose_interop ss2022_reality_interop -- --test-threads=1 --nocapture
$composeSs2022RealityExit = $LASTEXITCODE

Write-Host "`n=== aeris-connect SS2022+TLS composition interop ===" -ForegroundColor Cyan
cargo test -p aeris-connect --test reality_compose_interop ss2022_tls_interop -- --test-threads=1 --nocapture
$composeSs2022TlsExit = $LASTEXITCODE

# 4t. A3 VMess NTP-время (парити-программа): офсет-стор → VMess AEAD auth
#     timestamp → реальный Xray (окно ±120 с, aead/authid.go:110); плюс
#     REALITY maxTimeDiff-гейт сессия-ID timestamp (паритет mihomo
#     reality.go: ntp.Now). Покрытие: фейк-NTP с корректным временем
#     (сервис → стор → провод → приёмка); офсет ±150 с → отказ сервера
#     ("invalid timestamp, perhaps unsynchronized time") → EOF на первом
#     I/O; REALITY maxTimeDiff=30000 + skew 60 с → сервер отвергает
#     сессию (fallback на dest) → клиентский хендшейк падает; корректное
#     время → PASS во всех фазах.
Write-Host "`n=== aeris-connect VMess NTP interop ===" -ForegroundColor Cyan
# --test-threads=1: тесты поднимают Xray-процесс и делят глобальный
# офсет-стор; параллельный старт гоняет free_port/конфиг-запись.
cargo test -p aeris-connect --test vmess_ntp_interop -- --test-threads=1 --nocapture
$ntpExit = $LASTEXITCODE

# 4u. A10 GUN PING-keepalive (парити-программа): VLESS+GUN
#     ping-interval=310 против реального Xray grpc-инбаунда —
#     серверная политика grpc-go (дефолтный EnforcementPolicy:
#     MinTime = 5 мин, стрим Tun активен, maxPingStrikes = 2):
#     интервал >= 300 с → страйки не срабатывают; PING на read-idle
#     (~310 с), сервер авто-PONG, дедлайн снят; эхо после окна
#     330 с = туннель жив. Длинный тест (~6 мин).
Write-Host "`n=== aeris-connect GUN PING-keepalive live interop ===" -ForegroundColor Cyan
# --test-threads=1: тест поднимает Xray-процесс; параллельный старт
# гоняет free_port/конфиг-запись (транзиентный bind-коллижн на Windows).
cargo test -p aeris-connect --test grpc_ping_interop -- --test-threads=1 --nocapture
$grpcPingExit = $LASTEXITCODE

$exit = if ($vlessExit -ne 0 -or $xhttpExit -ne 0 -or $h3Exit -ne 0 -or $udpExit -ne 0 -or $streamExit -ne 0 -or $connectExit -ne 0 -or $connectXhttpExit -ne 0 -or $realityExit -ne 0 -or $connectRealityExit -ne 0 -or $visionExit -ne 0 -or $connectXhttpRealityExit -ne 0 -or $connectXhttpStreamUpExit -ne 0 -or $connectXhttpPacketUpExit -ne 0 -or $connectXhttpSessionExit -ne 0 -or $vmessExit -ne 0 -or $trojanExit -ne 0 -or $ss2022Exit -ne 0 -or $wsHttpExit -ne 0 -or $grpcExit -ne 0 -or $composeVmessExit -ne 0 -or $composeTrojanExit -ne 0 -or $composeSs2022RealityExit -ne 0 -or $composeSs2022TlsExit -ne 0 -or $ntpExit -ne 0 -or $grpcPingExit -ne 0) { 1 } else { 0 }
Write-Host "Interop test exit codes: vless=$vlessExit xhttp=$xhttpExit h3=$h3Exit udp=$udpExit stream=$streamExit connect=$connectExit connectXhttp=$connectXhttpExit reality=$realityExit connectReality=$connectRealityExit vision=$visionExit connectXhttpReality=$connectXhttpRealityExit connectXhttpStreamUp=$connectXhttpStreamUpExit connectXhttpPacketUp=$connectXhttpPacketUpExit connectXhttpSession=$connectXhttpSessionExit vmess=$vmessExit trojan=$trojanExit ss2022=$ss2022Exit wsHttp=$wsHttpExit grpc=$grpcExit composeVmess=$composeVmessExit composeTrojan=$composeTrojanExit composeSs2022Reality=$composeSs2022RealityExit composeSs2022Tls=$composeSs2022TlsExit ntp=$ntpExit grpcPing=$grpcPingExit"
exit $exit