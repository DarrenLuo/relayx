param(
    [int]$Workers = 4,
    [int]$Port = 18830,
    [string]$OutFile = "bench_results_native.json"
)

$ErrorActionPreference = "Stop"
$brokerBin = Resolve-Path "target/release/relayx.exe"
$benchBin  = Resolve-Path "target/release/relayx-bench.exe"
$target    = "127.0.0.1:$Port"

Write-Host "Starting native relayx on $target (workers=$Workers)..."
$tStart = Get-Date
$proc = Start-Process -FilePath $brokerBin -ArgumentList @("--listen", $target, "--stats-addr", "127.0.0.1:18084", "--workers", "$Workers", "--max-inflight", "32", "--log-level", "warn") -PassThru -WindowStyle Hidden

try {
    # Measure cold startup time until TCP port accepts connections
    $ready = $false
    for ($i = 0; $i -lt 200; $i++) {
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $tcp.Connect("127.0.0.1", $Port)
            $tcp.Close()
            $ready = $true
            break
        } catch {
            Start-Sleep -Milliseconds 10
        }
    }
    if (-not $ready) { throw "Native relayx failed to start on $target" }
    $startupMs = [math]::Round(((Get-Date) - $tStart).TotalMilliseconds, 1)
    Start-Sleep -Milliseconds 300
    $idleRssMB = [math]::Round((Get-Process -Id $proc.Id).WorkingSet64 / 1MB, 2)
    Write-Host "Startup: ${startupMs}ms | Idle RSS: ${idleRssMB} MB"

    $results = [ordered]@{
        target = "relayx-native-windows"
        workers = $Workers
        startup_ms = $startupMs
        idle_rss_mb = $idleRssMB
        scenarios = [ordered]@{}
    }

    # S2: Connection Rate (CPS) & 2000 Concurrent Connections Memory
    Write-Host "Running S2: conn (2000 clients, hold 5s)..."
    $connJob = Start-Job -ScriptBlock {
        param($bin, $h)
        & $bin -H $h -V 4 --json conn -c 2000 --concurrency 200 --hold-secs 5
    } -ArgumentList $benchBin, $target

    Start-Sleep -Seconds 3
    $rss2kMB = [math]::Round((Get-Process -Id $proc.Id).WorkingSet64 / 1MB, 2)
    $connOut = Receive-Job -Job $connJob -Wait
    Remove-Job -Job $connJob
    $connJson = $connOut | ConvertFrom-Json
    $connJson | Add-Member -NotePropertyName "rss_at_2000_conns_mb" -NotePropertyValue $rss2kMB
    $results.scenarios["s2_conn_2k"] = $connJson
    Write-Host ("  CPS={0:N0}/s | p50={1}us p99={2}us | RSS@2k={3}MB" -f $connJson.cps, $connJson.connect_p50_us, $connJson.connect_p99_us, $rss2kMB)

    Start-Sleep -Seconds 1

    # Helper to run pubsub scenario and sample peak RSS during measurement
    function Invoke-PubSub {
        param([string]$Key, [string]$Label, [string[]]$BenchArgs)
        Write-Host "Running ${Key}: ${Label}..."
        $job = Start-Job -ScriptBlock {
            param($bin, $a)
            & $bin @a
        } -ArgumentList $benchBin, $BenchArgs

        $peakRss = 0.0
        while ($job.State -eq "Running") {
            Start-Sleep -Milliseconds 500
            $p = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
            if ($p) {
                $mb = [math]::Round($p.WorkingSet64 / 1MB, 2)
                if ($mb -gt $peakRss) { $peakRss = $mb }
            }
        }
        $raw = Receive-Job -Job $job -Wait
        Remove-Job -Job $job
        $obj = $raw | ConvertFrom-Json
        $obj | Add-Member -NotePropertyName "peak_rss_mb" -NotePropertyValue $peakRss
        $results.scenarios[$Key] = $obj
        Write-Host ("  pub={0:N0}/s recv={1:N0}/s | p50={2}us p95={3}us p99={4}us | peakRSS={5}MB" -f $obj.pub_rate, $obj.recv_rate, $obj.lat_p50_us, $obj.lat_p95_us, $obj.lat_p99_us, $peakRss)
        Start-Sleep -Seconds 1
    }

    Invoke-PubSub "s3_qos0_pair" "QoS 0 1:1 Peak (50p/50s, 64B, v3.1.1)" @(
        "-H", $target, "-V", "4", "--json", "pubsub", "--mode", "pair",
        "-p", "50", "-s", "50", "-q", "0", "-S", "64", "--batch", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-PubSub "s4_qos1_pair" "QoS 1 1:1 Peak (50p/50s, 64B, inflight=32, v3.1.1)" @(
        "-H", $target, "-V", "4", "--json", "pubsub", "--mode", "pair",
        "-p", "50", "-s", "50", "-q", "1", "-S", "64", "--inflight", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-PubSub "s5_qos0_fanout" "QoS 0 Fan-Out (1p -> 50s, 64B, v3.1.1)" @(
        "-H", $target, "-V", "4", "--json", "pubsub", "--mode", "fanout",
        "-p", "1", "-s", "50", "-q", "0", "-S", "64", "--batch", "8", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-PubSub "s6_wildcard" "Wildcard +/+ 1:1 Routing (50p/50s, QoS 1, inflight=32, 64B, v3.1.1)" @(
        "-H", $target, "-V", "4", "--json", "pubsub", "--mode", "wildcard",
        "-p", "50", "-s", "50", "-q", "1", "-S", "64", "--inflight", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-PubSub "s7_shared_v5" "MQTT 5.0 Shared Sub (20p/20s, QoS 1, 64B)" @(
        "-H", $target, "-V", "5", "--json", "pubsub", "--mode", "shared",
        "-p", "20", "-s", "20", "-q", "1", "-S", "64", "--inflight", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-PubSub "s8_latency_v5" "MQTT 5.0 Controlled E2E Latency (20p/20s, 10k msg/s, QoS 1, 256B)" @(
        "-H", $target, "-V", "5", "--json", "pubsub", "--mode", "pair",
        "-p", "20", "-s", "20", "-q", "1", "-S", "256", "-r", "500", "--warmup-secs", "2", "-d", "8"
    )

    $results | ConvertTo-Json -Depth 6 | Set-Content -Path $OutFile -Encoding UTF8
    Write-Host "Saved native benchmark results to $OutFile"
} finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}
