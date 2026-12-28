param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("emqx", "relayx")]
    [string]$BrokerKind,
    [string]$Network = "mqtt-bench-net",
    [string]$Cpus = "4",
    [string]$Memory = "2g",
    [string]$OutFile = ""
)

$ErrorActionPreference = "Stop"
$runId = [guid]::NewGuid().ToString("N").Substring(0, 12)
$invariant = [System.Globalization.CultureInfo]::InvariantCulture
$workers = [math]::Ceiling([double]::Parse($Cpus, [Globalization.NumberStyles]::AllowDecimalPoint, $invariant))
if ($workers -lt 1) { throw "CPU limit must be positive" }

$networks = docker network ls --format "{{.Name}}"
if ($LASTEXITCODE -ne 0) { throw "Cannot list Docker networks" }
if ($networks -notcontains $Network) {
    docker network create $Network | Out-Null
    if ($LASTEXITCODE -ne 0) {
        # Another run may have created the same shared network.
        docker network inspect $Network | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Cannot create network $Network" }
    }
}

# Keep the broker ID before starting it so partial cluster starts are also cleaned up.
$createdIds = [System.Collections.Generic.List[string]]::new()
function Start-BenchContainer {
    $raw = docker create @args
    $id = $raw | ForEach-Object { $_.ToString().Trim() } | Where-Object { $_ -match '^[0-9a-f]{64}$' } | Select-Object -Last 1
    if ($LASTEXITCODE -ne 0 -or -not $id) {
        throw "Failed to create benchmark container"
    }
    $createdIds.Add($id)
    docker start $id | Out-Null
    if ($LASTEXITCODE -ne 0) {
        docker logs --tail 30 $id
        throw "Failed to start benchmark container $id"
    }
}

function Receive-BenchResult($Job) {
    try {
        Wait-Job -Job $Job | Out-Null
        if ($Job.State -eq 'Failed' -or $Job.State -eq 'Stopped') {
            throw "Benchmark job $($Job.State). $($Job.ChildJobs[0].JobStateInfo.Reason)"
        }
        # Windows PowerShell 5.1 reports native stderr as job errors even on exit 0.
        $lines = @(Receive-Job -Job $Job -ErrorAction SilentlyContinue)
        for ($i = $lines.Count - 1; $i -ge 0; $i--) {
            if ($lines[$i] -notmatch '^\s*\{') { continue }
            try { $obj = $lines[$i] | ConvertFrom-Json -ErrorAction Stop }
            catch { continue }
            if ($obj -is [pscustomobject]) { return $obj }
        }
        throw "Expected a benchmark JSON object"
    } finally {
        Remove-Job -Job $Job -Force
    }
}

function ConvertTo-MemoryMiB([string]$Usage) {
    $used = ($Usage -split "/")[0].Trim()
    if ($used -notmatch '^([0-9]+(?:\.[0-9]+)?)\s*(GiB|MiB|KiB|GB|MB|kB|B)$') { return 0.0 }
    $amount = [double]::Parse($Matches[1], $invariant)
    $bytes = @{ GiB = 1GB; MiB = 1MB; KiB = 1KB; GB = 1000000000; MB = 1000000; kB = 1000; B = 1 }
    return $amount * $bytes[$Matches[2]] / 1MB
}

if ([string]::IsNullOrEmpty($OutFile)) {
    $OutFile = "bench_results_docker_$BrokerKind.json"
}

$containerName = "bench-broker-$BrokerKind-$runId"
$benchImage = "relayx:latest"

function Get-ContainerMemMB {
    param([string]$Name)
    $raw = docker stats --no-stream --format "{{.MemUsage}}" $Name 2>$null
    return [math]::Round((ConvertTo-MemoryMiB $raw), 2)
}

function Get-ContainerCpuPct {
    param([string]$Name)
    $raw = docker stats --no-stream --format "{{.CPUPerc}}" $Name 2>$null
    if (-not $raw) { return 0.0 }
    $clean = $raw.Trim().TrimEnd('%')
    $v = 0.0
    if ([double]::TryParse($clean, [Globalization.NumberStyles]::Float, $invariant, [ref]$v)) { return [math]::Round($v, 1) }
    return 0.0
}

$target = "${containerName}:1883"

try {
    Write-Host "Starting Docker container $containerName (cpus=$Cpus, mem=$Memory)..."
    $tStart = Get-Date
    if ($BrokerKind -eq "emqx") {
        Start-BenchContainer --name $containerName --network $Network `
            --cpus=$Cpus --memory=$Memory `
            -e EMQX_LOG__CONSOLE__LEVEL=error `
            -e EMQX_DASHBOARD__LISTENERS__HTTP__BIND=18083 `
            emqx/emqx:latest
    } else {
        Start-BenchContainer --name $containerName --network $Network `
            --cpus=$Cpus --memory=$Memory `
            relayx:latest `
            --listen 0.0.0.0:1883 --stats-addr 127.0.0.1:18083 --workers $workers --max-inflight 32 --log-level warn
    }

    # Wait until broker accepts a real MQTT CONNECT handshake (exact JSON match, quote-safe)
    $probeCmd = 'for i in $(seq 1 600); do out=$(/usr/local/bin/relayx-bench -H ' + $target + ' -V 4 --json conn -c 1 --concurrency 1 --hold-secs 0 2>/dev/null || true); if echo $out | grep -q clients_connected.:1,; then echo READY; exit 0; fi; sleep 0.1; done; exit 1'
    $startupRaw = docker run --rm --network $Network --entrypoint /bin/sh $benchImage -c $probeCmd
    if ($LASTEXITCODE -ne 0 -or ($startupRaw -join " ") -notmatch "READY") {
        docker logs $containerName
        throw "Container $containerName failed to accept MQTT connections"
    }
    $startupMs = [math]::Round(((Get-Date) - $tStart).TotalMilliseconds, 1)
    Start-Sleep -Seconds 2
    $idleMemMB = Get-ContainerMemMB $containerName
    Write-Host "[$BrokerKind] Ready in ${startupMs}ms | Idle Mem: ${idleMemMB} MiB"

    $results = [ordered]@{
        target = "docker-$BrokerKind"
        cpus = $Cpus
        memory_limit = $Memory
        startup_ms = $startupMs
        idle_mem_mb = $idleMemMB
        scenarios = [ordered]@{}
    }

    # S2: Connection Rate (CPS) & 2000 Concurrent Connections Memory
    Write-Host "[$BrokerKind] Running S2: conn (2000 clients, hold 6s)..."
    $connJob = Start-Job -ScriptBlock {
        param($net, $img, $tgt)
        docker run --rm --network $net --entrypoint /usr/local/bin/relayx-bench $img `
            -H $tgt -V 4 --json conn -c 2000 --concurrency 200 --hold-secs 6
        if ($LASTEXITCODE -ne 0) { throw "Docker conn benchmark exited with $LASTEXITCODE" }
    } -ArgumentList $Network, $benchImage, $target

    # Sample memory while 2000 connections are held
    $mem2k = 0.0
    for ($k = 0; $k -lt 12; $k++) {
        Start-Sleep -Milliseconds 700
        if ($connJob.State -ne "Running") { break }
        $m = Get-ContainerMemMB $containerName
        if ($m -gt $mem2k) { $mem2k = $m }
    }
    $connJson = Receive-BenchResult $connJob
    $connJson | Add-Member -NotePropertyName "mem_at_2000_conns_mb" -NotePropertyValue $mem2k
    $results.scenarios["s2_conn_2k"] = $connJson
    Write-Host ("  CPS={0:N0}/s | connected={1}/{2} | p50={3}us p99={4}us | Mem@2k={5}MiB" -f $connJson.cps, $connJson.clients_connected, $connJson.clients_target, $connJson.connect_p50_us, $connJson.connect_p99_us, $mem2k)

    Start-Sleep -Seconds 2

    function Invoke-DockerPubSub {
        param([string]$Key, [string]$Label, [string[]]$BenchArgs)
        Write-Host "[$BrokerKind] Running ${Key}: ${Label}..."
        $job = Start-Job -ScriptBlock {
            param($net, $img, $a)
            docker run --rm --network $net --entrypoint /usr/local/bin/relayx-bench $img @a
            if ($LASTEXITCODE -ne 0) { throw "Docker pubsub benchmark exited with $LASTEXITCODE" }
        } -ArgumentList $Network, $benchImage, $BenchArgs

        $peakMem = 0.0
        $peakCpu = 0.0
        while ($job.State -eq "Running") {
            Start-Sleep -Milliseconds 1200
            if ($job.State -ne "Running") { break }
            $m = Get-ContainerMemMB $containerName
            $c = Get-ContainerCpuPct $containerName
            if ($m -gt $peakMem) { $peakMem = $m }
            if ($c -gt $peakCpu) { $peakCpu = $c }
        }
        $obj = Receive-BenchResult $job
        $obj | Add-Member -NotePropertyName "peak_mem_mb" -NotePropertyValue $peakMem
        $obj | Add-Member -NotePropertyName "peak_cpu_pct" -NotePropertyValue $peakCpu
        $results.scenarios[$Key] = $obj
        Write-Host ("  pub={0:N0}/s recv={1:N0}/s | p50={2}us p95={3}us p99={4}us | peakMem={5}MiB peakCPU={6}%" -f $obj.pub_rate, $obj.recv_rate, $obj.lat_p50_us, $obj.lat_p95_us, $obj.lat_p99_us, $peakMem, $peakCpu)
        Start-Sleep -Seconds 2
    }

    Invoke-DockerPubSub "s3_qos0_pair" "QoS 0 1:1 Peak (50p/50s, 64B, v3.1.1)" @(
        "-H", $target, "-V", "4", "--json", "pubsub", "--mode", "pair",
        "-p", "50", "-s", "50", "-q", "0", "-S", "64", "--batch", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-DockerPubSub "s4_qos1_pair" "QoS 1 1:1 Peak (50p/50s, 64B, inflight=32, v3.1.1)" @(
        "-H", $target, "-V", "4", "--json", "pubsub", "--mode", "pair",
        "-p", "50", "-s", "50", "-q", "1", "-S", "64", "--inflight", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-DockerPubSub "s5_qos0_fanout" "QoS 0 Fan-Out (1p -> 50s, 64B, v3.1.1)" @(
        "-H", $target, "-V", "4", "--json", "pubsub", "--mode", "fanout",
        "-p", "1", "-s", "50", "-q", "0", "-S", "64", "--batch", "8", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-DockerPubSub "s6_wildcard" "Wildcard +/+ 1:1 Routing (50p/50s, QoS 1, inflight=32, 64B, v3.1.1)" @(
        "-H", $target, "-V", "4", "--json", "pubsub", "--mode", "wildcard",
        "-p", "50", "-s", "50", "-q", "1", "-S", "64", "--inflight", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-DockerPubSub "s7_shared_v5" "MQTT 5.0 Shared Sub (20p/20s, QoS 1, 64B)" @(
        "-H", $target, "-V", "5", "--json", "pubsub", "--mode", "shared",
        "-p", "20", "-s", "20", "-q", "1", "-S", "64", "--inflight", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-DockerPubSub "s8_latency_v5" "MQTT 5.0 Controlled E2E Latency (20p/20s, 10k msg/s, QoS 1, 256B)" @(
        "-H", $target, "-V", "5", "--json", "pubsub", "--mode", "pair",
        "-p", "20", "-s", "20", "-q", "1", "-S", "256", "-r", "500", "--warmup-secs", "2", "-d", "8"
    )

    $results | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutFile -Encoding UTF8
    Write-Host "Saved Docker benchmark results to $OutFile"
} finally {
    foreach ($id in $createdIds) { docker rm -f $id | Out-Null }
}
