param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("emqx", "relayx")]
    [string]$BrokerKind,
    [string]$Network = "mqtt-bench-net",
    [string]$Cpus = "4",
    [string]$Memory = "2g",
    [string]$OutFile = ""
)

$ErrorActionPreference = "Continue"
if ([string]::IsNullOrEmpty($OutFile)) {
    $OutFile = "bench_results_docker_$BrokerKind.json"
}

$containerName = "bench-broker-$BrokerKind"
$benchImage = "relayx:latest"

# Ensure docker network exists
$netExists = docker network ls --filter "name=^${Network}$" --format "{{.Name}}"
if (-not $netExists) {
    docker network create $Network | Out-Null
}

# Remove any stale container
$null = docker rm -f $containerName 2>&1

Write-Host "Starting Docker container $containerName (cpus=$Cpus, mem=$Memory)..."
$tStart = Get-Date
if ($BrokerKind -eq "emqx") {
    docker run -d --name $containerName --network $Network `
        --cpus=$Cpus --memory=$Memory `
        -e EMQX_LOG__CONSOLE__LEVEL=error `
        -e EMQX_DASHBOARD__LISTENERS__HTTP__BIND=18083 `
        emqx/emqx:latest | Out-Null
} else {
    docker run -d --name $containerName --network $Network `
        --cpus=$Cpus --memory=$Memory `
        relayx:latest `
        --listen 0.0.0.0:1883 --stats-addr 127.0.0.1:18083 --workers $Cpus --max-inflight 32 --log-level warn | Out-Null
}

function Get-ContainerMemMB {
    param([string]$Name)
    $raw = docker stats --no-stream --format "{{.MemUsage}}" $Name 2>$null
    if (-not $raw) { return 0.0 }
    # Format like "12.34MiB / 2GiB" or "1.02GiB / 2GiB"
    $used = ($raw -split "/")[0].Trim()
    if ($used -match "^([0-9.]+)GiB$") { return [math]::Round([double]$Matches[1] * 1024.0, 2) }
    if ($used -match "^([0-9.]+)MiB$") { return [math]::Round([double]$Matches[1], 2) }
    if ($used -match "^([0-9.]+)KiB$") { return [math]::Round([double]$Matches[1] / 1024.0, 2) }
    if ($used -match "^([0-9.]+)B$")   { return [math]::Round([double]$Matches[1] / 1048576.0, 2) }
    return 0.0
}

function Get-ContainerCpuPct {
    param([string]$Name)
    $raw = docker stats --no-stream --format "{{.CPUPerc}}" $Name 2>$null
    if (-not $raw) { return 0.0 }
    $clean = $raw.Trim().TrimEnd('%')
    $v = 0.0
    if ([double]::TryParse($clean, [ref]$v)) { return [math]::Round($v, 1) }
    return 0.0
}

$target = "${containerName}:1883"

try {
    # Wait until broker accepts a real MQTT CONNECT handshake (exact JSON match, quote-safe)
    $probeCmd = 'for i in $(seq 1 600); do out=$(/usr/local/bin/relayx-bench -H ' + $target + ' -V 4 --json conn -c 1 --concurrency 1 --hold-secs 0 2>/dev/null || true); if echo $out | grep -q clients_connected.:1,; then echo READY; exit 0; fi; sleep 0.1; done; exit 1'
    $startupRaw = docker run --rm --network $Network --entrypoint /bin/sh $benchImage -c $probeCmd
    if ($LASTEXITCODE -ne 0 -or $startupRaw -notmatch "READY") {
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
    } -ArgumentList $Network, $benchImage, $target

    # Sample memory while 2000 connections are held
    $mem2k = 0.0
    for ($k = 0; $k -lt 12; $k++) {
        Start-Sleep -Milliseconds 700
        if ($connJob.State -ne "Running") { break }
        $m = Get-ContainerMemMB $containerName
        if ($m -gt $mem2k) { $mem2k = $m }
    }
    $connOut = Receive-Job -Job $connJob -Wait
    Remove-Job -Job $connJob
    $connJson = ($connOut | Select-Object -Last 1) | ConvertFrom-Json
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
        $raw = Receive-Job -Job $job -Wait
        Remove-Job -Job $job
        $obj = ($raw | Select-Object -Last 1) | ConvertFrom-Json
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

    $results | ConvertTo-Json -Depth 6 | Set-Content -Path $OutFile -Encoding UTF8
    Write-Host "Saved Docker benchmark results to $OutFile"
} finally {
    docker rm -f $containerName 2>$null | Out-Null
}
