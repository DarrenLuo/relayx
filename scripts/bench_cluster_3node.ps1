param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("emqx", "relayx")]
    [string]$ClusterKind,
    [string]$Network = "mqtt-cluster-net",
    [string]$CpusPerNode = "2",
    [string]$MemPerNode = "1536m",
    [string]$OutFile = ""
)

$ErrorActionPreference = "Continue"
if ([string]::IsNullOrEmpty($OutFile)) {
    $OutFile = "bench_results_cluster3_$ClusterKind.json"
}

$benchImage = "relayx:latest"
$netExists = docker network ls --filter "name=^${Network}$" --format "{{.Name}}"
if (-not $netExists) {
    docker network create $Network | Out-Null
}

$prefix = if ($ClusterKind -eq "emqx") { "emqx" } else { "remqx" }
$coreName = "${prefix}-core1"
$rep1Name = "${prefix}-rep1"
$rep2Name = "${prefix}-rep2"
$coreFqdn = "${coreName}.local"
$rep1Fqdn = "${rep1Name}.local"
$rep2Fqdn = "${rep2Name}.local"
$allNodes = @($coreName, $rep1Name, $rep2Name)

foreach ($n in $allNodes) { $null = docker rm -f $n 2>&1 }

function Get-NodeMemMB([string]$Name) {
    $raw = docker stats --no-stream --format "{{.MemUsage}}" $Name 2>$null
    if (-not $raw) { return 0.0 }
    $used = ($raw -split "/")[0].Trim()
    if ($used -match "^([0-9.]+)GiB$") { return [math]::Round([double]$Matches[1] * 1024.0, 2) }
    if ($used -match "^([0-9.]+)MiB$") { return [math]::Round([double]$Matches[1], 2) }
    if ($used -match "^([0-9.]+)KiB$") { return [math]::Round([double]$Matches[1] / 1024.0, 2) }
    return 0.0
}

function Get-ClusterMemCpu([string[]]$Nodes) {
    $totalMem = 0.0
    $totalCpu = 0.0
    $lines = docker stats --no-stream --format "{{.MemUsage}}|{{.CPUPerc}}" @Nodes 2>$null
    foreach ($line in $lines) {
        $parts = $line -split "\|"
        if ($parts.Length -lt 2) { continue }
        $used = ($parts[0] -split "/")[0].Trim()
        if ($used -match "^([0-9.]+)GiB$") { $totalMem += [double]$Matches[1] * 1024.0 }
        elseif ($used -match "^([0-9.]+)MiB$") { $totalMem += [double]$Matches[1] }
        elseif ($used -match "^([0-9.]+)KiB$") { $totalMem += [double]$Matches[1] / 1024.0 }
        $c = 0.0
        if ([double]::TryParse($parts[1].Trim().TrimEnd('%'), [ref]$c)) { $totalCpu += $c }
    }
    return @{ mem = [math]::Round($totalMem, 2); cpu = [math]::Round($totalCpu, 1) }
}

Write-Host "Starting 3-node Core+Replicant $ClusterKind cluster (${CpusPerNode}C/${MemPerNode} per node = 6C total)..."
$tStart = Get-Date

if ($ClusterKind -eq "emqx") {
    $emqxImg = if ($env:EMQX_CLUSTER_IMAGE) { $env:EMQX_CLUSTER_IMAGE } else { "emqx/emqx:latest" }
    $seeds = "[emqx@${coreFqdn}]"
    docker run -d --name $coreName --hostname $coreFqdn --network $Network --network-alias $coreFqdn `
        --cpus=$CpusPerNode --memory=$MemPerNode `
        -e EMQX_NODE__NAME="emqx@${coreFqdn}" `
        -e EMQX_NODE__ROLE=core `
        -e EMQX_NODE__COOKIE=benchclustersecret `
        -e EMQX_CLUSTER__DISCOVERY_STRATEGY=static `
        -e EMQX_CLUSTER__STATIC__SEEDS="$seeds" `
        -e EMQX_LOG__CONSOLE__LEVEL=error `
        $emqxImg | Out-Null

    foreach ($pair in @(@($rep1Name, $rep1Fqdn), @($rep2Name, $rep2Fqdn))) {
        $rn = $pair[0]; $rfqdn = $pair[1]
        # EMQX 5.8 OSS supports multi-node clustering with role=core (replicant is Enterprise-only since 5.8.0)
        docker run -d --name $rn --hostname $rfqdn --network $Network --network-alias $rfqdn `
            --cpus=$CpusPerNode --memory=$MemPerNode `
            -e EMQX_NODE__NAME="emqx@${rfqdn}" `
            -e EMQX_NODE__ROLE=core `
            -e EMQX_NODE__COOKIE=benchclustersecret `
            -e EMQX_CLUSTER__DISCOVERY_STRATEGY=static `
            -e EMQX_CLUSTER__STATIC__SEEDS="$seeds" `
            -e EMQX_LOG__CONSOLE__LEVEL=error `
            $emqxImg | Out-Null
    }
} else {
    docker run -d --name $coreName --hostname $coreName --network $Network `
        --cpus=$CpusPerNode --memory=$MemPerNode `
        relayx:latest `
        --listen 0.0.0.0:1883 --stats-addr 0.0.0.0:18083 --workers $CpusPerNode --max-inflight 32 `
        --cluster --node-id "relayx@${coreName}" --role core `
        --cluster-bind 0.0.0.0:5369 --cluster-advertise "${coreName}:5369" --log-level warn | Out-Null

    foreach ($rn in @($rep1Name, $rep2Name)) {
        docker run -d --name $rn --hostname $rn --network $Network `
            --cpus=$CpusPerNode --memory=$MemPerNode `
            relayx:latest `
            --listen 0.0.0.0:1883 --stats-addr 0.0.0.0:18083 --workers $CpusPerNode --max-inflight 32 `
            --cluster --node-id "relayx@${rn}" --role replicant `
            --cluster-bind 0.0.0.0:5369 --cluster-advertise "${rn}:5369" `
            --seeds "${coreName}:5369" --log-level warn | Out-Null
    }
}

try {
    # Wait for ALL 3 nodes to accept MQTT connections (max 45s per node)
    $probeCmd = 'for h in ' + $coreName + ':1883 ' + $rep1Name + ':1883 ' + $rep2Name + ':1883; do ok=0; for i in $(seq 1 150); do out=$(/usr/local/bin/relayx-bench -H $h -V 4 --json conn -c 1 --concurrency 1 --hold-secs 0 2>/dev/null || true); if echo $out | grep -q clients_connected.:1,; then ok=1; break; fi; sleep 0.3; done; if [ $ok -eq 0 ]; then exit 1; fi; done; echo ALL_READY'
    $readyOut = docker run --rm --network $Network --entrypoint /bin/sh $benchImage -c $probeCmd
    if ($LASTEXITCODE -ne 0 -or $readyOut -notmatch "ALL_READY") {
        foreach ($n in $allNodes) { Write-Host "=== LOGS $n ==="; docker logs --tail 30 $n }
        throw "3-node $ClusterKind cluster did not become ready"
    }

    # Wait briefly for cluster mesh & route sync convergence
    if ($ClusterKind -eq "emqx") {
        for ($i = 0; $i -lt 30; $i++) {
            $st = docker exec $coreName emqx ctl cluster status 2>$null
            if ($st -match $rep1Name -and $st -match $rep2Name) { break }
            Start-Sleep -Seconds 1
        }
        Write-Host "EMQX cluster status:"
        docker exec $coreName emqx ctl cluster status 2>$null
    } else {
        Start-Sleep -Seconds 3
    }

    $startupMs = [math]::Round(((Get-Date) - $tStart).TotalMilliseconds, 1)
    $idleStats = Get-ClusterMemCpu $allNodes
    Write-Host "[$ClusterKind 3-Node] Ready in ${startupMs}ms | Total Idle Mem (3 nodes): $($idleStats.mem) MiB"

    $results = [ordered]@{
        target = "docker-cluster3-$ClusterKind"
        nodes = 3
        topology = "1-core + 2-replicants"
        cpus_per_node = $CpusPerNode
        mem_per_node = $MemPerNode
        cluster_ready_ms = $startupMs
        idle_total_mem_mb = $idleStats.mem
        scenarios = [ordered]@{}
    }

    function Invoke-ClusterBench {
        param([string]$Key, [string]$Label, [string[]]$BenchArgs)
        Write-Host "[$ClusterKind 3-Node] Running ${Key}: ${Label}..."
        $job = Start-Job -ScriptBlock {
            param($net, $img, $a)
            docker run --rm --network $net --entrypoint /usr/local/bin/relayx-bench $img @a
        } -ArgumentList $Network, $benchImage, $BenchArgs

        $peakMem = 0.0
        $peakCpu = 0.0
        while ($job.State -eq "Running") {
            Start-Sleep -Milliseconds 1500
            if ($job.State -ne "Running") { break }
            $mc = Get-ClusterMemCpu $allNodes
            if ($mc.mem -gt $peakMem) { $peakMem = $mc.mem }
            if ($mc.cpu -gt $peakCpu) { $peakCpu = $mc.cpu }
        }
        $raw = Receive-Job -Job $job -Wait
        Remove-Job -Job $job
        $obj = ($raw | Select-Object -Last 1) | ConvertFrom-Json
        $obj | Add-Member -NotePropertyName "cluster_peak_mem_mb" -NotePropertyValue $peakMem
        $obj | Add-Member -NotePropertyName "cluster_peak_cpu_pct" -NotePropertyValue $peakCpu
        $results.scenarios[$Key] = $obj
        Write-Host ("  pub={0:N0}/s recv={1:N0}/s | p50={2}us p95={3}us p99={4}us | 3-node Mem={5}MiB CPU={6}%" -f $obj.pub_rate, $obj.recv_rate, $obj.lat_p50_us, $obj.lat_p95_us, $obj.lat_p99_us, $peakMem, $peakCpu)
        Start-Sleep -Seconds 2
    }

    $rep1 = "${rep1Name}:1883"
    $rep2 = "${rep2Name}:1883"
    $all3 = "${coreName}:1883,${rep1Name}:1883,${rep2Name}:1883"

    Invoke-ClusterBench "c2_cross_qos0" "100% Cross-Node QoS 0 (30p@rep1 -> 30s@rep2, 64B, v3.1.1)" @(
        "-H", $rep1, "--sub-host", $rep2, "-V", "4", "--json", "pubsub", "--mode", "pair",
        "-p", "30", "-s", "30", "-q", "0", "-S", "64", "--batch", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-ClusterBench "c3_cross_qos1" "100% Cross-Node QoS 1 (30p@rep1 -> 30s@rep2, inflight=32, 64B, v3.1.1)" @(
        "-H", $rep1, "--sub-host", $rep2, "-V", "4", "--json", "pubsub", "--mode", "pair",
        "-p", "30", "-s", "30", "-q", "1", "-S", "64", "--inflight", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-ClusterBench "c4_mesh_qos1_v5" "3-Node Balanced Mesh QoS 1 (60p@all3 -> 60s@all3, inflight=32, 64B, v5.0)" @(
        "-H", $all3, "--sub-host", $all3, "-V", "5", "--json", "pubsub", "--mode", "pair",
        "-p", "60", "-s", "60", "-q", "1", "-S", "64", "--inflight", "32", "--warmup-secs", "2", "-d", "8"
    )

    Invoke-ClusterBench "c5_cross_latency_v5" "100% Cross-Node E2E Latency (12p@rep1 -> 12s@rep2, 6k msg/s, QoS 1, 256B, v5.0)" @(
        "-H", $rep1, "--sub-host", $rep2, "-V", "5", "--json", "pubsub", "--mode", "pair",
        "-p", "12", "-s", "12", "-q", "1", "-S", "256", "-r", "500", "--warmup-secs", "2", "-d", "8"
    )

    $results | ConvertTo-Json -Depth 6 | Set-Content -Path $OutFile -Encoding UTF8
    Write-Host "Saved 3-node cluster benchmark results to $OutFile"
} finally {
    foreach ($n in $allNodes) { $null = docker rm -f $n 2>&1 }
}
