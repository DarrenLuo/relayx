$ErrorActionPreference = "Continue"
$Network = "mqtt-bench-net"
$benchImage = "relayx:latest"

function Get-ContainerMemMB([string]$Name) {
    $raw = docker stats --no-stream --format "{{.MemUsage}}" $Name 2>$null
    if (-not $raw) { return 0.0 }
    $used = ($raw -split "/")[0].Trim()
    if ($used -match "^([0-9.]+)GiB$") { return [math]::Round([double]$Matches[1] * 1024.0, 2) }
    if ($used -match "^([0-9.]+)MiB$") { return [math]::Round([double]$Matches[1], 2) }
    if ($used -match "^([0-9.]+)KiB$") { return [math]::Round([double]$Matches[1] / 1024.0, 2) }
    return 0.0
}

function Get-ContainerCpuPct([string]$Name) {
    $raw = docker stats --no-stream --format "{{.CPUPerc}}" $Name 2>$null
    if (-not $raw) { return 0.0 }
    $clean = $raw.Trim().TrimEnd('%')
    $v = 0.0
    if ([double]::TryParse($clean, [ref]$v)) { return [math]::Round($v, 1) }
    return 0.0
}

foreach ($BrokerKind in @("relayx", "emqx")) {
    $containerName = "bench-s6-$BrokerKind"
    $null = docker rm -f $containerName 2>&1
    if ($BrokerKind -eq "emqx") {
        docker run -d --name $containerName --network $Network --cpus=4 --memory=2g `
            -e EMQX_LOG__CONSOLE__LEVEL=error emqx/emqx:latest | Out-Null
    } else {
        docker run -d --name $containerName --network $Network --cpus=4 --memory=2g `
            relayx:latest --listen 0.0.0.0:1883 --stats-addr 127.0.0.1:18083 --workers 4 --max-inflight 32 --log-level warn | Out-Null
    }

    $target = "${containerName}:1883"
    try {
        $probeCmd = 'for i in $(seq 1 600); do out=$(/usr/local/bin/relayx-bench -H ' + $target + ' -V 4 --json conn -c 1 --concurrency 1 --hold-secs 0 2>/dev/null || true); if echo $out | grep -q clients_connected.:1,; then echo READY; exit 0; fi; sleep 0.1; done; exit 1'
        $ready = docker run --rm --network $Network --entrypoint /bin/sh $benchImage -c $probeCmd
        if ($ready -notmatch "READY") { throw "$BrokerKind not ready" }
        Start-Sleep -Seconds 2

        $benchArgs = @(
            "-H", $target, "-V", "4", "--json", "pubsub", "--mode", "wildcard",
            "-p", "50", "-s", "50", "-q", "1", "-S", "64", "--inflight", "32", "--warmup-secs", "2", "-d", "8"
        )
        $job = Start-Job -ScriptBlock {
            param($net, $img, $a)
            docker run --rm --network $net --entrypoint /usr/local/bin/relayx-bench $img @a
        } -ArgumentList $Network, $benchImage, $benchArgs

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

        $jsonFile = "bench_results_docker_$BrokerKind.json"
        $full = Get-Content $jsonFile -Raw | ConvertFrom-Json
        $full.scenarios.s6_wildcard = $obj
        $full | ConvertTo-Json -Depth 6 | Set-Content $jsonFile -Encoding UTF8

        Write-Host ("[$BrokerKind S6 Wildcard +/+ QoS 1] pub={0:N0}/s recv={1:N0}/s | p50={2}us p95={3}us p99={4}us | peakMem={5}MiB peakCPU={6}%" -f $obj.pub_rate, $obj.recv_rate, $obj.lat_p50_us, $obj.lat_p95_us, $obj.lat_p99_us, $peakMem, $peakCpu)
    } finally {
        $null = docker rm -f $containerName 2>&1
    }
    Start-Sleep -Seconds 2
}
