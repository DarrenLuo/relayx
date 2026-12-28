param(
    [ValidateSet("relayx", "emqx")]
    [string[]]$Brokers = @("relayx", "emqx"),
    [string]$Network = "mqtt-bench-net",
    [string]$Cpus = "4",
    [string]$Memory = "2g",
    [string]$BenchImage = "relayx:latest",
    [string]$OutputDirectory = "."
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

function Get-ContainerMemMB([string]$Name) {
    $raw = docker stats --no-stream --format "{{.MemUsage}}" $Name 2>$null
    return [math]::Round((ConvertTo-MemoryMiB $raw), 2)
}

function Get-ContainerCpuPct([string]$Name) {
    $raw = docker stats --no-stream --format "{{.CPUPerc}}" $Name 2>$null
    if (-not $raw) { return 0.0 }
    $clean = $raw.Trim().TrimEnd('%')
    $v = 0.0
    if ([double]::TryParse($clean, [Globalization.NumberStyles]::Float, $invariant, [ref]$v)) { return [math]::Round($v, 1) }
    return 0.0
}

foreach ($BrokerKind in $Brokers) {
    $containerName = "bench-s6-$BrokerKind-$runId"
    try {
        if ($BrokerKind -eq "emqx") {
            Start-BenchContainer --name $containerName --network $Network --cpus=$Cpus --memory=$Memory `
                -e EMQX_LOG__CONSOLE__LEVEL=error emqx/emqx:latest
        } else {
            Start-BenchContainer --name $containerName --network $Network --cpus=$Cpus --memory=$Memory `
                $BenchImage --listen 0.0.0.0:1883 --stats-addr 127.0.0.1:18083 --workers $workers --max-inflight 32 --log-level warn
        }

        $target = "${containerName}:1883"
        $probeCmd = 'for i in $(seq 1 600); do out=$(/usr/local/bin/relayx-bench -H ' + $target + ' -V 4 --json conn -c 1 --concurrency 1 --hold-secs 0 2>/dev/null || true); if echo $out | grep -q clients_connected.:1,; then echo READY; exit 0; fi; sleep 0.1; done; exit 1'
        $ready = docker run --rm --network $Network --entrypoint /bin/sh $benchImage -c $probeCmd
        if ($LASTEXITCODE -ne 0 -or ($ready -join " ") -notmatch "READY") {
            docker logs --tail 30 $containerName
            throw "$BrokerKind not ready"
        }
        Start-Sleep -Seconds 2

        $benchArgs = @(
            "-H", $target, "-V", "4", "--json", "pubsub", "--mode", "wildcard",
            "-p", "50", "-s", "50", "-q", "1", "-S", "64", "--inflight", "32", "--warmup-secs", "2", "-d", "8"
        )
        $job = Start-Job -ScriptBlock {
            param($net, $img, $a)
            docker run --rm --network $net --entrypoint /usr/local/bin/relayx-bench $img @a
            if ($LASTEXITCODE -ne 0) { throw "Docker pubsub benchmark exited with $LASTEXITCODE" }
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
        $obj = Receive-BenchResult $job
        $obj | Add-Member -NotePropertyName "peak_mem_mb" -NotePropertyValue $peakMem
        $obj | Add-Member -NotePropertyName "peak_cpu_pct" -NotePropertyValue $peakCpu

        $jsonFile = Join-Path $OutputDirectory "bench_results_docker_$BrokerKind.json"
        if (Test-Path -LiteralPath $jsonFile) {
            $full = Get-Content -LiteralPath $jsonFile -Raw | ConvertFrom-Json -ErrorAction Stop
            if ($null -eq $full -or $full -isnot [pscustomobject]) { throw "Invalid results file $jsonFile" }
        } else {
            $full = [pscustomobject]@{ target = "docker-$BrokerKind"; cpus = $Cpus; memory_limit = $Memory }
        }
        if ($null -eq $full.scenarios) {
            $full | Add-Member -Force -NotePropertyName scenarios -NotePropertyValue ([pscustomobject]@{})
        }
        $full.scenarios | Add-Member -Force -NotePropertyName s6_wildcard -NotePropertyValue $obj
        $full | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $jsonFile -Encoding UTF8

        Write-Host ("[$BrokerKind S6 Wildcard +/+ QoS 1] pub={0:N0}/s recv={1:N0}/s | p50={2}us p95={3}us p99={4}us | peakMem={5}MiB peakCPU={6}%" -f $obj.pub_rate, $obj.recv_rate, $obj.lat_p50_us, $obj.lat_p95_us, $obj.lat_p99_us, $peakMem, $peakCpu)
    } finally {
        foreach ($id in $createdIds) { docker rm -f $id | Out-Null }
        $createdIds.Clear()
    }
    Start-Sleep -Seconds 2
}
