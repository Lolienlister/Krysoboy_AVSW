[CmdletBinding()]
param(
    [int]$DurationSeconds = 120,
    [int]$SampleIntervalSeconds = 1,
    [string]$OutputDirectory = ".\benchmark-results",
    [string]$ProcessName = "Krysoboy"
)

$ErrorActionPreference = "Stop"
if ($DurationSeconds -lt 10) { throw "DurationSeconds must be at least 10." }
if ($SampleIntervalSeconds -lt 1) { throw "SampleIntervalSeconds must be at least 1." }

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$csvPath = Join-Path $OutputDirectory "telemetry_$stamp.csv"
$summaryPath = Join-Path $OutputDirectory "summary_$stamp.json"
$logicalCores = [Environment]::ProcessorCount
$rows = New-Object System.Collections.Generic.List[object]
$previousCpu = @{}
$previousSample = Get-Date

Write-Host "Krysoboy telemetry collector"
Write-Host "Duration: $DurationSeconds sec; sample: $SampleIntervalSeconds sec"
Write-Host "CSV: $csvPath"
Write-Host "Start the test manually, then select the desired AVSW mode."
Write-Host "Collector records system load and every process named '$ProcessName'."

$endAt = (Get-Date).AddSeconds($DurationSeconds)
while ((Get-Date) -lt $endAt) {
    $now = Get-Date
    $elapsed = [Math]::Max(0.001, ($now - $previousSample).TotalSeconds)
    $systemCpu = $null
    try {
        $cpuCounter = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
        $systemCpu = [double]$cpuCounter.PercentProcessorTime
    } catch {}

    $networkRx = 0.0
    $networkTx = 0.0
    try {
        $nets = Get-CimInstance Win32_PerfFormattedData_Tcpip_NetworkInterface -ErrorAction Stop
        foreach ($net in $nets) {
            $networkRx += [double]$net.BytesReceivedPersec
            $networkTx += [double]$net.BytesSentPersec
        }
    } catch {}

    $processes = @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)
    if ($processes.Count -eq 0) {
        $rows.Add([pscustomobject]@{
            Timestamp = $now.ToString("o")
            ProcessId = 0
            ProcessCpuPercent = 0
            SystemCpuPercent = $systemCpu
            WorkingSetMB = 0
            PrivateMemoryMB = 0
            Threads = 0
            Handles = 0
            IoReadBytesPerSec = 0
            IoWriteBytesPerSec = 0
            NetworkRxBytesPerSec = [Math]::Round($networkRx, 2)
            NetworkTxBytesPerSec = [Math]::Round($networkTx, 2)
        })
    } else {
        foreach ($p in $processes) {
            $cpuNow = $p.TotalProcessorTime.TotalSeconds
            $cpuPercent = 0.0
            if ($previousCpu.ContainsKey([int]$p.Id)) {
                $cpuPercent = (($cpuNow - $previousCpu[[int]$p.Id]) / $elapsed / $logicalCores) * 100.0
                $cpuPercent = [Math]::Max(0, [Math]::Min(100, $cpuPercent))
            }
            $previousCpu[[int]$p.Id] = $cpuNow

            $readRate = 0.0
            $writeRate = 0.0
            try {
                $perf = Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter "IDProcess=$($p.Id)" -ErrorAction Stop
                if ($perf) {
                    $readRate = [double]$perf.IOReadBytesPersec
                    $writeRate = [double]$perf.IOWriteBytesPersec
                }
            } catch {}

            $rows.Add([pscustomobject]@{
                Timestamp = $now.ToString("o")
                ProcessId = [int]$p.Id
                ProcessCpuPercent = [Math]::Round($cpuPercent, 2)
                SystemCpuPercent = $systemCpu
                WorkingSetMB = [Math]::Round($p.WorkingSet64 / 1MB, 2)
                PrivateMemoryMB = [Math]::Round($p.PrivateMemorySize64 / 1MB, 2)
                Threads = $p.Threads.Count
                Handles = $p.HandleCount
                IoReadBytesPerSec = [Math]::Round($readRate, 2)
                IoWriteBytesPerSec = [Math]::Round($writeRate, 2)
                NetworkRxBytesPerSec = [Math]::Round($networkRx, 2)
                NetworkTxBytesPerSec = [Math]::Round($networkTx, 2)
            })
        }
    }

    $previousSample = $now
    Start-Sleep -Seconds $SampleIntervalSeconds
}

$rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $csvPath
$active = @($rows | Where-Object { $_.ProcessId -ne 0 })
if ($active.Count -gt 0) {
    $summary = [ordered]@{
        StartedAt = $rows[0].Timestamp
        FinishedAt = $rows[$rows.Count - 1].Timestamp
        Samples = $rows.Count
        ProcessSamples = $active.Count
        LogicalProcessors = $logicalCores
        CpuAveragePercent = [Math]::Round((($active | Measure-Object ProcessCpuPercent -Average).Average), 2)
        CpuPeakPercent = [Math]::Round((($active | Measure-Object ProcessCpuPercent -Maximum).Maximum), 2)
        WorkingSetAverageMB = [Math]::Round((($active | Measure-Object WorkingSetMB -Average).Average), 2)
        WorkingSetPeakMB = [Math]::Round((($active | Measure-Object WorkingSetMB -Maximum).Maximum), 2)
        PrivateMemoryPeakMB = [Math]::Round((($active | Measure-Object PrivateMemoryMB -Maximum).Maximum), 2)
        ThreadsPeak = ($active | Measure-Object Threads -Maximum).Maximum
        HandlesPeak = ($active | Measure-Object Handles -Maximum).Maximum
        SystemCpuAveragePercent = [Math]::Round((($rows | Where-Object { $null -ne $_.SystemCpuPercent } | Measure-Object SystemCpuPercent -Average).Average), 2)
        Note = "CPU is normalized to total logical processor capacity. Network rates are system-interface totals, not per-process."
        Csv = $csvPath
    }
} else {
    $summary = [ordered]@{
        Samples = $rows.Count
        Error = "No process named '$ProcessName' was observed. Start Krysoboy while the collector is running."
        Csv = $csvPath
    }
}
$summary | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 $summaryPath
Write-Host ""
Write-Host "Telemetry finished."
Write-Host "Summary: $summaryPath"
Write-Host "Samples: $csvPath"
if ($summary.Contains("CpuAveragePercent")) {
    Write-Host ("CPU average/peak: {0}% / {1}%" -f $summary.CpuAveragePercent, $summary.CpuPeakPercent)
    Write-Host ("RAM working set average/peak: {0} / {1} MB" -f $summary.WorkingSetAverageMB, $summary.WorkingSetPeakMB)
}
