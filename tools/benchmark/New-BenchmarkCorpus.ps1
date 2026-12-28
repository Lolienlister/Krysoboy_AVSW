[CmdletBinding()]
param(
    [string]$OutputDirectory = ".\benchmark-data",
    [int[]]$FileCounts = @(100, 1000, 5000),
    [int]$SmallFileKB = 4,
    [int]$LargeFileCount = 10,
    [int]$LargeFileMB = 1
)

$ErrorActionPreference = "Stop"
if ($SmallFileKB -lt 1 -or $LargeFileCount -lt 0 -or $LargeFileMB -lt 1) {
    throw "Invalid corpus size."
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

function New-DeterministicBytes([int]$Length, [int]$Seed) {
    $bytes = New-Object byte[] $Length
    $rng = New-Object System.Random($Seed)
    $rng.NextBytes($bytes)
    return ,$bytes
}

foreach ($count in $FileCounts) {
    $dir = Join-Path $OutputDirectory ("small_{0}" -f $count)
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $length = $SmallFileKB * 1KB
    for ($i = 0; $i -lt $count; $i++) {
        $path = Join-Path $dir ("sample_{0:D5}.dat" -f $i)
        [System.IO.File]::WriteAllBytes($path, (New-DeterministicBytes $length ($i + 101)))
    }
    Write-Host ("Created {0} files ({1} KB each): {2}" -f $count, $SmallFileKB, $dir)
}

$largeDir = Join-Path $OutputDirectory ("large_{0}x{1}MB" -f $LargeFileCount, $LargeFileMB)
New-Item -ItemType Directory -Force -Path $largeDir | Out-Null
for ($i = 0; $i -lt $LargeFileCount; $i++) {
    $path = Join-Path $largeDir ("large_{0:D3}.dat" -f $i)
    [System.IO.File]::WriteAllBytes($path, (New-DeterministicBytes ($LargeFileMB * 1MB) ($i + 9001)))
}
Write-Host ("Created {0} large files ({1} MB each): {2}" -f $LargeFileCount, $LargeFileMB, $largeDir)
Write-Host "All files are inert synthetic data. They do not execute."
