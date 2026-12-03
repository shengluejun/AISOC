[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$output = (Resolve-Path $OutputDirectory).Path
$package = Join-Path $output 'dist\AISOC'
$exe = Join-Path $package 'AISOC.exe'

function Get-PlainTree([string]$Path) {
    $root = Get-Item -LiteralPath $Path -Force
    if (-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Invalid directory $Path"
    }
    foreach ($entry in Get-ChildItem -LiteralPath $Path -Force) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Linked artifact $($entry.FullName)"
        }
        $entry
        if ($entry.PSIsContainer) { Get-PlainTree $entry.FullName }
    }
}

function Get-WorkspaceState([string]$Path) {
    Get-PlainTree $Path | ForEach-Object {
        if ($_.PSIsContainer) {
            [PSCustomObject]@{ Path = $_.FullName; Hash = 'directory' }
        } else {
            Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 | Select-Object Path, Hash
        }
    }
}

$entries = @(Get-PlainTree $package)
$forbidden = '(^|[\\/])(data|logs|cases|venv|__pycache__|\.aws|\.git|\.codex|\.agents)([\\/]|$)|(^|[\\/])\.env(\.|$)|\.(key|pem|pfx|sqlite3?|db|log|jsonl)$'
foreach ($artifact in $entries) {
    $relative = $artifact.FullName.Substring($package.Length + 1)
    if ($relative -match $forbidden) { throw "Unexpected runtime artifact $relative" }
}
$files = @($entries | Where-Object { -not $_.PSIsContainer })
if (-not (Test-Path -LiteralPath $exe -PathType Leaf) -or
    $files.Name -notcontains 'qwindows.dll' -or $files.Name -notcontains 'Qt6Charts.dll') {
    throw 'Missing executable or packaged Qt runtime.'
}
$manifest = @(Import-Csv -LiteralPath (Join-Path $output 'artifact-manifest.csv'))
if ($files.Count -ne $manifest.Count) { throw 'Package file count does not match the build inventory.' }
foreach ($file in $files) {
    $relative = $file.FullName.Substring($package.Length + 1)
    $entry = @($manifest | Where-Object { $_.Path -ceq $relative })
    if ($entry.Count -ne 1 -or $entry[0].Bytes -ne $file.Length -or
        $entry[0].SHA256 -cne (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash) {
        throw "Package hash mismatch for $relative"
    }
}
$demo = Join-Path $output ('demo-' + [Guid]::NewGuid().ToString('N'))
Push-Location $repo
try {
    & py -3.13 -E -s -B -m s8.demo $demo
    if ($LASTEXITCODE -ne 0) { throw 'Synthetic demo generation failed.' }
} finally {
    Pop-Location
}
$logicalState = @(Get-WorkspaceState $demo)
$qtEnvironment = @{}
foreach ($name in @('QT_QPA_PLATFORM', 'QT_PLUGIN_PATH', 'QT_QPA_PLATFORM_PLUGIN_PATH')) {
    $qtEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    [Environment]::SetEnvironmentVariable($name, $null, 'Process')
}
try {
    $env:QT_QPA_PLATFORM = 'windows'
    $process = Start-Process -FilePath $exe -WorkingDirectory $package `
        -ArgumentList @('--workspace', ('"' + $demo + '"'), '--verify-startup') -PassThru
} finally {
    foreach ($name in $qtEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $qtEnvironment[$name], 'Process')
    }
}
if (-not $process.WaitForExit(20000)) {
    $process.Kill()
    $null = $process.WaitForExit(5000)
    throw 'Packaged startup and shutdown timed out.'
}
if ($process.ExitCode -ne 0) { throw "Packaged startup failed with exit $($process.ExitCode)." }
$after = @(Get-WorkspaceState $demo)
if (Compare-Object $logicalState $after -Property Path, Hash) { throw 'The packaged reader changed the synthetic workspace.' }
Write-Output "Packaged startup and read-only verification passed. Demo directory $demo"
