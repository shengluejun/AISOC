[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Choose a new output directory.' }
$runtime = & py -3.13 -I -c 'import platform,struct,sys; print(sys.platform, struct.calcsize(chr(80)), platform.machine())'
if ($LASTEXITCODE -ne 0 -or $runtime -ne 'win32 8 AMD64') { throw 'Windows x64 Python 3.13 is required.' }
New-Item -ItemType Directory -Path $output | Out-Null
$work = Join-Path $output 'build-work'
$stage = Join-Path $work 'source'
New-Item -ItemType Directory -Path $stage -Force | Out-Null
$venv = Join-Path $work 'build-venv'
& py -3.13 -I -m venv $venv
if ($LASTEXITCODE -ne 0) { throw 'Virtual environment setup failed.' }
$python = Join-Path $venv 'Scripts\python.exe'
& $python -I -m pip --isolated install --disable-pip-version-check --require-hashes --only-binary=:all: `
    --index-url https://pypi.org/simple -r (Join-Path $PSScriptRoot 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Build dependency installation failed.' }
& $python -I -m pip check
if ($LASTEXITCODE -ne 0) { throw 'Dependency consistency check failed.' }
& $python -I -m pip freeze --all | Set-Content -Encoding UTF8 (Join-Path $output 'build-dependencies.txt')
if ($LASTEXITCODE -ne 0) { throw 'Dependency inventory failed.' }
& $python -I -VV | Set-Content -Encoding UTF8 (Join-Path $output 'build-python.txt')
if ($LASTEXITCODE -ne 0) { throw 'Python inventory failed.' }

$entry = Get-Item -LiteralPath (Join-Path $repo 'desktop_app.py') -Force
if ($entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Invalid desktop entry point.'
}
Copy-Item -LiteralPath $entry.FullName -Destination $stage
foreach ($name in @('gui', 'gui\pages', 'investigation', 'storage', 'response', 'telemetry', 'telemetry\adapters')) {
    $source = Join-Path $repo $name
    $directory = Get-Item -LiteralPath $source -Force
    if (-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Invalid source directory $name"
    }
    $destination = Join-Path $stage $name
    New-Item -Path $destination -ItemType Directory -Force | Out-Null
    foreach ($file in Get-ChildItem -LiteralPath $source -File -Filter '*.py') {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Linked source file detected.' }
        Copy-Item -LiteralPath $file.FullName -Destination $destination
    }
}
$inputs = @(Get-ChildItem -LiteralPath $stage -File -Recurse | Sort-Object FullName)
$inputs | ForEach-Object {
    [PSCustomObject]@{
        Path = $_.FullName.Substring($stage.Length + 1)
        SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }
} | Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $output 'build-sources.csv')

$previousCache = $env:PYINSTALLER_CONFIG_DIR
$env:PYINSTALLER_CONFIG_DIR = Join-Path $work 'pyinstaller-cache'
Push-Location $stage
try {
    & $python -I -m PyInstaller --noconfirm --onedir --windowed --noupx --name 'AISOC' `
        --distpath (Join-Path $output 'dist') --workpath (Join-Path $work 'hooks') --specpath $work `
        --hidden-import PySide6.QtCharts --exclude-module openai --exclude-module tests --exclude-module s8 `
        (Join-Path $stage 'desktop_app.py')
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed.' }
} finally {
    Pop-Location
    $env:PYINSTALLER_CONFIG_DIR = $previousCache
}
$package = Join-Path $output 'dist\AISOC'
$expected = @('AISOC.exe', 'qwindows.dll', 'Qt6Charts.dll')
$files = @(Get-ChildItem -LiteralPath $package -Force -File -Recurse | Sort-Object FullName)
foreach ($name in $expected) {
    if ($files.Name -notcontains $name) { throw "Missing packaged runtime file $name" }
}
$files | ForEach-Object {
    [PSCustomObject]@{
        Path = $_.FullName.Substring($package.Length + 1)
        Bytes = $_.Length
        SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }
} | Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $output 'artifact-manifest.csv')
Write-Output $package
