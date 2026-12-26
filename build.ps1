param(
    [switch]$Run,
    [switch]$Test
)

$ErrorActionPreference = "Stop"

# Use OS-resolved Windows folder instead of mutable $env:WINDIR
$windowsDir = [Environment]::GetFolderPath("Windows")
$cscPath = Join-Path $windowsDir "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $cscPath)) {
    throw "Could not find .NET Framework 4.x x64 C# compiler at: $cscPath"
}

$rootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcFile = Join-Path $rootDir "src\Program.cs"
$distDir = Join-Path $rootDir "dist"
$outExe = Join-Path $distDir "WinTrayMonitor.exe"

if (-not (Test-Path $distDir)) {
    New-Item -ItemType Directory -Path $distDir | Out-Null
}

Write-Host "Building WinTrayMonitor (x64, High-Entropy ASLR, zero-dependency .NET Framework 4.x)..." -ForegroundColor Cyan
& $cscPath `
    /nologo `
    /target:winexe `
    /platform:x64 `
    /highentropyva+ `
    /optimize+ `
    /warn:4 `
    /warnaserror+ `
    /out:$outExe `
    /r:System.Windows.Forms.dll `
    /r:System.Drawing.dll `
    $srcFile

if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed with exit code $LASTEXITCODE"
}

$fileSizeKB = [math]::Round((Get-Item $outExe).Length / 1KB, 1)
Write-Host "Build succeeded: $outExe ($fileSizeKB KB)" -ForegroundColor Green

if ($Test) {
    $testExe = Join-Path $distDir "MetricsTests.exe"
    & $cscPath /nologo /platform:x64 /warn:4 /warnaserror+ /main:MetricsTests /out:$testExe `
        /r:System.Windows.Forms.dll /r:System.Drawing.dll $srcFile (Join-Path $rootDir "tests\MetricsTests.cs")
    if ($LASTEXITCODE -ne 0) { throw "Test compilation failed" }
    & $testExe
    if ($LASTEXITCODE -ne 0) { throw "Metric regression tests failed" }
}

if ($Run) {
    Write-Host "Launching WinTrayMonitor..." -ForegroundColor Cyan
    Start-Process -FilePath $outExe
}
