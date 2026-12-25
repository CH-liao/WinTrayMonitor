param(
    [switch]$Run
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

if ($Run) {
    Write-Host "Launching WinTrayMonitor..." -ForegroundColor Cyan
    Start-Process -FilePath $outExe
}
