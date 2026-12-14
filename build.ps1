$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (!(Test-Path $csc)) {
    throw "csc.exe not found at $csc"
}

$ico = Join-Path $root "assets\DiskScanner.ico"
if (!(Test-Path $ico)) {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $root "generate_icon.ps1")
}

$src = Join-Path $root "src\DiskScannerNative.cs"
$out = Join-Path $root "DiskScanner.exe"

Write-Host "Compiling pure native Windows DiskScanner.exe (x64, optimized, with dedicated icon)..."
& $csc /nologo /optimize+ /unsafe /platform:x64 /target:winexe `
    /win32icon:$ico `
    /r:Microsoft.VisualBasic.dll `
    /r:System.Windows.Forms.dll `
    /r:System.Drawing.dll `
    /out:$out $src

if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed with exit code $LASTEXITCODE"
}

$info = Get-Item $out
Write-Host ("Build succeeded: {0} ({1:N1} KB)" -f $info.FullName, ($info.Length / 1KB))
