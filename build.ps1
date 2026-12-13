$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (!(Test-Path $csc)) {
    throw "csc.exe not found at $csc"
}

$src = Join-Path $root "src\DiskScannerNative.cs"
$out = Join-Path $root "DiskScanner.exe"

Write-Host "Compiling pure native Windows DiskScanner.exe (x64, optimized, unsafe NtQueryDirectoryFile)..."
& $csc /nologo /optimize+ /unsafe /platform:x64 /target:winexe `
    /r:Microsoft.VisualBasic.dll `
    /r:System.Windows.Forms.dll `
    /r:System.Drawing.dll `
    /out:$out $src

if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed with exit code $LASTEXITCODE"
}

$info = Get-Item $out
Write-Host ("Build succeeded: {0} ({1:N1} KB)" -f $info.FullName, ($info.Length / 1KB))
