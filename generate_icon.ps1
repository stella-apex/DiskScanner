$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$assetsDir = Join-Path $root "assets"
if (!(Test-Path $assetsDir)) {
    New-Item -ItemType Directory -Path $assetsDir | Out-Null
}

function New-RoundedRectPath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    if ($d -gt $w) { $d = $w }
    if ($d -gt $h) { $d = $h }
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function Render-IconBitmap([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = [float]$size
    $pad = [Math]::Max(1.0, $s * 0.05)
    $bw = $s - $pad * 2
    $rad = $s * 0.21

    # Base dark rounded square with subtle vertical gradient
    $bgPath = New-RoundedRectPath $pad $pad $bw $bw $rad
    $bgRect = New-Object System.Drawing.RectangleF($pad, $pad, $bw, $bw)
    $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        $bgRect,
        [System.Drawing.Color]::FromArgb(255, 28, 35, 52),
        [System.Drawing.Color]::FromArgb(255, 13, 17, 26),
        90.0
    )
    $g.FillPath($bgBrush, $bgPath)

    # Outer crisp border
    $borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(210, 79, 140, 255), ([float][Math]::Max(1.0, $s * 0.032)))
    $g.DrawPath($borderPen, $bgPath)

    # Treemap inner area
    $m = $s * 0.165
    $gap = [Math]::Max(1.2, $s * 0.038)
    $iw = $s - $m * 2
    $ih = $s - $m * 2
    $trRad = [Math]::Max(1.0, $s * 0.055)

    # Left large block (Blue - dominant drive/folder)
    $leftW = $iw * 0.48 - ($gap * 0.5)
    $p1 = New-RoundedRectPath $m $m $leftW $ih $trRad
    $b1 = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.RectangleF($m, $m, $leftW, $ih)),
        [System.Drawing.Color]::FromArgb(255, 96, 165, 255),
        [System.Drawing.Color]::FromArgb(255, 53, 114, 232),
        90.0
    )
    $g.FillPath($b1, $p1)

    # Right top block (Coral Red - video/large media)
    $rx = $m + $leftW + $gap
    $rightW = $iw - $leftW - $gap
    $topH = $ih * 0.52 - ($gap * 0.5)
    $p2 = New-RoundedRectPath $rx $m $rightW $topH $trRad
    $b2 = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.RectangleF($rx, $m, $rightW, $topH)),
        [System.Drawing.Color]::FromArgb(255, 240, 108, 127),
        [System.Drawing.Color]::FromArgb(255, 206, 68, 90),
        90.0
    )
    $g.FillPath($b2, $p2)

    # Right bottom-left block (Emerald Green - images)
    $by = $m + $topH + $gap
    $botH = $ih - $topH - $gap
    $blW = $rightW * 0.52 - ($gap * 0.5)
    $p3 = New-RoundedRectPath $rx $by $blW $botH $trRad
    $b3 = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.RectangleF($rx, $by, $blW, $botH)),
        [System.Drawing.Color]::FromArgb(255, 76, 209, 159),
        [System.Drawing.Color]::FromArgb(255, 42, 163, 118),
        90.0
    )
    $g.FillPath($b3, $p3)

    # Right bottom-right block (Amber Gold - archives)
    $brX = $rx + $blW + $gap
    $brW = $rightW - $blW - $gap
    $p4 = New-RoundedRectPath $brX $by $brW $botH $trRad
    $b4 = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.RectangleF($brX, $by, $brW, $botH)),
        [System.Drawing.Color]::FromArgb(255, 245, 181, 79),
        [System.Drawing.Color]::FromArgb(255, 212, 138, 38),
        90.0
    )
    $g.FillPath($b4, $p4)

    # Scan magnifying glass overlay in bottom-right (for >= 24px; crisp simplified at 16px)
    $cx = $s * 0.67
    $cy = $s * 0.66
    $lensR = $s * 0.175
    $ringW = [Math]::Max(1.6, $s * 0.055)

    # Subtle dark halo behind lens so it pops over treemap blocks
    $haloPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(190, 12, 16, 26), ([float]($ringW * 1.75)))
    $haloPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $haloPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $hx1 = $cx + $lensR * 0.72
    $hy1 = $cy + $lensR * 0.72
    $hx2 = $s * 0.90
    $hy2 = $s * 0.89
    $g.DrawLine($haloPen, $hx1, $hy1, $hx2, $hy2)
    $g.DrawEllipse($haloPen, $cx - $lensR, $cy - $lensR, $lensR * 2, $lensR * 2)

    # Translucent glass fill
    $glassBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(115, 20, 28, 46))
    $g.FillEllipse($glassBrush, $cx - $lensR, $cy - $lensR, $lensR * 2, $lensR * 2)

    # Bright white/cyan handle & ring
    $lensPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 238, 245, 255), ([float]$ringW))
    $lensPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $lensPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $g.DrawLine($lensPen, $hx1, $hy1, $hx2, $hy2)
    $g.DrawEllipse($lensPen, $cx - $lensR, $cy - $lensR, $lensR * 2, $lensR * 2)

    # Cleanup
    $lensPen.Dispose(); $glassBrush.Dispose(); $haloPen.Dispose()
    $b4.Dispose(); $p4.Dispose(); $b3.Dispose(); $p3.Dispose()
    $b2.Dispose(); $p2.Dispose(); $b1.Dispose(); $p1.Dispose()
    $borderPen.Dispose(); $bgBrush.Dispose(); $bgPath.Dispose()
    $g.Dispose()
    return $bmp
}

$sizes = @(16, 24, 32, 48, 64, 256)
$pngBuffers = @()

foreach ($sz in $sizes) {
    $bmp = Render-IconBitmap $sz
    if ($sz -eq 256) {
        $bmp.Save((Join-Path $assetsDir "DiskScanner_256.png"), [System.Drawing.Imaging.ImageFormat]::Png)
    }
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $pngBuffers += ,($ms.ToArray())
    $ms.Dispose()
    $bmp.Dispose()
}

# Write standard ICO container with embedded PNG frames
$icoPath = Join-Path $assetsDir "DiskScanner.ico"
$fs = [System.IO.File]::Create($icoPath)
$bw = New-Object System.IO.BinaryWriter($fs)

# ICONDIR header (6 bytes)
$bw.Write([UInt16]0)             # Reserved
$bw.Write([UInt16]1)             # Type = 1 (ICO)
$bw.Write([UInt16]$sizes.Count)  # Image count

$offset = 6 + (16 * $sizes.Count)
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]
    $data = $pngBuffers[$i]
    $dimByte = if ($sz -ge 256) { [byte]0 } else { [byte]$sz }
    $bw.Write($dimByte)              # Width
    $bw.Write($dimByte)              # Height
    $bw.Write([byte]0)               # ColorCount
    $bw.Write([byte]0)               # Reserved
    $bw.Write([UInt16]1)             # Planes
    $bw.Write([UInt16]32)            # BitCount
    $bw.Write([UInt32]$data.Length)  # BytesInRes
    $bw.Write([UInt32]$offset)       # ImageOffset
    $offset += $data.Length
}

for ($i = 0; $i -lt $sizes.Count; $i++) {
    $bw.Write($pngBuffers[$i])
}

$bw.Flush()
$bw.Dispose()
$fs.Dispose()

$icoInfo = Get-Item $icoPath
Write-Host ("Generated icon: {0} ({1:N1} KB)" -f $icoInfo.FullName, ($icoInfo.Length / 1KB))
