# Draws the icons of the two executables, as the windows draw them (gui.c):
#   vault.ico      NeversKey Vault: the closed door of the vault, its wheel and hinges
#   neverskey.ico  NeversKey: the USB key that carries a NeversKey, with its check badge
# Sizes 16 to 256, PNG frames. Run it again after changing a drawing:
#   powershell -File src\icons\Make-Icons.ps1
Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'Stop'

$ink = [System.Drawing.Color]::FromArgb(255, 0x1D, 0x23, 0x20)
$ok = [System.Drawing.Color]::FromArgb(255, 0x2D, 0x6A, 0x3E)
$okBg = [System.Drawing.Color]::FromArgb(255, 0xE3, 0xF1, 0xE6)
$paper = [System.Drawing.Color]::FromArgb(255, 0xFF, 0xFF, 0xFF)

function New-Canvas([int]$Size) {
    $bmp = New-Object System.Drawing.Bitmap $Size, $Size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    # the drawings are in a 120 x 120 box
    $g.ScaleTransform($Size / 120.0, $Size / 120.0)
    , @($bmp, $g)
}

function Pen($Color, [float]$Width) {
    $p = New-Object System.Drawing.Pen $Color, $Width
    $p.StartCap = 'Round'; $p.EndCap = 'Round'; $p.LineJoin = 'Round'
    $p
}

function Rounded([float]$X, [float]$Y, [float]$W, [float]$H, [float]$R) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddArc($X, $Y, 2 * $R, 2 * $R, 180, 90)
    $path.AddArc($X + $W - 2 * $R, $Y, 2 * $R, 2 * $R, 270, 90)
    $path.AddArc($X + $W - 2 * $R, $Y + $H - 2 * $R, 2 * $R, 2 * $R, 0, 90)
    $path.AddArc($X, $Y + $H - 2 * $R, 2 * $R, 2 * $R, 90, 90)
    $path.CloseFigure()
    $path
}

function Draw-Vault([System.Drawing.Graphics]$g, [int]$Size) {
    # thicker strokes in the small sizes, so that they stay visible
    $k = if ($Size -le 24) { 1.8 } elseif ($Size -le 48) { 1.3 } else { 1.0 }
    $brush = New-Object System.Drawing.SolidBrush $paper
    $g.FillEllipse($brush, 6, 6, 108, 108)
    $g.DrawEllipse((Pen $ink (6 * $k)), 6, 6, 108, 108)
    if ($Size -gt 24) {
        $g.DrawEllipse((Pen $ink (2.5 * $k)), 16, 16, 88, 88)
    }
    $wheel = Pen $ink (4.5 * $k)
    $g.DrawEllipse($wheel, 42, 42, 36, 36)
    foreach ($a in 0, 120, 240) {
        $r = $a * [Math]::PI / 180
        $g.DrawLine($wheel, 60, 60, [float](60 + 18 * [Math]::Cos($r)), [float](60 + 18 * [Math]::Sin($r)))
    }
    $g.FillEllipse((New-Object System.Drawing.SolidBrush $ink), 54, 54, 12, 12)
    $hinge = New-Object System.Drawing.SolidBrush $ink
    $g.FillPath($hinge, (Rounded 0 36 10 14 2))
    $g.FillPath($hinge, (Rounded 0 70 10 14 2))
}

function Draw-Key([System.Drawing.Graphics]$g, [int]$Size) {
    $k = if ($Size -le 24) { 1.7 } elseif ($Size -le 48) { 1.25 } else { 1.0 }
    $body = Rounded 6 36 82 48 12
    $g.FillPath((New-Object System.Drawing.SolidBrush $okBg), $body)
    $g.DrawPath((Pen $ok (6 * $k)), $body)
    $plug = Rounded 88 46 26 28 3
    $g.FillPath((New-Object System.Drawing.SolidBrush $paper), $plug)
    $g.DrawPath((Pen $ok (6 * $k)), $plug)
    if ($Size -gt 24) {
        $g.DrawEllipse((Pen $ok (4 * $k)), 18, 52, 16, 16)
    }
    # badge: the NeversKey is valid
    $g.FillEllipse((New-Object System.Drawing.SolidBrush $ok), 66, 2, 44, 44)
    $check = Pen $paper (6 * $k)
    $g.DrawLines($check, [System.Drawing.PointF[]]@((New-Object System.Drawing.PointF 77, 24), (New-Object System.Drawing.PointF 85, 32),
        (New-Object System.Drawing.PointF 99, 16)))
}

function Write-Icon([string]$Path, [scriptblock]$Draw) {
    $sizes = 16, 20, 24, 32, 40, 48, 64, 256
    $frames = foreach ($s in $sizes) {
        $c = New-Canvas $s
        & $Draw $c[1] $s
        $c[1].Dispose()
        $ms = New-Object System.IO.MemoryStream
        if ($s -ge 256) {
            $c[0].Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        }
        else {
            # 32-bit DIB with its AND mask: what every reader of icons knows
            $bw = New-Object System.IO.BinaryWriter $ms
            $bw.Write([uint32]40); $bw.Write([int32]$s); $bw.Write([int32](2 * $s)); $bw.Write([uint16]1); $bw.Write([uint16]32)
            $bw.Write([uint32]0); $bw.Write([uint32]0); $bw.Write([int32]0); $bw.Write([int32]0); $bw.Write([uint32]0); $bw.Write([uint32]0)
            for ($y = $s - 1; $y -ge 0; $y--) {
                for ($x = 0; $x -lt $s; $x++) {
                    $px = $c[0].GetPixel($x, $y)
                    $bw.Write([byte]$px.B); $bw.Write([byte]$px.G); $bw.Write([byte]$px.R); $bw.Write([byte]$px.A)
                }
            }
            $maskRow = [int]([Math]::Ceiling($s / 32.0) * 4)
            $bw.Write((New-Object byte[] ($maskRow * $s)))
            $bw.Flush()
        }
        $c[0].Dispose()
        , $ms.ToArray()
    }
    $out = New-Object System.IO.MemoryStream
    $w = New-Object System.IO.BinaryWriter $out
    $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $s = $sizes[$i]
        $w.Write([byte]($s % 256)); $w.Write([byte]($s % 256)); $w.Write([byte]0); $w.Write([byte]0)
        $w.Write([uint16]1); $w.Write([uint16]32)
        $w.Write([uint32]$frames[$i].Length); $w.Write([uint32]$offset)
        $offset += $frames[$i].Length
    }
    foreach ($f in $frames) { $w.Write($f) }
    $w.Flush()
    [IO.File]::WriteAllBytes($Path, $out.ToArray())
    Write-Host "written $Path"
}

$src = Split-Path $PSScriptRoot
Write-Icon (Join-Path $src 'vault.ico') ${function:Draw-Vault}
Write-Icon (Join-Path $src 'neverskey.ico') ${function:Draw-Key}
