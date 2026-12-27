$Project = 'Sentinel MCP'
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
$lines = Get-Content "$PSScriptRoot/session.json" -Raw | ConvertFrom-Json
$colors = @{}
foreach ($hex in '000000','333333','66CCFF','FFFFFF','99CCCC','66FFCC','FF9999','336699') {
    $colors[$hex]=[Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml('#'+$hex))
}
$font = [Drawing.Font]::new('Consolas',22,[Drawing.FontStyle]::Regular,[Drawing.GraphicsUnit]::Pixel)
$title = [Drawing.Font]::new('Consolas',23,[Drawing.FontStyle]::Bold,[Drawing.GraphicsUnit]::Pixel)
$small = [Drawing.Font]::new('Consolas',18,[Drawing.FontStyle]::Regular,[Drawing.GraphicsUnit]::Pixel)
$out = [IO.MemoryStream]::new()
function Write-Bytes([byte[]]$bytes) { $out.Write($bytes,0,$bytes.Length) }
for ($frame=1;$frame -le $lines.Count;$frame++) {
    $image = [Drawing.Bitmap]::new(860,488)
    $g = [Drawing.Graphics]::FromImage($image)
    $g.TextRenderingHint = [Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $g.Clear($colors['000000'].Color)
    $g.FillRectangle($colors['333333'],0,0,860,62)
    $g.FillEllipse($colors['66FFCC'],29,25,12,12)
    $g.DrawString($Project,$title,$colors['FFFFFF'],56,17)
    $g.DrawString('PowerShell   /   MCP stdio',$small,$colors['99CCCC'],560,20)
    for ($i=0;$i -lt $frame;$i++) {
        $line=$lines[$i]
        $ink = switch ($line[0]) {
            '>' { '66CCFF' }
            '-' { 'FF9999' }
            '+' { '66FFCC' }
            default { if($line -match 'passed|complete|improvements'){'66FFCC'}else{'FFFFFF'} }
        }
        $g.DrawString($line,$font,$colors[$ink],29,(78+32*$i))
    }
    $g.FillRectangle($colors['333333'],30,448,800,3)
    $g.FillRectangle($colors['66CCFF'],30,448,[int](800*$frame/$lines.Count),3)
    $g.DrawString('Recorded session   /   condensed playback',$small,$colors['99CCCC'],27,459)
    $mem=[IO.MemoryStream]::new()
    $image.Save($mem,[Drawing.Imaging.ImageFormat]::Gif)
    $data=$mem.ToArray()
    $size=$data[10] -band 7
    $count=3 -shl ($size+1)
    # Swap two flat palette colors after encoding to avoid GDI+ background dithering.
    for ($k=13; $k -lt 13+$count; $k+=3) {
        if ($data[$k] -eq $data[$k+1] -and $data[$k] -eq $data[$k+2]) {
            if ($data[$k] -eq 0) { $data[$k]=17; $data[$k+1]=24; $data[$k+2]=39 }
            elseif ($data[$k] -eq 51) { $data[$k]=32; $data[$k+1]=49; $data[$k+2]=72 }
        }
    }
    $idx=13+$count
    while($data[$idx] -eq 33) {
        $idx+=2
        while($data[$idx] -ne 0){ $idx+=$data[$idx]+1 }
        $idx++
    }
    if ($data[$idx] -ne 44) {throw 'Invalid frame'}
    if ($frame -eq 1) {
        Write-Bytes ([Text.Encoding]::ASCII.GetBytes('GIF89a'))
        Write-Bytes $data[6..(12+$count)]
        Write-Bytes @(33,255,11)
        Write-Bytes ([Text.Encoding]::ASCII.GetBytes('NETSCAPE2.0'))
        Write-Bytes @(3,1,0,0,0)
    }
    $delay = if ($frame -eq $lines.Count) {490} else {90}
    Write-Bytes @(33,249,4,4,($delay -band 255),($delay -shr 8),0,0)
    Write-Bytes $data[$idx..($idx+8)]
    $out.WriteByte([byte](128 -bor $size -bor ($data[$idx+9] -band 64)))
    Write-Bytes $data[13..(12+$count)]
    $out.Write($data,$idx+10,$data.Length-$idx-11)
    $image.Dispose()
    $g.Dispose()
    $mem.Dispose()
}
$out.WriteByte(59)
$path="$PSScriptRoot/session.gif"
[IO.File]::WriteAllBytes($path,$out.ToArray())
$out.Dispose()
$check=[Drawing.Image]::FromFile($path)
$dimension=[Drawing.Imaging.FrameDimension]::Time
if($check.GetFrameCount($dimension) -ne $lines.Count){throw 'Missing frames'}
[void]$check.SelectActiveFrame($dimension,$lines.Count-1)
if ($env:MCP_PREVIEW) { $check.Save("$env:TEMP\$Project-preview.png",[Drawing.Imaging.ImageFormat]::Png) }
$check.Dispose()
