# Run in the interactive Windows session. Configuration and results share this directory.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-DisplayApi {
    $name = [Reflection.AssemblyName]::new('DesktopMeasureDisplay')
    $assembly = [AppDomain]::CurrentDomain.DefineDynamicAssembly($name, 'Run')
    $module = $assembly.DefineDynamicModule($name.Name)
    $type = $module.DefineType('DesktopMeasureDisplay', 'Public')
    foreach ($method in @(
        @{ library = 'user32.dll'; name = 'SetProcessDPIAware'; args = [type[]]@() },
        @{ library = 'user32.dll'; name = 'EnumDisplaySettingsW'; args = [type[]]@([IntPtr], [int], [IntPtr]) },
        @{ library = 'user32.dll'; name = 'ChangeDisplaySettingsW'; args = [type[]]@([IntPtr], [uint32]) },
        @{ library = 'kernel32.dll'; name = 'SetThreadExecutionState'; args = [type[]]@([uint32]) }
    )) {
        $import = $type.DefinePInvokeMethod($method.name, $method.library, 'Public, Static, PinvokeImpl',
            'Standard', [int], $method.args, 'Winapi', 'Unicode')
        $import.SetImplementationFlags($import.GetMethodImplementationFlags() -bor 'PreserveSig')
    }
    $type.CreateType()
}

try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $config = Get-Content -Raw (Join-Path $PSScriptRoot 'config.json') | ConvertFrom-Json
    $displayApi = Get-DisplayApi
    $null = $displayApi::SetProcessDPIAware()
    $continuous = [uint32]2147483648
    $awake = $displayApi::SetThreadExecutionState($continuous -bor 3)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $width = 1920
    $height = 1080
    $x = [int]$config.x
    $y = [int]$config.y
    $samples = [Collections.Generic.List[double]]::new()
    $intervals = [Collections.Generic.List[double]]::new()
    $events = [Collections.Generic.List[object]]::new()
    $warmup = 0
    $fpsStart = $null
    $lastFrame = $null
    $lastSerial = -1
    $shown = 0
    $lastInput = 0
    $sent = [Collections.Generic.List[double]]::new()
    $nextInput = 0.0
    $peakGap = 0.0
    $previousRead = 0.0
    $quitAt = $clock.Elapsed.TotalMilliseconds + 255000
    $screen = [Windows.Forms.SystemInformation]::VirtualScreen
    $viewWidth = $width
    $viewHeight = $height
    if ($config.websocket -and $x -eq 0 -and $y -eq 0 -and ($screen.Width -ne $width -or $screen.Height -ne $height)) {
        # DEVMODEW has a 220-byte fixed layout on Win32 and Win64.
        $marshal = [Runtime.InteropServices.Marshal]
        $oldDisplayMode = $marshal::AllocHGlobal(220)
        $newDisplayMode = $marshal::AllocHGlobal(220)
        $mode = [byte[]]::new(220)
        $mode[68] = 220   # dmSize
        $marshal::Copy($mode, 0, $oldDisplayMode, $mode.Length)
        if (!$displayApi::EnumDisplaySettingsW([IntPtr]::Zero, -1, $oldDisplayMode)) {
            throw 'Could not query the Windows display mode.'
        }
        $marshal::Copy($oldDisplayMode, $mode, 0, $mode.Length)
        $marshal::Copy($mode, 0, $newDisplayMode, $mode.Length)
        $marshal::WriteInt32($newDisplayMode, 72, 0x180000)  # dmFields
        $marshal::WriteInt32($newDisplayMode, 172, $width)   # dmPelsWidth
        $marshal::WriteInt32($newDisplayMode, 176, $height)  # dmPelsHeight
        if ($displayApi::ChangeDisplaySettingsW($newDisplayMode, 2) -eq 0 -and
            $displayApi::ChangeDisplaySettingsW($newDisplayMode, 0) -eq 0) {
            $restoreDisplay = $true
            [Windows.Forms.Application]::DoEvents()
            $screen = [Windows.Forms.SystemInformation]::VirtualScreen
        }
        $scale = [Math]::Min(1.0, [Math]::Min($screen.Width / $width, $screen.Height / $height))
        $viewWidth = [int][Math]::Floor($width * $scale)
        $viewHeight = [int][Math]::Floor($height * $scale)
    }
    $viewport = [Drawing.Rectangle]::new($x, $y, $viewWidth, $viewHeight)
    if (!$screen.Contains($viewport)) {
        throw "The receiver must fit the viewport $viewport. Desktop bounds: $screen"
    }
    $strip = [Drawing.Bitmap]::new($viewWidth, 1)
    $scanner = [Drawing.Graphics]::FromImage($strip)
    $sampleRow = $y + [int](56 * $viewHeight / $height)
    $leftColumn = [int](48 * $viewWidth / $width)
    $rightColumn = [int](1872 * $viewWidth / $width)
    $counterColumns = @(0..15 | ForEach-Object { [int]((136 + 64 * $_) * $viewWidth / $width) })
    $inputColumns = @(0..7 | ForEach-Object { [int]((1216 + 76 * $_) * $viewWidth / $width) })

    function Send-ProbeInput {
        if ($socket) {
            $sending = [Threading.CancellationTokenSource]::new(5000)
            try {
                foreach ($state in 1, 0) {
                    $key = [ArraySegment[byte]]::new([byte[]]@(2, 30, $state))
                    $socket.SendAsync($key, [Net.WebSockets.WebSocketMessageType]::Binary, $true, $sending.Token).GetAwaiter().GetResult()
                }
            } finally {
                $sending.Dispose()
            }
        } else {
            [Windows.Forms.SendKeys]::SendWait('a')
        }
    }

    function Read-Counter([int[]]$Columns) {
        $value = 0
        for ($bit = 0; $bit -lt $Columns.Length; $bit++) {
            if ($strip.GetPixel($Columns[$bit], 0).G -gt 128) {
                $value = $value -bor (1 -shl $bit)
            }
        }
        $value
    }

    function Show-Frame([Drawing.Image]$Frame) {
        if ($Frame.Width -ne $width -or $Frame.Height -ne $height) {
            throw "The decoded frame is $($Frame.Width)x$($Frame.Height)."
        }
        if ($viewWidth -eq $width -and $viewHeight -eq $height) {
            $paint.DrawImageUnscaled($Frame, 0, 0)
        } else {
            $paint.DrawImage($Frame, 0, 0, $viewWidth, $viewHeight)
        }
    }

    function New-VideoDecoder([string]$Format) {
        $info = [Diagnostics.ProcessStartInfo]::new()
        $info.FileName = $config.decoder
        $info.Arguments = "-nostdin -hide_banner -loglevel error -f $Format -probesize 32 -analyzeduration 0 -threads 2 -thread_type slice -flags low_delay -i pipe:0 -an -pix_fmt bgra -f rawvideo -flush_packets 1 pipe:1"
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        [Diagnostics.Process]::Start($info)
    }

    $receiveVideo = {
        param($Socket, $Frames, $Cancellation)
        $ErrorActionPreference = 'Stop'
        $message = [IO.MemoryStream]::new()
        $chunk = [byte[]]::new(65536)
        $segment = [ArraySegment[byte]]::new($chunk)
        try {
            while (!$Cancellation.IsCancellationRequested) {
                $part = $Socket.ReceiveAsync($segment, $Cancellation).GetAwaiter().GetResult()
                if ($part.MessageType -eq 'Close') { throw "Desktop WebSocket closed: $($part.CloseStatusDescription)" }
                $message.Write($chunk, 0, $part.Count)
                if ($message.Length -gt 16777216) { throw 'Desktop message exceeded 16 MiB.' }
                if ($part.EndOfMessage) {
                    if ($part.MessageType -eq 'Binary' -and $message.Length -and $message.GetBuffer()[0] -ne 2) {
                        $discard = $null
                        while ($Frames.Count -ge 8) { [void]$Frames.TryDequeue([ref]$discard) }
                        $Frames.Enqueue($message.ToArray())
                    }
                    $message.SetLength(0)
                    $message.Position = 0
                }
            }
        } finally {
            $message.Dispose()
        }
    }

    function Save-Viewport {
        $image = [Drawing.Bitmap]::new($viewWidth, $viewHeight)
        $capture = [Drawing.Graphics]::FromImage($image)
        try {
            $capture.CopyFromScreen($x, $y, 0, 0, $image.Size)
            $image.Save((Join-Path $PSScriptRoot 'viewport.png'), [Drawing.Imaging.ImageFormat]::Png)
            if ($viewWidth -eq $width -and $viewHeight -eq $height) {
                Copy-Item (Join-Path $PSScriptRoot 'viewport.png') (Join-Path $PSScriptRoot 'screen.png')
            } elseif ($video) {
            $pin = [Runtime.InteropServices.GCHandle]::Alloc($lastPixels, 'Pinned')
            try {
                $fullFrame = [Drawing.Bitmap]::new($width, $height, ($width * 4), 'Format32bppRgb', $pin.AddrOfPinnedObject())
                try {
                    $fullFrame.Save((Join-Path $PSScriptRoot 'screen.png'), [Drawing.Imaging.ImageFormat]::Png)
                } finally {
                    $fullFrame.Dispose()
                }
            } finally {
                $pin.Free()
            }
            } else {
                $saved = [IO.MemoryStream]::new($latestFrame, $false)
                $fullFrame = [Drawing.Image]::FromStream($saved)
                try {
                    $fullFrame.Save((Join-Path $PSScriptRoot 'screen.png'), [Drawing.Imaging.ImageFormat]::Png)
                } finally {
                    $fullFrame.Dispose()
                    $saved.Dispose()
                }
            }
        } finally {
            $capture.Dispose()
            $image.Dispose()
        }
    }

    if ($config.websocket) {
        $socket = [Net.WebSockets.ClientWebSocket]::new()
        $opening = [Threading.CancellationTokenSource]::new(15000)
        try {
            $socket.Options.Proxy = [Net.WebProxy]::new()
            $socket.Options.SetBuffer(65536, 65536)
            $socket.ConnectAsync([uri]$config.websocket, $opening.Token).GetAwaiter().GetResult()
        } finally {
            $opening.Dispose()
        }
        $window = [Windows.Forms.Form]::new()
        $window.FormBorderStyle = 'None'
        $window.StartPosition = 'Manual'
        $window.Location = [Drawing.Point]::new($x, $y)
        $window.ClientSize = [Drawing.Size]::new($viewWidth, $viewHeight)
        $window.TopMost = $true
        $window.Show()
        $paint = $window.CreateGraphics()
        $paint.InterpolationMode = 'NearestNeighbor'
        $frames = [Collections.Concurrent.ConcurrentQueue[byte[]]]::new()
        $receiverCancel = [Threading.CancellationTokenSource]::new()
        $receiver = [PowerShell]::Create()
        [void]$receiver.AddScript($receiveVideo.ToString()).AddArgument($socket).AddArgument($frames).AddArgument($receiverCancel.Token)
        $receiving = $receiver.BeginInvoke()
    }

    while ($clock.Elapsed.TotalMilliseconds -lt $quitAt) {
        if ($video -and $pixelsRead.IsCompleted) {
            $length = $pixelsRead.GetAwaiter().GetResult()
            if ($length -eq 0) {
                $detail = if ($decoderErrors.IsCompleted) { $decoderErrors.GetAwaiter().GetResult() }
                throw "The video decoder closed its output. $detail"
            }
            $pixelOffset += $length
            if ($pixelOffset -eq $pixels.Length) {
                $pin = [Runtime.InteropServices.GCHandle]::Alloc($pixels, 'Pinned')
                try {
                    $bitmap = [Drawing.Bitmap]::new($width, $height, ($width * 4), 'Format32bppRgb', $pin.AddrOfPinnedObject())
                    try {
                        Show-Frame $bitmap
                    } finally {
                        $bitmap.Dispose()
                    }
                } finally {
                    $pin.Free()
                }
                $previousPixels = $lastPixels
                $lastPixels = $pixels
                $pixels = $previousPixels
                $pixelOffset = 0
            }
            $pixelsRead = $decoded.ReadAsync($pixels, $pixelOffset, ($pixels.Length - $pixelOffset))
        }
        if ($socket) {
            [Windows.Forms.Application]::DoEvents()
            if ($receiving.IsCompleted) {
                [void]$receiver.EndInvoke($receiving)
                throw 'The desktop receiver ended before the benchmark.'
            }
            $buffer = $null
            if ((!$videoWrite -or $videoWrite.IsCompleted) -and $frames.TryDequeue([ref]$buffer)) {
                if ($videoWrite) {
                    $videoWrite.GetAwaiter().GetResult()
                    $videoWrite = $null
                }
                if ($buffer.Length -ge 2 -and $buffer[0] -eq 255 -and $buffer[1] -eq 216) {
                    if ($video) { throw 'The video codec changed during the benchmark.' }
                    $jpegSeen = $true
                    $message = [IO.MemoryStream]::new($buffer, $false)
                    $frame = [Drawing.Image]::FromStream($message)
                    try {
                        Show-Frame $frame
                        if ($viewWidth -ne $width -or $viewHeight -ne $height) {
                            $latestFrame = $buffer
                        }
                    } finally {
                        $frame.Dispose()
                        $message.Dispose()
                    }
                } elseif ($buffer.Length -gt 7 -and $buffer[0] -eq 1) {
                    if ($jpegSeen) { throw 'The video codec changed during the benchmark.' }
                    $codec = switch ($buffer[1]) {
                        1 { 'ivf' }
                        2 { 'h264' }
                        default { throw "Unknown desktop codec $($buffer[1])." }
                    }
                    if ($video -and $videoFormat -ne $codec) { throw 'The video codec changed during the benchmark.' }
                    $sequence = [BitConverter]::ToUInt32($buffer, 3)
                    $keyframe = $buffer[2] -eq 1
                    if ($null -eq $lastSequence -or $sequence -ne ($lastSequence + 1)) {
                        $awaitKeyframe = $true
                    }
                    $lastSequence = $sequence
                    if ($keyframe) {
                        if ($codec -eq 'ivf' -and ($buffer.Length -lt 17 -or
                            ($buffer[10] -ne 157 -or $buffer[11] -ne 1 -or $buffer[12] -ne 42) -or
                            ([BitConverter]::ToUInt16($buffer, 13) -band 0x3fff) -ne $width -or
                            ([BitConverter]::ToUInt16($buffer, 15) -band 0x3fff) -ne $height)) {
                            throw 'Expected a 1920x1080 VP8 keyframe.'
                        }
                        $awaitKeyframe = $false
                    }
                    if (!$awaitKeyframe) {
                        if (!$video) {
                            $video = New-VideoDecoder $codec
                            $videoFormat = $codec
                            $encoded = $video.StandardInput.BaseStream
                            $decoded = $video.StandardOutput.BaseStream
                            $decoderErrors = $video.StandardError.ReadToEndAsync()
                            $pixels = [byte[]]::new($width * $height * 4)
                            $lastPixels = [byte[]]::new($pixels.Length)
                            $pixelOffset = 0
                            $pixelsRead = $decoded.ReadAsync($pixels, 0, $pixels.Length)
                            if ($codec -eq 'ivf') {
                                # IVF file header, VP80, 1920x1080, 60 ticks per second.
                                [byte[]]$ivf = @(68,75,73,70,0,0,32,0,86,80,56,48,128,7,56,4,60,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0)
                                $encoded.Write($ivf, 0, $ivf.Length)
                            }
                        }
                        $payloadLength = $buffer.Length - 7
                        $prefix = 0
                        if ($codec -eq 'ivf') { $prefix = 12 }
                        $packet = [byte[]]::new($payloadLength + $prefix)
                        if ($prefix -ne 0) {
                            [BitConverter]::GetBytes([uint32]$payloadLength).CopyTo($packet, 0)
                            [BitConverter]::GetBytes([uint64]$sequence).CopyTo($packet, 4)
                        }
                        [Buffer]::BlockCopy($buffer, 7, $packet, $prefix, $payloadLength)
                        $videoWrite = $encoded.WriteAsync($packet, 0, $packet.Length)
                    }
                } else {
                    throw 'Unrecognized desktop video frame.'
                }
            }
        }

        $scanner.CopyFromScreen($x, $sampleRow, 0, 0, $strip.Size)
        $now = $clock.Elapsed.TotalMilliseconds
        if ($null -ne $fpsStart -and $previousRead -gt 0) {
            $peakGap = [Math]::Max($peakGap, $now - $previousRead)
        }
        $previousRead = $now
        $left = $strip.GetPixel($leftColumn, 0)
        $right = $strip.GetPixel($rightColumn, 0)
        if ($left.R -lt 175 -or $left.G -gt 80 -or $left.B -lt 175 -or
            $right.R -gt 80 -or $right.G -lt 175 -or $right.B -gt 80) {
            [void][Threading.Thread]::Yield()
            continue
        }
        $serial = Read-Counter $counterColumns
        if ($serial -gt $lastSerial) {
            $lastSerial = $serial
            if ($null -eq $fpsStart) {
                $warmup++
                if ($warmup -ge 10) {
                    $fpsStart = $now
                    $lastFrame = $now
                    $nextInput = $now + 100
                }
            } elseif ($now -lt $fpsStart + 60000) {
                $shown++
                $intervals.Add($now - $lastFrame)
                $lastFrame = $now
            }
        }

        if ($null -ne $fpsStart) {
            # Both timestamps use this receiver's stopwatch. The counter
            # associates a displayed pixel change with one input.
            $inputId = Read-Counter $inputColumns
            if ($inputId -gt $lastInput -and $inputId -le $sent.Count) {
                $sentAt = $sent[$inputId - 1]
                $samples.Add($now - $sentAt)
                $events.Add(@{ input_id = $inputId; input_ms = $sentAt; frame_ms = $now; serial = $serial })
                $lastInput = $inputId
            }
            if ($sent.Count -eq $lastInput -and $sent.Count -lt 100 -and $now -ge $nextInput) {
                $sent.Add($clock.Elapsed.TotalMilliseconds)
                Send-ProbeInput
                $nextInput = $now + $config.interval + (($sent.Count * 37) % 101)
            }
            if ($now -ge $fpsStart + 60000 -and $sent.Count -eq 100 -and
                ($lastInput -eq 100 -or $now -ge $quitAt - 1000)) {
                if ($intervals.Count -eq 0) { throw 'No new frames arrived in the measurement window.' }
                if ($fpsStart + 60000 - $lastFrame -gt (1000 / 60)) {
                    $intervals.Add($fpsStart + 60000 - $lastFrame)
                }
                Save-Viewport
                $latencies = $samples.ToArray()
                [Array]::Sort($latencies)
                # The reciprocal of the mean duration of the slowest 1%.
                $slowest = @($intervals | Sort-Object -Descending | Select-Object -First ([Math]::Ceiling($intervals.Count * 0.01)))
                $slowMean = ($slowest | Measure-Object -Average).Average
                $median = $null
                $p95 = $null
                if ($samples.Count -eq 100) {
                    $median = ($latencies[49] + $latencies[50]) / 2.0
                    $p95 = $latencies[94]
                }
                $result = @{
                    width = $width; height = $height; fps_seconds = 60; frames = $shown
                    viewport_width = $viewWidth; viewport_height = $viewHeight
                    fps_mean = $shown / 60.0; fps_1pct_low = 1000 / $slowMean
                    input_attempts = $sent.Count; input_samples = $samples.Count
                    input_timeouts = $sent.Count - $samples.Count
                    input_interval_ms = $config.interval
                    input_kind = 'key-a'
                    input_median_ms = $median; input_p95_ms = $p95
                    maximum_probe_gap_ms = $peakGap; inputs = $events.ToArray()
                    frame_intervals_ms = $intervals.ToArray()
                    viewer = $(if ($videoFormat -eq 'ivf') { 'native-vp8' } elseif ($videoFormat -eq 'h264') { 'native-avc' } elseif ($socket) { 'native-jpeg' } else { 'desktop-viewer' })
                }
                break
            }
        }
        [void][Threading.Thread]::Yield()
    }
    if (!$result) {
        if ($lastSerial -ge 0) { Save-Viewport }
        throw "Measurement expired. Observed $shown new frames and $($samples.Count) input responses."
    }
} catch {
    $_ | Out-String | Set-Content -Encoding UTF8 (Join-Path $PSScriptRoot 'error.txt')
    throw
} finally {
    if ($paint) { $paint.Dispose() }
    if ($window) { $window.Dispose() }
    if ($receiverCancel) { $receiverCancel.Cancel() }
    if ($socket) { $socket.Dispose() }
    if ($receiver) { $receiver.Dispose() }
    if ($receiverCancel) { $receiverCancel.Dispose() }
    if ($video) {
        if (!$video.HasExited) { $video.Kill() }
        $video.Dispose()
    }
    if ($scanner) { $scanner.Dispose() }
    if ($strip) { $strip.Dispose() }
    if ($restoreDisplay) {
        if ($displayApi::ChangeDisplaySettingsW($oldDisplayMode, 0) -ne 0) {
            throw 'Could not restore the previous Windows display mode.'
        }
    }
    if ($oldDisplayMode) { $marshal::FreeHGlobal($oldDisplayMode) }
    if ($newDisplayMode) { $marshal::FreeHGlobal($newDisplayMode) }
    if ($awake) { $null = $displayApi::SetThreadExecutionState($continuous) }
}
$result | ConvertTo-Json -Depth 5 -Compress | Set-Content -Encoding ASCII (Join-Path $PSScriptRoot 'result.json')
