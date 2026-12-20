# scfs-server.ps1
# Demo server for the SCFS lab protocol (text lines over TCP, loopback only).
# Listens on 127.0.0.1 and answers one command per line. Press Ctrl+C to stop.
param(
    [int]$Port = 9000
)

$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $Port)
$listener.Start()
Write-Host "SCFS server listening on 127.0.0.1:$Port (press Ctrl+C to stop)"

try {
    while ($true) {
        $client = $listener.AcceptTcpClient()
        Write-Host "Client connected"
        $stream = $client.GetStream()
        $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::ASCII)
        $writer = New-Object System.IO.StreamWriter($stream, [System.Text.Encoding]::ASCII)
        $writer.NewLine = "`n"     # messages end with a single line feed (0x0A)
        $writer.AutoFlush = $true  # send each reply immediately

        $done = $false
        while (-not $done) {
            $line = $reader.ReadLine()
            if ($null -eq $line) { break }   # client closed the connection
            Write-Host "RECV: $line"

            $parts = $line -split ' ', 2
            $cmd = $parts[0].ToUpper()
            $arg = ""
            if ($parts.Length -gt 1) { $arg = $parts[1] }

            switch ($cmd) {
                "HELLO"  { $reply = "WELCOME $arg" }
                "PING"   { $reply = "PONG $arg" }
                "STATUS" { $reply = "OK time=" + [DateTime]::UtcNow.ToString("yyyy-MM-dd\THH:mm:ss\Z") }
                "BYE"    { $reply = "GOODBYE"; $done = $true }
                default  { $reply = "ERROR unknown-command" }
            }

            $writer.WriteLine($reply)
            Write-Host "SENT: $reply"
        }

        $client.Close()
        Write-Host "Client disconnected"
    }
}
finally {
    $listener.Stop()
    Write-Host "Server stopped"
}
