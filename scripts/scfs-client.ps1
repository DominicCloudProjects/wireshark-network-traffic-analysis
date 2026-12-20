# scfs-client.ps1
# Demo client for the SCFS lab protocol. Connects to the server on 127.0.0.1,
# sends a fixed list of commands one at a time, and prints each reply.
param(
    [int]$Port = 9000,
    [string]$Name = "analyst"
)

$client = New-Object System.Net.Sockets.TcpClient
$client.Connect("127.0.0.1", $Port)
$stream = $client.GetStream()
$reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::ASCII)
$writer = New-Object System.IO.StreamWriter($stream, [System.Text.Encoding]::ASCII)
$writer.NewLine = "`n"     # messages end with a single line feed (0x0A)
$writer.AutoFlush = $true  # send each message immediately

$messages = @("HELLO $Name", "PING 1", "PING 2", "PING 3", "STATUS", "FOO bar", "BYE")

foreach ($m in $messages) {
    Write-Host "SEND: $m"
    $writer.WriteLine($m)
    $reply = $reader.ReadLine()
    Write-Host "RECV: $reply"
    Start-Sleep -Milliseconds 500
}

$client.Close()
Write-Host "Done"
