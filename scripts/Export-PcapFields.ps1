<#
.SYNOPSIS
  Exports chosen fields from a capture file to a CSV file using tshark.

.EXAMPLE
  .\Export-PcapFields.ps1 -Pcap "C:\caps\example.pcapng" -Out "C:\out\example.csv"

.EXAMPLE
  .\Export-PcapFields.ps1 -Pcap example.pcapng -Out dns.csv -Filter "dns.flags.response == 0" -Fields "frame.number","frame.time_epoch","ip.src","dns.qry.name"
#>
param(
    [Parameter(Mandatory = $true)][string]$Pcap,
    [Parameter(Mandatory = $true)][string]$Out,
    [string]$Filter = "",
    [string[]]$Fields = @("frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.len")
)

$tshark = "C:\Program Files\Wireshark\tshark.exe"
if (-not (Test-Path $tshark)) {
    Write-Error "tshark was not found at $tshark"
    exit 1
}
if (-not (Test-Path -PathType Leaf $Pcap)) {
    Write-Error "Capture file not found: $Pcap"
    exit 1
}

# Build the tshark command line.
$tsharkArgs = @("-r", $Pcap)
if ($Filter -ne "") { $tsharkArgs += @("-Y", $Filter) }
$tsharkArgs += @("-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f")
foreach ($f in $Fields) { $tsharkArgs += @("-e", $f) }

$raw = & $tshark @tsharkArgs
if ($LASTEXITCODE -ne 0) {
    Write-Error "tshark failed (exit code $LASTEXITCODE). Check the field names and the filter."
    exit 1
}
if (@($raw).Count -lt 2) {
    Write-Host "No packets matched. Nothing was written."
    exit 0
}

$rows = $raw | ConvertFrom-Csv

# If the epoch time was exported, add a readable UTC time column.
if ($Fields -contains "frame.time_epoch") {
    foreach ($r in $rows) {
        if ($r."frame.time_epoch") {
            $sec = [double]::Parse($r."frame.time_epoch", [System.Globalization.CultureInfo]::InvariantCulture)
            $utc = [DateTimeOffset]::FromUnixTimeMilliseconds([long][math]::Round($sec * 1000)).UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff")
            $r | Add-Member -NotePropertyName "utc_time" -NotePropertyValue $utc -Force
        }
    }
}

$rows | Export-Csv -Path $Out -NoTypeInformation -Encoding UTF8
Write-Host ("Wrote {0} rows to {1}" -f @($rows).Count, $Out)
