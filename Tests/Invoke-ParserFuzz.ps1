<#
.SYNOPSIS
	Seeded mutation run over the DnsTools packet parser.

.DESCRIPTION
	Builds valid packets carrying every record type the module parses, mutates them (bytes, lengths, compression pointers,
	header counts, truncation) and parses each result. Every input must end in a parsed packet or in an exception the parser
	threw on purpose; any other exception is listed with the input. The same seed and count give the same inputs.

	A looping input never returns, so run this in a child process with a time limit (Tests\48-ParserFuzz.Tests.ps1 does).
	Offline: nothing is sent or resolved.

.PARAMETER Seed
	Random seed.

.PARAMETER Iterations
	Number of mutated packets.

.PARAMETER LastInputFile
	If given, each input is written there (hex) before it is parsed, so a hung or killed run leaves the input behind.

.EXAMPLE
	pwsh -NoProfile -File .\Invoke-ParserFuzz.ps1 -Seed 7 -Iterations 50000 -LastInputFile $env:TEMP\fuzz-last.txt
#>
param(
	[int]$Seed = 1,
	[int]$Iterations = 2000,
	[string]$LastInputFile
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off
$manifest = Join-Path (Split-Path $PSScriptRoot -Parent) 'DnsTools.psd1'
Import-Module $manifest -Force -WarningAction SilentlyContinue

function ConvertTo-WireName {
	param([string]$Name)
	$out = New-Object System.Collections.Generic.List[byte]
	foreach ($label in @($Name.Split('.') | Where-Object { $_ })) {
		$out.Add([byte]$label.Length)
		$out.AddRange([System.Text.Encoding]::ASCII.GetBytes($label))
	}
	$out.Add(0)
	, $out.ToArray()
}

function ConvertTo-U16 { param([int]$Value) , [byte[]]@((($Value -shr 8) -band 0xFF), ($Value -band 0xFF)) }

function Join-Byte {
	$out = New-Object System.Collections.Generic.List[byte]
	foreach ($a in $args) { foreach ($b in $a) { $out.Add([byte]$b) } }
	, $out.ToArray()
}

# A packet plus the offsets of its RDLENGTH fields. Owner names and some RDATA names are compression pointers to the question.
function Get-SeedPacket {
	param([object[]]$Records, [switch]$Opt)
	$bytes = New-Object System.Collections.Generic.List[byte]
	$lengthAt = New-Object System.Collections.Generic.List[int]
	$bytes.AddRange([byte[]](0x12, 0x34, 0x84, 0x00, 0, 1))
	$bytes.AddRange([byte[]](ConvertTo-U16 $Records.Count))
	$bytes.AddRange([byte[]](0, 0, 0, [int][bool]$Opt))
	$bytes.AddRange([byte[]](ConvertTo-WireName 'www.example.com'))
	$bytes.AddRange([byte[]](0, 1, 0, 1))
	foreach ($r in $Records) {
		if ($r.Owner) { $bytes.AddRange([byte[]](ConvertTo-WireName $r.Owner)) }
		else { $bytes.AddRange([byte[]](0xC0, 12)) }
		$bytes.AddRange([byte[]](ConvertTo-U16 $r.Type))
		$bytes.AddRange([byte[]](0, 1, 0, 0, 1, 0x2C))
		$lengthAt.Add($bytes.Count)
		$bytes.AddRange([byte[]](ConvertTo-U16 $r.Data.Length))
		$bytes.AddRange([byte[]]$r.Data)
	}
	if ($Opt) {
		# root name, type 41, UDP size, extended flags, RDLENGTH, one option (code 10, 8 bytes)
		$bytes.AddRange([byte[]](0, 0, 41, 0x10, 0, 0, 0, 0x80, 0))
		$lengthAt.Add($bytes.Count)
		$bytes.AddRange([byte[]](0, 12, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8))
	}
	[pscustomobject]@{ Bytes = $bytes.ToArray(); LengthAt = $lengthAt.ToArray() }
}

function Get-SeedRecord { param([int]$Type, [byte[]]$Data, [string]$Owner) [pscustomobject]@{ Type = $Type; Data = $Data; Owner = $Owner } }

$name = ConvertTo-WireName 'ns1.example.net'
$ptr = [byte[]](0xC0, 16)
$text = { param($s) Join-Byte @([byte]$s.Length) ([System.Text.Encoding]::ASCII.GetBytes($s)) }
$fill = { param($n) [byte[]]@(for ($i = 0; $i -lt $n; $i++) { [byte]($i % 251) }) }
# Type bitmap: window 0 (A, NS, SOA, MX, RRSIG, NSEC) and window 1 (CAA).
$bitmap = [byte[]](0, 6, 0x62, 0x01, 0, 0, 0, 0x03, 1, 1, 0x40)
$times = [byte[]](0x70, 0, 0, 0, 0x60, 0, 0, 0)

$seeds = @(
	(Get-SeedPacket -Opt -Records @(
		(Get-SeedRecord 1 ([byte[]](192, 0, 2, 1))), (Get-SeedRecord 28 (& $fill 16)), (Get-SeedRecord 2 $name), (Get-SeedRecord 5 $ptr),
		(Get-SeedRecord 12 $name), (Get-SeedRecord 39 $name)))
	(Get-SeedPacket -Records @(
		(Get-SeedRecord 6 (Join-Byte $name $ptr (& $fill 20))), (Get-SeedRecord 15 (Join-Byte @(0, 10) $ptr)),
		(Get-SeedRecord 16 (Join-Byte (& $text 'v=spf1 -all') (& $text '') (& $text 'x'))),
		(Get-SeedRecord 33 (Join-Byte @(0, 1, 0, 2, 1, 187) $name)),
		(Get-SeedRecord 35 (Join-Byte @(0, 1, 0, 2) (& $text 'u') (& $text 'E2U+sip') (& $text '!^.*$!sip:a@example.com!') @(0))),
		(Get-SeedRecord 17 (Join-Byte $name $ptr))))
	(Get-SeedPacket -Opt -Records @(
		(Get-SeedRecord 48 (Join-Byte @(1, 1, 3, 13) (& $fill 64))), (Get-SeedRecord 43 (Join-Byte @(0x30, 0x39, 13, 2) (& $fill 32))),
		(Get-SeedRecord 46 (Join-Byte @(0, 1, 13, 3, 0, 0, 1, 0x2C) $times @(0x30, 0x39) (ConvertTo-WireName 'example.com') (& $fill 64))),
		(Get-SeedRecord 47 (Join-Byte $name $bitmap) 'a.example.com'),
		(Get-SeedRecord 50 (Join-Byte @(1, 1, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd, 20) (& $fill 20) $bitmap) '0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.com')))
	(Get-SeedPacket -Records @(
		(Get-SeedRecord 44 (Join-Byte @(1, 2) (& $fill 32))), (Get-SeedRecord 52 (Join-Byte @(3, 1, 1) (& $fill 32))),
		(Get-SeedRecord 45 (Join-Byte @(10, 3, 2) $name (& $fill 16))), (Get-SeedRecord 45 (Join-Byte @(10, 1, 2, 192, 0, 2, 3) (& $fill 16))),
		(Get-SeedRecord 61 (& $fill 40)), (Get-SeedRecord 256 (Join-Byte @(0, 1, 0, 1) ([System.Text.Encoding]::ASCII.GetBytes('https://example.com/')))),
		(Get-SeedRecord 257 (Join-Byte @(0) (& $text 'issue') ([System.Text.Encoding]::ASCII.GetBytes('ca.example.net')))),
		(Get-SeedRecord 65 (Join-Byte @(0, 1, 0) @(0, 1, 0, 3, 2, 0x68, 0x32)))))
)

# Returns $null for a parsed packet, '' for a deliberate parser exception, else a description of the unexpected one.
function Test-Input {
	param([byte[]]$Bytes)
	try {
		$packet = ConvertFrom-DnsPacket -packet $Bytes
		foreach ($rr in @($packet.Answers) + @($packet.Authority) + @($packet.Additional)) {
			if ($rr) { $null = $rr.GetCanonicalRData() }
		}
		return $null
	}
	catch {
		$e = $_.Exception
		while ($e.InnerException) { $e = $e.InnerException }
		if ($e -is [System.Management.Automation.RuntimeException] -and $e.WasThrownFromThrowStatement) { return '' }
		return '{0}: {1} @ {2}' -f $e.GetType().Name, $e.Message, ($_.InvocationInfo.PositionMessage -split "`n")[0].Trim()
	}
}

foreach ($s in $seeds) {
	if ($null -ne (Test-Input $s.Bytes)) { throw "seed packet does not parse: $([BitConverter]::ToString($s.Bytes))" }
}

$rng = [System.Random]::new($Seed)
$interesting = [byte[]](0, 1, 4, 16, 63, 64, 127, 128, 0xC0, 0xC1, 0xFF)
$parsed = 0
$rejected = 0
$failures = [ordered]@{}

for ($n = 0; $n -lt $Iterations; $n++) {
	$seedPacket = $seeds[$rng.Next($seeds.Count)]
	$b = New-Object System.Collections.Generic.List[byte]
	$b.AddRange([byte[]]$seedPacket.Bytes)

	$steps = 1 + $rng.Next(4)
	for ($step = 0; $step -lt $steps; $step++) {
		$at = $rng.Next($b.Count)
		switch ($rng.Next(9)) {
			0 { $b[$at] = [byte]($b[$at] -bxor (1 -shl $rng.Next(8))) }
			1 { $b[$at] = $interesting[$rng.Next($interesting.Count)] }
			2 { $b[$at] = [byte]$rng.Next(256) }
			# A compression pointer anywhere: forwards, backwards, at itself.
			3 { if ($at + 1 -lt $b.Count) { $b[$at] = 0xC0; $b[$at + 1] = [byte]$rng.Next([Math]::Min(256, $b.Count + 4)) } }
			# A wrong RDLENGTH.
			4 {
				$o = $seedPacket.LengthAt[$rng.Next($seedPacket.LengthAt.Count)]
				if ($o + 1 -lt $b.Count) {
					$len = ($b[$o] * 256) + $b[$o + 1]
					$new = switch ($rng.Next(5)) { 0 { 0 } 1 { $len - 1 - $rng.Next(4) } 2 { $len + 1 + $rng.Next(4) } 3 { 65535 } default { $rng.Next(300) } }
					$new = [Math]::Max(0, $new) -band 0xFFFF
					$b[$o] = [byte]($new -shr 8); $b[$o + 1] = [byte]($new -band 0xFF)
				}
			}
			# Truncate.
			5 { if ($at -gt 0) { $b.RemoveRange($at, $b.Count - $at) } }
			# Insert or delete a short run.
			6 { $extra = [byte[]]::new(1 + $rng.Next(8)); $rng.NextBytes($extra); $b.InsertRange($at, $extra) }
			7 { $b.RemoveRange($at, [Math]::Min(1 + $rng.Next(8), $b.Count - $at)) }
			# A wrong section count.
			8 { if ($b.Count -ge 12) { $h = 5 + (2 * $rng.Next(4)); $b[$h] = [byte]$rng.Next(12) } }
		}
		if ($b.Count -eq 0) { $b.Add(0) }
	}

	$bytes = $b.ToArray()
	if ($LastInputFile) { [System.IO.File]::WriteAllText($LastInputFile, "seed=$Seed iteration=$n $([BitConverter]::ToString($bytes))") }
	$result = Test-Input $bytes
	if ($null -eq $result) { $parsed++ }
	elseif ($result -eq '') { $rejected++ }
	elseif (-not $failures.Contains($result)) { $failures[$result] = "iteration=$n $([BitConverter]::ToString($bytes))" }
}

"seed=$Seed iterations=$Iterations parsed=$parsed rejected=$rejected unexpected=$($failures.Count)"
foreach ($key in $failures.Keys) { "UNEXPECTED $key | $($failures[$key])" }
exit [int]($failures.Count -gt 0)
