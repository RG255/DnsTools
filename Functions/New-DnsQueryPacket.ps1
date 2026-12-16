function New-DnsQueryPacket
{
	<#
	.SYNOPSIS
		Creates a DNS query packet in wire format.

	.DESCRIPTION
		Constructs a DNS query packet for the specified name and type, optionally with DNSSEC DO bit set.

	.PARAMETER name
		The domain name to query.

	.PARAMETER type
		The DNS record type to query (default: 1 = A record).

	.PARAMETER DoBit
		Set the DNSSEC OK (DO) bit in the EDNS OPT record.

	.EXAMPLE
		$query = New-DnsQueryPacket -name example.com -type 15
		Builds an MX query (type 15) in wire format, ready for Invoke-DnsUdpQuery.

	.EXAMPLE
		$query = New-DnsQueryPacket -name cloudflare.com -DoBit
		An A query that also asks the server for the DNSSEC records.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Builds and returns an in-memory byte array (a wire-format packet) - "New" here means constructs a value, not a system-state change.')]
	param(
		[string]$name,
		[int]$type = 1,
		[switch]$DoBit
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	# 0.8: the query ID is the only thing (with the source port) an off-path spoofer has to guess, so it comes from
	# the OS cryptographic generator, not Get-Random (a seeded System.Random, and its -Maximum is exclusive).
	$idBytes = New-Object -TypeName byte[] -ArgumentList 2
	$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
	try
	{$rng.GetBytes($idBytes)}
	finally
	{$rng.Dispose()}
	$queryId = [uint16](([int]$idBytes[0] -shl 8) -bor [int]$idBytes[1])

	$pkt = [DnsPacket]::new()
	$pkt.Header = [DnsHeader]::new(
		$queryId,
		0x0100,
		1, 0, 0, 0
	)

	$pkt.Questions.Add(
		[DnsQuestion]::new($name, $type, 1)
	)

	if ($DoBit)
	{
		$opt = [DnsOptRecord]::new(
			4096,
			0,
			0,
			0x8000,
			@()
		)
		$pkt.Opt = $opt
	}

	return $pkt.ToArray()
}
