# Traced with -Option 5, 6 or 7 only: converter, runs once per packet.
function ConvertFrom-DnsHeader
{
	<#
	.SYNOPSIS
		Parses a DNS header from wire format bytes.

	.DESCRIPTION
		Extracts and parses the DNS header section from a DNS packet byte array.

	.PARAMETER packet
		The DNS packet bytes containing the header.
	#>
	param(
		[byte[]]$packet
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	$r = [DnsBinaryReader]::new($packet)
	return [DnsHeader]::Parse($r)
}
