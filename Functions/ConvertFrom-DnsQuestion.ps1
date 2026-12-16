# Traced with -Option 5, 6 or 7 only: converter, runs once per packet.
function ConvertFrom-DnsQuestion
{
	<#
	.SYNOPSIS
		Parses a DNS question section from wire format bytes.

	.DESCRIPTION
		Extracts and parses a DNS question from a packet at the specified offset.

	.PARAMETER packet
		The DNS packet bytes containing the question.

	.PARAMETER offset
		Reference to the current offset in the packet (updated after parsing).
	#>
	param(
		[byte[]]$packet,
		[ref]$offset
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	$r = [DnsBinaryReader]::new($packet)
	$r.Position = $offset.Value

	$q = [DnsQuestion]::Parse($r)
	$offset.Value = $r.Position

	return $q
}
