# Traced with -Option 5, 6 or 7 only: converter, runs once per record.
function Get-RecordTypeAAAA
{
	<#
	.SYNOPSIS
		Parses DNS AAAA record RDATA.

	.DESCRIPTION
		Internal helper function to parse AAAA record RDATA from wire format bytes.

	.PARAMETER rdata
		The RDATA bytes to parse.

	.PARAMETER packet
		The full DNS packet (unused, for signature compatibility).

	.PARAMETER offset
		The offset in the packet (unused, for signature compatibility).
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'packet and offset are part of the shared record-parser signature; this type needs only rdata.')]
	param(
		[byte[]]$rdata,
		$packet,
		[int]$offset
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	return [DnsAaaaRecord]::Parse($rdata)
}
