# Traced with -Option 5, 6 or 7 only: converter, runs once per packet.
function ConvertFrom-DnsWireBuffer
{
	<#
	.SYNOPSIS
		Parses DNS wire format bytes into a DnsPacket object.

	.DESCRIPTION
		Converts a byte array in DNS wire format to a structured DnsPacket object for inspection and manipulation.

	.PARAMETER bytes
		The byte array containing DNS wire format data.
	#>
	param(
		[Parameter(Mandatory)]
		[byte[]]$bytes
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	return [DnsPacket]::Parse($bytes)
}