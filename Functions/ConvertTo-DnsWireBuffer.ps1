# Traced with -Option 5, 6 or 7 only: converter, runs once per packet.
function ConvertTo-DnsWireBuffer
{
	<#
	.SYNOPSIS
		Converts a DnsPacket object to DNS wire format bytes.

	.DESCRIPTION
		Serializes a DnsPacket object into a byte array in DNS wire format for transmission over the network.

	.PARAMETER packet
		The DnsPacket object to convert.
	#>
	param(
		[Parameter(Mandatory)]
		[DnsPacket]$packet
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	return $packet.ToArray()
}
