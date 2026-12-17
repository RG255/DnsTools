# Traced with -Option 5, 6 or 7 only: converter, runs once per packet.
function ConvertFrom-DnsPacket
{
	<#
	.SYNOPSIS
		Parses a complete DNS packet from wire format bytes.

	.DESCRIPTION
		Converts a DNS packet in wire format to a structured DnsPacket object.

	.PARAMETER packet
		The DNS packet bytes to parse.

	.EXAMPLE
		$reply = Invoke-DnsUdpQuery -server 1.1.1.1 -query (New-DnsQueryPacket -name example.com)
		$packet = ConvertFrom-DnsPacket -packet $reply
		$packet.Answers
		Turns the bytes of a reply into a packet object with its header and record sections.
	#>
	param(
		[Parameter(Mandatory)]
		[byte[]]$packet
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	return [DnsPacket]::Parse($packet)
}
