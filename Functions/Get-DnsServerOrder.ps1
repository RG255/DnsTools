function Get-DnsServerOrder
{
	<#
		.SYNOPSIS
		Orders candidate server addresses so those this host can reach are tried first.

		.DESCRIPTION
		Addresses of an address family the host can use (see Get-HostIpFamily) come first, the others after them, each group
		in its original order. Nothing is removed: the other family is still tried when every preferred server fails. A value
		that is not an IP address counts as usable.

		.PARAMETER Server
		Candidate server addresses.

		.OUTPUTS
		[string[]]
	#>
	[CmdletBinding()]
	[OutputType([string[]])]
	param(
		[AllowEmptyCollection()]
		[AllowNull()]
		[string[]]$Server
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if (@($Server).Count -lt 2)
	{return [string[]]@($Server | Where-Object -FilterScript { $_ })}

	try
	{
		$family = Get-HostIpFamily
		$preferred = New-Object -TypeName System.Collections.Generic.List[string]
		$other = New-Object -TypeName System.Collections.Generic.List[string]
		foreach ($address in $Server)
		{
			$ip = $null
			$usable = $true
			if ([System.Net.IPAddress]::TryParse($address, [ref]$ip))
			{
				if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6)
				{$usable = [bool]$family.IPv6}
				else
				{$usable = [bool]$family.IPv4}
			}
			if ($usable)
			{$preferred.Add($address)}
			else
			{$other.Add($address)}
		}
		return [string[]]@(@($preferred) + @($other))
	}
	catch
	{
		Write-MyCatchAudit -Source 'Get-DnsServerOrder: ordering the servers failed - using them in the order given' -ErrorRecord $_
		return [string[]]@($Server)
	}
}
