function Get-HostIpFamily
{
	<#
		.SYNOPSIS
		Reports which IP address families this host can plausibly use to reach the Internet.

		.DESCRIPTION
		Added in 0.8. A family counts as usable when an operational, non-loopback network interface has a unicast address of that family
		that is not link-local (IPv4 169.254.0.0/16, IPv6 fe80::/10) and, for IPv6, not unique-local (fc00::/7, e.g. a VPN overlay
		address) or site-local, none of which reach the Internet. This is a hint for ordering root servers, not a
		guarantee of a route: callers must still fall back to the other family when the preferred one fails. If detection itself
		fails, both families are reported as usable so nothing is ever excluded on a guess.

		.OUTPUTS
		[pscustomobject] with boolean properties IPv4 and IPv6.
	#>
	[CmdletBinding()]
	[OutputType([pscustomobject])]
	param()

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$has4 = $false
		$has6 = $false
		foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())
		{
			if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up -or $nic.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback)
			{continue}
			foreach ($ua in $nic.GetIPProperties().UnicastAddresses)
			{
				$ip = $ua.Address
				if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and -not $ip.ToString().StartsWith('169.254.') -and -not [System.Net.IPAddress]::IsLoopback($ip))
				{$has4 = $true}
				if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 -and -not $ip.IsIPv6LinkLocal -and -not $ip.IsIPv6SiteLocal -and (($ip.GetAddressBytes()[0] -band 0xFE) -ne 0xFC) -and -not [System.Net.IPAddress]::IsLoopback($ip))
				{$has6 = $true}
			}
		}
		# Nothing detected at all: do not exclude either family.
		if (-not $has4 -and -not $has6)
		{return [pscustomobject]@{ IPv4 = $true; IPv6 = $true }}
		return [pscustomobject]@{ IPv4 = $has4; IPv6 = $has6 }
	}
	catch
	{
		Write-MyCatchAudit -Source 'Get-HostIpFamily: address family detection failed - reporting both families as usable' -ErrorRecord $_
		return [pscustomobject]@{ IPv4 = $true; IPv6 = $true }
	}
}
