function Select-DnssecRootServer
{
	<#
		.SYNOPSIS
		Orders root server addresses for the root DNSKEY fetch: random servers of the usable address family first.

		.DESCRIPTION
		Added in 0.8. Returns up to Count random addresses of the families this host can use (Get-HostIpFamily), followed by up to Count
		more (the other family first) as a fallback, so a wrong guess about connectivity costs only a few fast failures
		and never turns into a false result. Trust is unaffected: whichever server answers, the root DNSKEY RRset is still checked
		against the trust anchors.

		.PARAMETER RootServers
		Root server addresses (IPv4 and/or IPv6 text).

		.PARAMETER Count
		How many addresses to take from each group. Default 6.

		.OUTPUTS
		[string[]]
	#>
	[OutputType([object[]])]
	[CmdletBinding()]
	[OutputType([string[]])]
	param(
		[string[]]$RootServers,

		[int]$Count = 6
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$family = Get-HostIpFamily
	$preferred = New-Object -TypeName System.Collections.Generic.List[string]
	$other = New-Object -TypeName System.Collections.Generic.List[string]
	foreach ($server in @($RootServers | Sort-Object -Property { Get-Random }))
	{
		$ip = $null
		$usable = $true
		if ([System.Net.IPAddress]::TryParse($server, [ref]$ip))
		{
			if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6)
			{$usable = [bool]$family.IPv6}
			else
			{$usable = [bool]$family.IPv4}
		}
		if ($usable)
		{$preferred.Add($server)}
		else
		{$other.Add($server)}
	}

	# Second group: the other family first, then any unused preferred servers, so a wrong detection still reaches both families.
	$first = @($preferred | Select-Object -First $Count)
	$rest = @($other) + @($preferred | Select-Object -Skip $Count)
	return @($first + @($rest | Select-Object -First $Count))
}
