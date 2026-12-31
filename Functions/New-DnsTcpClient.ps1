function New-DnsTcpClient
{
	<#
		.SYNOPSIS
		Creates a TcpClient of the right address family for a DNS server, and the address to connect to.

		.DESCRIPTION
		Windows PowerShell 5.1 creates an IPv4-only socket by default, so a connection to an IPv6 address fails with
		"incompatible address"; PowerShell 7 creates a dual-mode IPv6 socket. For an IP address the family of that address is
		used. For a host name PowerShell 7 keeps its default; Windows PowerShell 5.1 resolves the name and uses an IPv6
		socket only when the name has no IPv4 address.

		.PARAMETER Server
		An IP address or a host name.

		.OUTPUTS
		[pscustomobject] with Client (the TcpClient) and Address (the string or IPAddress to pass to BeginConnect).
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification ='Only creates an unconnected in-memory socket object; nothing is changed on the system.')]
	[CmdletBinding()]
	[OutputType([pscustomobject])]
	param(
		[Parameter(Mandatory)]
		[string]$Server
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$ip = $null
	if ([System.Net.IPAddress]::TryParse($Server, [ref]$ip))
	{
		return [pscustomobject]@{
			Client  = New-Object -TypeName System.Net.Sockets.TcpClient -ArgumentList $ip.AddressFamily
			Address = $ip
		}
	}

	$address = $Server
	$family = $null
	if ($PSVersionTable.PSVersion.Major -lt 7)
	{
		try
		{
			$resolved = @([System.Net.Dns]::GetHostAddresses($Server))
			$v4 = @($resolved | Where-Object -FilterScript { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
			$v6 = @($resolved | Where-Object -FilterScript { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 })
			if ($v4.Count -eq 0 -and $v6.Count -gt 0)
			{
				$address = $v6[0]
				$family = [System.Net.Sockets.AddressFamily]::InterNetworkV6
			}
		}
		catch
		{
			# Not resolvable here: the connect reports the real error with the name.
			Write-MyCatchAudit -Source "New-DnsTcpClient: could not resolve '$Server' ahead of the connect - the connect reports the real error" -ErrorRecord $_
			Write-Verbose -Message "New-DnsTcpClient: could not resolve '$Server' ahead of the connect: $($_.Exception.Message)"
		}
	}

	$client = $null
	if ($null -ne $family)
	{$client = New-Object -TypeName System.Net.Sockets.TcpClient -ArgumentList $family}
	else
	{$client = New-Object -TypeName System.Net.Sockets.TcpClient}
	return [pscustomobject]@{ Client = $client; Address = $address }
}
