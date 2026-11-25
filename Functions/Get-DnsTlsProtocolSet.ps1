function Get-DnsTlsProtocolSet
{
	<#
		.SYNOPSIS
		Returns the TLS protocol versions the DoT and DoH clients may negotiate.

		.DESCRIPTION
		TLS 1.2, plus TLS 1.3 on platforms whose SslProtocols enumeration has it (PowerShell 7; Windows PowerShell 5.1 on
		.NET Framework does not). SSL 3.0, TLS 1.0 and TLS 1.1 are never included, and neither is the 'system default'
		value, so the result does not depend on machine-wide settings that may still allow the old versions.

		.OUTPUTS
		[System.Security.Authentication.SslProtocols]
	#>
	[CmdletBinding()]
	[OutputType([System.Security.Authentication.SslProtocols])]
	param()

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$type = [System.Security.Authentication.SslProtocols]
	$names = 'Tls12'
	if ([System.Enum]::GetNames($type) -contains 'Tls13')
	{$names = 'Tls12, Tls13'}
	return [System.Enum]::Parse($type, $names)
}
