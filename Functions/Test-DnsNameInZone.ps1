function Test-DnsNameInZone
{
	<#
		.SYNOPSIS
		Tests whether a name is a zone's apex or lies below it.

		.PARAMETER Name
		The name, with or without a trailing dot.

		.PARAMETER Zone
		The zone ('' is the root, which contains every name).

		.OUTPUTS
		[bool]
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Name,

		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Zone
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	if ($Name.TrimEnd('.') -eq $Zone.TrimEnd('.'))
	{return $true}
	return (Test-DnsNameBelow -Name $Name -Ancestor $Zone)
}
