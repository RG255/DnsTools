function Test-DnssecRrsigLabel
{
	<#
		.SYNOPSIS
		Tests that an RRSIG's Labels field does not exceed the owner name's label count (RFC 4035 section 5.3.1).

		.PARAMETER Owner
		The owner name of the signed RRset. A leading '*' label is not counted (RFC 4034 section 3.1.3).

		.PARAMETER Labels
		The RRSIG Labels field.

		.OUTPUTS
		[bool]
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Owner,

		[Parameter(Mandatory)]
		[int]$Labels
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	$ownerLabels = @([DnsBinaryWriter]::SplitName($Owner.TrimEnd('.')) | Where-Object -FilterScript { $_ -ne '' })
	$count = $ownerLabels.Count
	if ($count -gt 0 -and $ownerLabels[0] -eq '*')
	{$count--}
	return ($Labels -le $count)
}