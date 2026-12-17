function Get-DnsRecordClass
{
	<#
		.SYNOPSIS
		Returns a resource record's class as a number; a record object without a Class property counts as IN.

		.PARAMETER Record
		The record to read.

		.OUTPUTS
		[int]
	#>
	[CmdletBinding()]
	[OutputType([int])]
	param(
		[Parameter(Mandatory)]
		[psobject]$Record
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	$property = $Record.PSObject.Properties['Class']
	if ($null -eq $property)
	{return 1}
	return [int]$property.Value
}
