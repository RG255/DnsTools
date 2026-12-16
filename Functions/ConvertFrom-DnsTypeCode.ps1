# Traced with -Option 5, 6 or 7 only: converter, runs once per record.
function ConvertFrom-DnsTypeCode
{
	<#
	.SYNOPSIS
		Converts a DNS record type code to its name.

	.DESCRIPTION
		Accepts a numerical DNS record type code and returns the corresponding type name.
		If the code is not in the known types map, returns "TYPE{code}".

	.PARAMETER Type
		The DNS record type code.

	.EXAMPLE
		ConvertFrom-DnsTypeCode -Type 1
		Returns: A

	.EXAMPLE
		ConvertFrom-DnsTypeCode -Type 999
		Returns: TYPE999
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param(
		[Parameter(Mandatory)]
		[int]$Type
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	# Check if it's in the reverse map
	if ($script:QtypeMap.ContainsKey($Type)) {
		return $script:QtypeMap[$Type]
	}

	# Return generic TYPE format for unknown types
	return "TYPE$Type"
}
