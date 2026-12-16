# Traced with -Option 5, 6 or 7 only: formatter, runs once per record.
function Format-DnssecAlgorithmName
{
	<#
	.SYNOPSIS
		Formats a DNSSEC algorithm as "Name(Code)".

	.DESCRIPTION
		Accepts a DNSSEC algorithm code and returns a formatted string showing both
		the algorithm name and numerical code, e.g., "RSASHA256(8)", "ECDSAP256SHA256(13)".

	.PARAMETER Algorithm
		The DNSSEC algorithm code.

	.EXAMPLE
		Format-DnssecAlgorithmName -Algorithm 8
		Returns: RSASHA256(8)

	.EXAMPLE
		Format-DnssecAlgorithmName -Algorithm 13
		Returns: ECDSAP256SHA256(13)
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param(
		[Parameter(Mandatory)]
		[int]$Algorithm
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	$algorithmName = ConvertFrom-DnssecAlgorithmCode -Algorithm $Algorithm
	return "$algorithmName($Algorithm)"
}
