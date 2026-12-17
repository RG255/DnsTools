function Test-DnssecDelegationType
{
	<#
		.SYNOPSIS
		Tests whether an NSEC or NSEC3 type bitmap marks a zone cut or a DNAME.

		.DESCRIPTION
		A record with NS and no SOA is the parent's view of a delegation, and a DNAME redirects everything below its
		owner. Neither says anything about names below it, so it cannot be a closest encloser or deny them
		(RFC 5155 section 8.3, RFC 6840 section 4.1).

		.PARAMETER Types
		The record types listed in the bitmap.

		.OUTPUTS
		[bool]
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory)]
		[AllowNull()]
		[AllowEmptyCollection()]
		[int[]]$Types
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	return ($Types -contains 39 -or ($Types -contains 2 -and $Types -notcontains 6))
}