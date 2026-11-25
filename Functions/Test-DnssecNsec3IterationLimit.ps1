function Test-DnssecNsec3IterationLimit
{
	<#
		.SYNOPSIS
		Returns $true when an NSEC3 iteration count is small enough to hash.

		.DESCRIPTION
		The one shared ceiling for every NSEC3 path (delegation absence, negative responses, wildcard proof, the hash
		function itself and the standalone NXDOMAIN / NODATA proofs). Each iteration is one more SHA-1 round per hashed
		name, so an attacker-chosen count would otherwise be an unbounded amount of work. The limit is the
		DnssecMaxNsec3Iterations module setting (default 2500, RFC 9276 guidance). A negative count is never valid.

		.PARAMETER Iterations
		The NSEC3 iteration count from the NSEC3 / NSEC3PARAM record.

		.OUTPUTS
		[bool]
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory)]
		[long]$Iterations
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	return ($Iterations -ge 0 -and $Iterations -le [long]$script:DnssecMaxNsec3Iterations)
}
