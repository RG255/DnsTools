function Test-DnssecTimeWindow
{
	<#
	.SYNOPSIS
		Checks if an RRSIG is within its validity time window.

	.DESCRIPTION
		Verifies that the current time falls between the RRSIG's inception and expiration timestamps, with a tolerance
		for clock differences at both ends: the DnssecClockSkewSeconds module setting (default 30 seconds). A signature
		that starts up to 30 seconds in the future, or expired up to 30 seconds ago, is accepted; anything further out is
		not. The comparison is inclusive at exactly the tolerance.

	.PARAMETER Rrsig
		The RRSIG record to check.

	.PARAMETER Now
		Current time as Unix seconds. Tests only; the default is the real time.
	#>
	param(
		[DnsRrsigRecord]$Rrsig,

		[Parameter(DontShow)]
		[long]$Now = 0
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if ($Now -eq 0)
	{$Now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()}

	$skew = [long][Math]::Max(0, [int]$script:DnssecClockSkewSeconds)

	if ($Now -lt ([long]$Rrsig.Inception - $skew))
	{return $false}

	if ($Now -gt ([long]$Rrsig.Expiration + $skew))
	{return $false}

	return $true
}
