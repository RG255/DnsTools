function Test-DnssecTrustAnchorWindow
{
	<#
		.SYNOPSIS
		Returns $true when a trust anchor's validity window includes the current time.

		.DESCRIPTION
		A trust anchor (IANA root-anchors.xml KeyDigest) can carry validFrom and validUntil attributes. An anchor whose
		validFrom is still in the future is not valid yet and must not be used; one whose validUntil has passed is expired.
		validFrom is allowed the DnssecClockSkewSeconds tolerance (default 30 seconds) so a slightly fast clock on the
		publisher side does not reject a brand new anchor; validUntil has no tolerance, so an expired anchor never lives
		longer. A missing (empty) bound is open. A value that is present but cannot be read as a date returns $false (the
		anchor is not used).

		.PARAMETER ValidFrom
		The validFrom attribute (ISO 8601 text or a date), or $null / empty.

		.PARAMETER ValidUntil
		The validUntil attribute (ISO 8601 text or a date), or $null / empty.

		.PARAMETER Now
		The time to test against. Tests only; the default is the current time.

		.OUTPUTS
		[bool]
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[AllowNull()]
		[AllowEmptyString()]
		$ValidFrom = $null,

		[AllowNull()]
		[AllowEmptyString()]
		$ValidUntil = $null,

		[Parameter(DontShow)]
		[DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$skew = [Math]::Max(0, [int]$script:DnssecClockSkewSeconds)
	$culture = [System.Globalization.CultureInfo]::InvariantCulture
	$style = [System.Globalization.DateTimeStyles]::AssumeUniversal

	if ($null -ne $ValidFrom -and "$ValidFrom".Trim() -ne '')
	{
		$from = [DateTimeOffset]::MinValue
		if ($ValidFrom -is [DateTimeOffset])
		{$from = $ValidFrom}
		elseif ($ValidFrom -is [datetime])
		{$from = [DateTimeOffset]::new(([datetime]$ValidFrom).ToUniversalTime())}
		elseif (-not [DateTimeOffset]::TryParse("$ValidFrom".Trim(), $culture, $style, [ref]$from))
		{return $false}
		if ($Now.AddSeconds($skew) -lt $from)
		{return $false}
	}

	if ($null -ne $ValidUntil -and "$ValidUntil".Trim() -ne '')
	{
		$until = [DateTimeOffset]::MinValue
		if ($ValidUntil -is [DateTimeOffset])
		{$until = $ValidUntil}
		elseif ($ValidUntil -is [datetime])
		{$until = [DateTimeOffset]::new(([datetime]$ValidUntil).ToUniversalTime())}
		elseif (-not [DateTimeOffset]::TryParse("$ValidUntil".Trim(), $culture, $style, [ref]$until))
		{return $false}
		if ($Now -gt $until)
		{return $false}
	}

	return $true
}
