function Add-DnssecTrustAnchor
{
	<#
	.SYNOPSIS
		Adds a DNSSEC trust anchor for a zone.

	.DESCRIPTION
		Registers a DNSSEC trust anchor (DS record) for a specified zone to establish the chain of trust.

	.PARAMETER Zone
		The DNS zone name for the trust anchor.

	.PARAMETER keyTag
		The key tag of the DNSKEY record.

	.PARAMETER Algorithm
		The cryptographic algorithm number.

	.PARAMETER DigestType
		The digest algorithm type.

	.PARAMETER DigestHex
		The hexadecimal digest value.

	.EXAMPLE
		Add-DnssecTrustAnchor -Zone . -keyTag 20326 -Algorithm 8 -DigestType 2 -DigestHex E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D
		Adds an anchor for this session only; nothing is written to the trust anchor file. The values are IANA's root
		key 20326, which the shipped file already holds, so here nothing changes.
	#>
	param(
		[string]$Zone,
		[uint16]$keyTag,
		[byte]$Algorithm,
		[byte]$DigestType,
		[string]$DigestHex
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$trustAnchorsVar = Get-Variable -Name TrustAnchors -Scope Script -ErrorAction SilentlyContinue
	if (-not $trustAnchorsVar)
	{$script:TrustAnchors = @{}}

	# Append to the zone's anchor list (a zone can have several). An identical anchor is not added twice.
	$zoneKey = $Zone.Trim().ToLower()
	if ($zoneKey -eq '')
	{$zoneKey = '.'}

	$existing = @()
	if ($script:TrustAnchors.ContainsKey($zoneKey))
	{$existing = @($script:TrustAnchors[$zoneKey])}

	$duplicate = @($existing | Where-Object -FilterScript {
			$_.KeyTag -eq $keyTag -and $_.Algorithm -eq $Algorithm -and $_.DigestType -eq $DigestType -and $_.DigestHex -eq $DigestHex.ToLower()
		})
	if ($duplicate.Count -eq 0)
	{
		$script:TrustAnchors[$zoneKey] = @($existing) + @([pscustomobject]@{
				KeyTag     = $keyTag
				Algorithm  = $Algorithm
				DigestType = $DigestType
				DigestHex  = $DigestHex.ToLower()
			})
	}
}
