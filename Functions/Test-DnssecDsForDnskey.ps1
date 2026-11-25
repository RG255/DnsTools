function Test-DnssecDsForDnskey
{
	<#
	.SYNOPSIS
		Validates that DS records match DNSKEY records.

	.DESCRIPTION
		Verifies that delegation signer (DS) records correctly reference DNSKEY records in a child zone.

	.PARAMETER DsRrset
		The DS RRset from the parent zone.

	.PARAMETER DnskeyRrset
		The DNSKEY RRset from the child zone.

	.PARAMETER ChildZoneName
		The name of the child zone.
	#>
	param(
		[psobject[]]$DsRrset,
		[psobject[]]$DnskeyRrset,
		[string]$ChildZoneName
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$results = @()

	foreach ($dsObj in $DsRrset)
	{
		# Same rules as the trust walk (Get-DnssecDsMatchedKey): a matching key tag and algorithm, a zone key with
		# protocol 3 that is not revoked, and a digest of a supported type. An unsupported digest type (0, SHA-1, unknown)
		# is simply "no match" for that DS record; it never throws and never stops the other DS records matching.
		$matchedKeys = @(Get-DnssecDsMatchedKey -DsRecords @($dsObj) -DnskeyRecords @($DnskeyRrset) -Zone $ChildZoneName)

		$results += [pscustomobject]@{
			DsRecord = $dsObj.RDataObject
			Valid    = ($matchedKeys.Count -gt 0)
		}
	}

	return $results
}