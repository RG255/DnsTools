function Initialize-DnssecTrustAnchorFile
{
	<#
	.SYNOPSIS
		Initializes DNSSEC trust anchors from the default trust anchor file.

	.DESCRIPTION
		Loads the default DNSSEC trust anchors from the module's trust-anchors.json file and merges them with any anchors already held (for example from Add-DnssecTrustAnchor): neither side replaces the other. Validation calls this every time the root keys are anchored, so the shipped anchors are always part of the trust set; there is no 'only my file' mode.
	#>

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$trustAnchorPath = Join-Path -Path $PSScriptRoot -ChildPath '..\Helpers\trust-anchors.json'
	# Anchors held before the import are put back afterwards (Import replaces the lists of the zones the file names).
	$held = @(Get-DnssecTrustAnchorStore)
	Import-DnssecTrustAnchorFile -Path $trustAnchorPath
	foreach ($anchor in $held)
	{Add-DnssecTrustAnchor -Zone $anchor.Zone -keyTag ([uint16]$anchor.KeyTag) -Algorithm ([byte]$anchor.Algorithm) -DigestType ([byte]$anchor.DigestType) -DigestHex ([string]$anchor.DigestHex)}
}
