function Update-DnssecTrustAnchorFile
{
	<#
    .SYNOPSIS
        Updates DNSSEC trust anchors from IANA's root-anchors.xml.

    .DESCRIPTION
        Fetches the current DNSSEC root trust anchors from IANA's official source
        and updates the module's trust-anchors.json file.

        The root trust anchors are published by IANA at:
        https://data.iana.org/root-anchors/root-anchors.xml

        Root key rollovers are rare (the last one was in 2018), but when they occur,
        this function can be used to update the local trust anchors.

        The download is checked against IANA's detached signature (root-anchors.p7s), and the signing chain must
        end at the ICANN Root CA; if that check fails nothing is saved. Anchors outside their validity window are
        skipped. The old file is replaced only after the new one has been written and read back.

        The file is kept inside the module folder, so that only an administrator can change what the module trusts.
        For an installed module, run this from an elevated window. Installing or updating the module replaces the file
        with the copy shipped in that release. -WhatIf shows what would be written without writing.

        Returns the anchors that were found.

    .PARAMETER OutputPath
        Optional path to write the updated trust anchors JSON file.
        Defaults to the module's Helpers\trust-anchors.json file.

    .PARAMETER Force
        Overwrite the existing trust anchors file without asking for confirmation. -WhatIf is still honoured.

    .PARAMETER SkipSignatureCheck
        Do not verify IANA's signature on the download. The anchors are then trusted on the strength of the HTTPS
        connection alone; use it only on a machine that cannot build the signing certificate's chain.

    .EXAMPLE
        Update-DnssecTrustAnchorFile
        Fetches and verifies the current IANA root trust anchors, then asks before overwriting the module's
        trust-anchors.json.

    .EXAMPLE
        Update-DnssecTrustAnchorFile -Force
        Updates the module's trust-anchors.json with the current IANA root anchors, without the confirmation prompt.
    #>
	[CmdletBinding(SupportsShouldProcess)]
	param(
		[Parameter(DontShow)]
		[string]$OutputPath,

		[switch]$Force,

		# Escape hatch for a machine that cannot build the signing certificate's chain (offline CA store, TLS-inspecting proxy).
		# The anchors are then trusted on the strength of the HTTPS download alone - say so to the user.
		[switch]$SkipSignatureCheck
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$ianaUrl = 'https://data.iana.org/root-anchors/root-anchors.xml'
	$signatureUrl = 'https://data.iana.org/root-anchors/root-anchors.p7s'

	try {
		Write-Verbose "Fetching trust anchors from $ianaUrl"
		$response = Invoke-WebRequest -Uri $ianaUrl -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
		# The exact bytes IANA sent: the signature covers them, so they are verified before they are parsed.
		$xmlBytes = $response.RawContentStream.ToArray()
		[xml]$xml = [System.Text.Encoding]::UTF8.GetString($xmlBytes).TrimStart([char]0xFEFF)
	}
	catch {
		throw "Failed to fetch trust anchors from IANA: $($_.Exception.Message)"
	}

	# 0.8: verify IANA's detached PKCS#7 signature (root-anchors.p7s) over the XML, including the signing certificate's
	# chain. A plain HTTPS download is the only thing between an interceptor and the root of trust for every DNSSEC
	# verdict this module gives.
	if (-not $SkipSignatureCheck) {
		try {
			Add-Type -AssemblyName System.Security
			$sigResponse = Invoke-WebRequest -Uri $signatureUrl -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
			$sigBytes = $sigResponse.RawContentStream.ToArray()
			$contentInfo = New-Object -TypeName System.Security.Cryptography.Pkcs.ContentInfo -ArgumentList (, $xmlBytes)
			$cms = New-Object -TypeName System.Security.Cryptography.Pkcs.SignedCms -ArgumentList $contentInfo, $true
			$cms.Decode($sigBytes)
			# The signature itself must verify over the exact bytes downloaded.
			$cms.CheckSignature($true)

			# The signing certificate (CN=DNSSEC Trust Anchor Verification) is issued by ICANN's own root, which is not in any
			# operating-system store. Its chain (built from the certificates embedded in the signature) must end at the ICANN Root CA
			# whose SHA-256 thumbprint is pinned here (recorded 2026-10-18 from IANA's published signature; compare it with ICANN's
			# published fingerprint if in doubt), and must be fully valid - see Test-DnssecAnchorSignerChain.
			$pinnedIcannRoot = 'AEE89906D7CC60C5E151F3BB923ABF8A1B28DC855D5E2127CB524EAD4AAD603D'
			$signerCert = $cms.SignerInfos[0].Certificate
			$chainCheck = Test-DnssecAnchorSignerChain -SignerCertificate $signerCert -ExtraCertificate @($cms.Certificates) -PinnedRootThumbprint $pinnedIcannRoot
			if (-not $chainCheck.Valid)
			{throw $chainCheck.Reason}
			Write-Verbose ('IANA signature verified (signer: {0}; root: {1})' -f $signerCert.Subject, $chainCheck.RootSubject)
		}
		catch {
			throw "The IANA signature on root-anchors.xml could not be verified, so the downloaded anchors were NOT used: $($_.Exception.Message) (use -SkipSignatureCheck only if you accept trusting the HTTPS download alone)"
		}
	}
	# Parse the XML to extract trust anchors
	$anchors = @()
	foreach ($keyDigest in $xml.TrustAnchor.KeyDigest) {
		# Only include valid (not revoked) anchors
		# GetAttribute, not dot access: validUntil is an XML ATTRIBUTE that is absent on the current anchors, and
		# dot access to a missing attribute throws under Set-StrictMode (0.8 fix - the update never completed).
		# validFrom and validUntil are both read: an anchor that is not valid yet, or has expired, is not used.
		$validFrom = $keyDigest.GetAttribute('validFrom')
		$validUntil = $keyDigest.GetAttribute('validUntil')
		if (-not (Test-DnssecTrustAnchorWindow -ValidFrom $validFrom -ValidUntil $validUntil)) {
			Write-Verbose "Skipping anchor KeyTag $($keyDigest.KeyTag): outside its validity window (validFrom '$validFrom', validUntil '$validUntil')"
			continue
		}

		$anchor = [PSCustomObject]@{
			Zone       = '.'
			KeyTag     = [int]$keyDigest.KeyTag
			Algorithm  = [int]$keyDigest.Algorithm
			DigestType = [int]$keyDigest.DigestType
			DigestHex  = $keyDigest.Digest.Trim().ToUpper()
		}
		# The validity window is saved with the anchor, so the importer keeps honouring it.
		if ($validFrom)
		{$anchor | Add-Member -NotePropertyName 'validFrom' -NotePropertyValue $validFrom}
		if ($validUntil)
		{$anchor | Add-Member -NotePropertyName 'validUntil' -NotePropertyValue $validUntil}
		$anchors += $anchor
	}

	if ($anchors.Count -eq 0) {
		throw "No valid trust anchors found in IANA response"
	}

	Write-Host "Found $($anchors.Count) valid trust anchor(s):" -ForegroundColor Cyan
	foreach ($a in $anchors) {
		Write-Host "  KeyTag: $($a.KeyTag), Algorithm: $($a.Algorithm), DigestType: $($a.DigestType)" -ForegroundColor Green
	}

	# Determine output path
	if (-not $OutputPath) {
		$OutputPath = Join-Path -Path $PSScriptRoot -ChildPath '..\Helpers\trust-anchors.json'
		# Fallback to Functions folder if Helpers doesn't exist
		if (-not (Test-Path (Split-Path $OutputPath -Parent))) {
			$OutputPath = Join-Path -Path $PSScriptRoot -ChildPath 'trust-anchors.json'
		}
	}

	# Write to file if Force or user confirms
	# 0.8: -Force only suppresses the confirmation prompt; it used to short-circuit ShouldProcess, so -Force -WhatIf still overwrote the file.
	if ($Force) { $ConfirmPreference = 'None' }
	if ($PSCmdlet.ShouldProcess($OutputPath, 'Update trust anchors file')) {
		$json = $anchors | ConvertTo-Json -Depth 10
		# Written beside the target and swapped in only when complete and readable, so a failure leaves the old file whole.
		$tempPath = $null
		try
		{
			$target = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($OutputPath)
			$tempPath = '{0}.{1}.tmp' -f $target, [guid]::NewGuid().ToString('N')
			Set-Content -LiteralPath $tempPath -Value $json -Encoding UTF8 -ErrorAction Stop
			$written = @(Get-Content -Raw -LiteralPath $tempPath -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop | ForEach-Object { $_ })
			if ($written.Count -ne $anchors.Count -or @($written | Where-Object { -not $_.DigestHex }).Count -gt 0)
			{throw 'the file written does not hold the downloaded anchors'}
			if ([System.IO.File]::Exists($target))
			{[System.IO.File]::Replace($tempPath, $target, [System.Management.Automation.Language.NullString]::Value)}
			else
			{[System.IO.File]::Move($tempPath, $target)}
		}
		catch
		{
			Write-MyCatchAudit -Source "Update-DnssecTrustAnchorFile: could not write '$OutputPath'" -ErrorRecord $_
			throw "The trust anchors were NOT saved to '$OutputPath': $($_.Exception.Message) An installed module's folder can only be written from an elevated window."
		}
		finally
		{
			if ($tempPath -and [System.IO.File]::Exists($tempPath))
			{
				try
				{[System.IO.File]::Delete($tempPath)}
				catch
				{Write-MyCatchAudit -Source "Update-DnssecTrustAnchorFile: could not remove the temporary file '$tempPath'" -ErrorRecord $_}
			}
		}
		Write-Host "Trust anchors written to: $OutputPath" -ForegroundColor Yellow

		# Reload the trust anchors into memory
		Import-DnssecTrustAnchorFile -Path $OutputPath
		Write-Host "Trust anchors reloaded into memory" -ForegroundColor Yellow
	}

	return $anchors
}
