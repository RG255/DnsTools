function Get-DnssecTrustedKey
{
	<#
		.SYNOPSIS
		Returns a zone's DNSKEY records only if they chain, signature by signature, to a configured trust anchor.

		.DESCRIPTION
		Added in 0.8. The chain walk every DNSSEC verdict in this module now rests on:

		Root: the root DNSKEY RRset must contain a key that matches a configured root trust anchor, and the
		RRset must be validly signed by such a key.

		Any other zone: the parent's keys must be trusted first (recursively); the zone's DS RRset must be
		validly signed by the parent's keys; the DNSKEY RRset must contain a key that the DS authenticates,
		and must be validly signed by such a DS-matched key.

		Status values:
		  Secure         the keys are authenticated; Dnskeys holds the zone's full DNSKEY RRset.
		  Bogus          a step positively failed (bad signature, DS mismatch, no anchor match).
		  Indeterminate  the chain could not be completed (no anchor configured, a lookup failed, or the DS
		                 could not be fetched). An authoritative "no DS" answer is currently reported by the
		                 iterative resolver as a failure, so an unsigned child also lands here rather than
		                 as a proven insecure delegation.

		A result is never Secure unless every link verified; there is no fall-back that trusts unauthenticated
		keys.

		.PARAMETER Zone
		The zone to authenticate ('.' for the root, 'example.com' or 'example.com.' otherwise).

		.PARAMETER RootServers
		Root server addresses used for the iterative lookups.

		.PARAMETER Cache
		Hashtable reused across calls so each zone is walked once per validation.

		.OUTPUTS
		[PSCustomObject] with Status, Reason, Dnskeys (DnsResourceRecord[]) and DsRecords (DnsResourceRecord[]).
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Zone,

		[string[]]$RootServers = (Get-DnsRootServerAddress),

		[hashtable]$Cache = @{}
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$bare = $Zone.Trim().TrimEnd('.').ToLower()
		$cacheKey = '.'
		if ($bare -ne '')
		{$cacheKey = $bare + '.'}

		if ($Cache.ContainsKey($cacheKey))
		{return $Cache[$cacheKey]}

		# Each zone is resolved by a flat helper that returns directly; the result is cached here once.
		$result = $null
		if ($bare -eq '')
		{$result = Get-DnssecRootTrust -RootServers $RootServers -Cache $Cache}
		if ($bare -ne '')
		{$result = Get-DnssecChildTrust -Bare $bare -CacheKey $cacheKey -RootServers $RootServers -Cache $Cache}

		$Cache[$cacheKey] = $result
		If (2 -band ($env:MyFunctionTraceEnabled -as [Int]))
		{Write-MyFunctionTrace -Detail ('Trust:[{0}] Status:[{1}] Reason:[{2}]' -f $cacheKey, $result.Status, $result.Reason)}
		return $result
	}
	catch
	{
		Write-MyCatchAudit -Source "Get-DnssecTrustedKey: unexpected error authenticating zone '$Zone'" -ErrorRecord $_
		return New-DnssecTrustResult -Status 'Indeterminate' -Reason "Unexpected error authenticating '$Zone': $($_.Exception.Message)" -Keys @() -Ds @()
	}
}

function Get-DnssecRootTrust
{
	# Root: anchor the DNSKEY RRset. Internal to Get-DnssecTrustedKey (flat early returns, no else chains).
	[CmdletBinding()]
	param(
		[string[]]$RootServers,
		[hashtable]$Cache = @{}
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		# The shipped anchor file is always loaded and merged with anchors added by the caller.
		try
		{Initialize-DnssecTrustAnchorFile}
		catch
		{Write-MyCatchAudit -Source 'Get-DnssecRootTrust: loading the default trust anchor file failed - reported below as no anchor configured' -ErrorRecord $_}
		$anchors = @(Get-RootTrustAnchor)
		if ($anchors.Count -eq 0)
		{return New-DnssecTrustResult -Status 'Indeterminate' -Reason 'No root trust anchor is configured' -Keys @() -Ds @()}

		$resp = $null
		foreach ($server in @(Select-DnssecRootServer -RootServers $RootServers))
		{
			try
			{
				$bytes = Invoke-DnsUdpQuery -server $server -query (New-DnsQueryPacket -name '' -type 48 -DoBit -NoRecursion)
				$candidate = ConvertFrom-DnsPacket -packet $bytes
				if (@($candidate.Answers | Where-Object -FilterScript { $_.Type -eq 48 }).Count -gt 0)
				{
					$resp = $candidate
					break
				}
			}
			catch
			{Write-MyCatchAudit -Source 'Get-DnssecRootTrust: one root server failed to return the root DNSKEY RRset - trying the next is correct' -ErrorRecord $_}
		}
		if ($null -eq $resp)
		{return New-DnssecTrustResult -Status 'Indeterminate' -Reason 'Could not retrieve the root DNSKEY RRset from any root server' -Keys @() -Ds @()}

		# Only DNSKEYs owned by the root itself (the child walk filters by owner for the same reason: one RRset, one owner).
		$keys = @($resp.Answers | Where-Object -FilterScript { $_.Type -eq 48 -and $_.Name.TrimEnd('.') -eq '' })
		$sigs = @($resp.Answers | Where-Object -FilterScript { $_.Type -eq 46 })
		$anchored = @($keys | Where-Object -FilterScript { Test-DnssecAnchoredDnskey -Zone '.' -Dnskey $_.RDataObject })
		if ($anchored.Count -eq 0)
		{return New-DnssecTrustResult -Status 'Bogus' -Reason 'No root DNSKEY matches a configured trust anchor' -Keys @() -Ds @()}

		$sigCheck = Test-DnssecRrsetSignature -Rrset $keys -Rrsigs $sigs -KeyRecords $anchored -ZoneName '' -Budget $Cache['#budget']
		# A root signature made with an algorithm we cannot verify means we can say nothing about the root (the root cannot be
		# "unsigned"), so that is Indeterminate rather than Bogus.
		if (-not $sigCheck.Valid -and $sigCheck.Unsupported)
		{return New-DnssecTrustResult -Status 'Indeterminate' -Reason "The root DNSKEY RRset is signed with an algorithm this module cannot verify: $($sigCheck.Reason)" -Keys @() -Ds @()}
		if (-not $sigCheck.Valid)
		{return New-DnssecTrustResult -Status 'Bogus' -Reason "Root DNSKEY RRset is not validly signed by an anchored key: $($sigCheck.Reason)" -Keys @() -Ds @()}

		return New-DnssecTrustResult -Status 'Secure' -Reason 'Root DNSKEY RRset anchored and signed' -Keys $keys -Ds @()
	}
	catch
	{
		Write-MyCatchAudit -Source 'Get-DnssecRootTrust: unexpected error anchoring the root' -ErrorRecord $_
		return New-DnssecTrustResult -Status 'Indeterminate' -Reason "Unexpected error anchoring the root: $($_.Exception.Message)" -Keys @() -Ds @()
	}
}

function Get-DnssecChildTrust
{
	# Non-root: parent first, then DS (signed by the parent), then DNSKEY (signed by a DS-matched key).
	# Internal to Get-DnssecTrustedKey (flat early returns, no else chains).
	[CmdletBinding()]
	param(
		[string]$Bare,
		[string]$CacheKey,
		[string[]]$RootServers,
		[hashtable]$Cache
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$labels = [DnsBinaryWriter]::SplitName($Bare)
		# The parent is the ENCLOSING ZONE, found by walking up to the first name that owns an SOA - not simply the name with one label
		# removed (that is wrong where an intermediate label is not a zone cut, and its DS lookup would return NODATA).
		$parent = '.'
		for ($i = 1; $i -lt $labels.Count; $i++)
		{
			$enclosing = ($labels[$i..($labels.Count - 1)] -join '.')
			$lookupFailed = $false
			if (Test-DnsZoneApex -Name $enclosing -RootServers $RootServers -Cache $Cache -LookupFailed ([ref]$lookupFailed))
			{
				$parent = $enclosing + '.'
				break
			}
			# A zone further up must not stand in for a parent that could not be looked up.
			if ($lookupFailed)
			{return New-DnssecTrustResult -Status 'Indeterminate' -Reason "It could not be established whether '$enclosing' is a zone (SOA lookup failed), so the parent of '$CacheKey' is not known" -Keys @() -Ds @()}
		}

		$parentTrust = Get-DnssecTrustedKey -Zone $parent -RootServers $RootServers -Cache $Cache
		if ($parentTrust.Status -ne 'Secure')
		{return New-DnssecTrustResult -Status $parentTrust.Status -Reason "Parent zone '$parent' is not authenticated: $($parentTrust.Reason)" -Keys @() -Ds @()}

		$dsResult = Resolve-DnsIterative -Name $Bare -Type 43 -RootServers $RootServers -FromReply -Raw
		if ($dsResult.Status -ne 'Final')
		{return New-DnssecTrustResult -Status 'Indeterminate' -Reason "DS lookup for '$CacheKey' did not return an answer (no DS published, or lookup failed): $($dsResult.Reason)" -Keys @() -Ds @()}

		$dsRecords = @($dsResult.Response.Answers | Where-Object -FilterScript { $_.Type -eq 43 -and $_.Name.TrimEnd('.').ToLower() -eq $Bare })
		$dsSigs = @($dsResult.Response.Answers | Where-Object -FilterScript { $_.Type -eq 46 })
		if ($dsRecords.Count -eq 0)
		{
			# No DS: an unsigned delegation - but only if the parent PROVES it. An unproven "no DS" could be a
			# stripped DS, so it is Indeterminate, never Insecure.
			$absence = Test-DnssecDsAbsence -Zone $Bare -ParentZone $parent -ParentKeys $parentTrust.Dnskeys -Response $dsResult.Response -Budget $Cache['#budget']
			if ($absence.Proven)
			{return New-DnssecTrustResult -Status 'Insecure' -Reason "'$CacheKey' is an insecure delegation: $($absence.Reason)" -Keys @() -Ds @()}
			return New-DnssecTrustResult -Status 'Indeterminate' -Reason "No DS records published for '$CacheKey' and the absence is not proven: $($absence.Reason)" -Keys @() -Ds @()
		}

		$dsSigCheck = Test-DnssecRrsetSignature -Rrset $dsRecords -Rrsigs $dsSigs -KeyRecords $parentTrust.Dnskeys -ZoneName $parent -Budget $Cache['#budget']
		# RFC 4035 5.2: a parent signature we cannot verify makes the delegation unsigned for us (Insecure), not an attack.
		if (-not $dsSigCheck.Valid -and $dsSigCheck.Unsupported)
		{return New-DnssecTrustResult -Status 'Insecure' -Reason "The DS RRset for '$CacheKey' is signed with an algorithm this module cannot verify; treated as unsigned (RFC 4035 section 5.2): $($dsSigCheck.Reason)" -Keys @() -Ds $dsRecords}
		if (-not $dsSigCheck.Valid)
		{return New-DnssecTrustResult -Status 'Bogus' -Reason "DS RRset for '$CacheKey' is not validly signed by parent '$parent': $($dsSigCheck.Reason)" -Keys @() -Ds $dsRecords}

		# RFC 4035 5.2 / RFC 6840 5.2: if every DS uses an algorithm or digest type we cannot handle, the delegation is treated as
		# unsigned (Insecure), not bogus - we simply cannot say anything more.
		$usableDs = @($dsRecords | Where-Object -FilterScript {
				$d = $_.RDataObject
				$d -is [DnsDsRecord] -and $d.DigestType -ne 0 -and (Test-DnssecAlgorithmSupported -Algorithm ([int]$d.Algorithm)) -and (Test-DnssecAlgorithmSupported -DigestType ([int]$d.DigestType))
			})
		if ($usableDs.Count -eq 0)
		{return New-DnssecTrustResult -Status 'Insecure' -Reason "All DS records for '$CacheKey' use an unsupported algorithm or digest type (RSA/SHA-1 and DS digest type 1 are not accepted); treated as an unsigned delegation (RFC 4035 section 5.2)" -Keys @() -Ds $dsRecords}

		$keyResult = Resolve-DnsIterative -Name $Bare -Type 48 -RootServers $RootServers -FromReply -Raw
		if ($keyResult.Status -ne 'Final')
		{return New-DnssecTrustResult -Status 'Indeterminate' -Reason "DNSKEY lookup for '$CacheKey' failed: $($keyResult.Reason)" -Keys @() -Ds $dsRecords}

		$keys = @($keyResult.Response.Answers | Where-Object -FilterScript { $_.Type -eq 48 -and $_.Name.TrimEnd('.').ToLower() -eq $Bare })
		$keySigs = @($keyResult.Response.Answers | Where-Object -FilterScript { $_.Type -eq 46 })
		# Only the usable DS records count: a key matched through a DS we cannot handle must not stand in for a stripped one.
		$dsMatched = @(Get-DnssecDsMatchedKey -DsRecords $usableDs -DnskeyRecords $keys -Zone $Bare)
		if ($dsMatched.Count -eq 0)
		{return New-DnssecTrustResult -Status 'Bogus' -Reason "No DNSKEY in '$CacheKey' is authenticated by its DS records (secure delegation failure)" -Keys @() -Ds $dsRecords}

		$keySigCheck = Test-DnssecRrsetSignature -Rrset $keys -Rrsigs $keySigs -KeyRecords $dsMatched -ZoneName $Bare -Budget $Cache['#budget']
		# Too-small keys excuse a failed signature only when every DS record names a key that is present and none of those
		# keys can be used; otherwise a stripped strong key would downgrade the zone.
		$onlyWeakKeys = $true
		foreach ($ds in $usableDs)
		{
			$named = @(Get-DnssecDsMatchedKey -DsRecords @($ds) -DnskeyRecords $keys -Zone $Bare)
			$strong = @($named | Where-Object -FilterScript { $_.RDataObject.Algorithm -notin 8, 10 -or (Get-DnssecRsaKeyBit -PublicKey ([byte[]]$_.RDataObject.PublicKey)) -ge [int]$script:DnssecMinRsaBits })
			if ($named.Count -eq 0 -or $strong.Count -gt 0)
			{$onlyWeakKeys = $false}
		}
		if (-not $keySigCheck.Valid -and $keySigCheck.Unsupported -and $onlyWeakKeys)
		{return New-DnssecTrustResult -Status 'Insecure' -Reason "The DNSKEY RRset for '$CacheKey' is signed with an algorithm this module cannot verify; treated as unsigned (RFC 4035 section 5.2): $($keySigCheck.Reason)" -Keys @() -Ds $dsRecords}
		if (-not $keySigCheck.Valid)
		{return New-DnssecTrustResult -Status 'Bogus' -Reason "DNSKEY RRset for '$CacheKey' is not validly signed by a DS-authenticated key: $($keySigCheck.Reason)" -Keys @() -Ds $dsRecords}

		return New-DnssecTrustResult -Status 'Secure' -Reason "DNSKEY RRset for '$CacheKey' authenticated via DS" -Keys $keys -Ds $dsRecords
	}
	catch
	{
		Write-MyCatchAudit -Source "Get-DnssecChildTrust: unexpected error authenticating '$Bare'" -ErrorRecord $_
		return New-DnssecTrustResult -Status 'Indeterminate' -Reason "Unexpected error authenticating '$Bare': $($_.Exception.Message)" -Keys @() -Ds @()
	}
}

# Traced with -Option 5, 6 or 7 only: formatter only (builds the result object).
function New-DnssecTrustResult
{
	# Internal: the result shape shared by Get-DnssecTrustedKey and its helpers.
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Builds and returns an in-memory object; New here means constructs a value, not a system-state change.')]
	[CmdletBinding()]
	param($Status, $Reason, $Keys, $Ds)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	[pscustomobject]@{
		Status    = $Status
		Reason    = $Reason
		Dnskeys   = @($Keys)
		DsRecords = @($Ds)
	}
}
