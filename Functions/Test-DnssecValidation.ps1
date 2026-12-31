function Test-DnssecValidation
{
	<#
	.SYNOPSIS
		Performs comprehensive DNSSEC validation with detailed reporting.

	.DESCRIPTION
		Validates the complete DNSSEC chain of trust for a domain name and generates a detailed report of all steps,
		findings, and any issues encountered during validation.

	.PARAMETER Name
		The fully qualified domain name to validate.

	.PARAMETER Type
		The DNS record type to query, as a name or a numeric code (default: A).

	.PARAMETER RootServers
		Array of root server IP addresses to use for resolution (defaults to module-configured root servers).

	.EXAMPLE
		Test-DnssecValidation -Name cloudflare.com

	.EXAMPLE
		Test-DnssecValidation -Name www.dnssec-deployment.org -Type 1
	#>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)]
		[string]$Name,

		$Type = 'A',

		[Parameter(DontShow)]
		[string[]]$RootServers
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$report = [System.Collections.ArrayList]::new()
	$issues = [System.Collections.ArrayList]::new()
	$startTime = Get-Date
	$targetValid = $false   # set from the target-record validation; PASSED needs it too
	$targetStatus = 'Unknown'

	# Helper function to add report entries
	# Traced with -Option 5, 6 or 7 only: runs once per report row.
	function Add-ReportEntry {
		param([string]$Section, [string]$Message, [string]$Level = 'INFO')

		If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

		$entry = [PSCustomObject]@{
			Timestamp = Get-Date
			Section   = $Section
			Level     = $Level
			Message   = $Message
		}
		[void]$report.Add($entry)

		$levelColor = switch ($Level) {
			'SUCCESS' { 'Green' }
			'ERROR'   { 'Red' }
			'WARNING' { 'Yellow' }
			default   { 'Cyan' }
		}
		Write-Host "[$Level] $Section - $Message" -ForegroundColor $levelColor
	}

	# Helper function to format hex strings
	# Traced with -Option 5, 6 or 7 only: formatter, runs once per byte array shown.
	function Format-HexString {
		param([byte[]]$bytes, [int]$maxLength = 32)

		If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

		if (-not $bytes) { return 'null' }
		$hex = ($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
		if ($hex.Length -gt $maxLength) {
			return $hex.Substring(0, $maxLength) + "... ($($bytes.Length) bytes)"
		}
		return $hex
	}

	# Convert type name to code if needed. Moved below Add-ReportEntry's own definition and wrapped in
	# Try/Catch 2026-09-15 (found unguarded during the try/catch coverage audit) - a bad -Type value used
	# to throw a raw uncaught exception before a single report entry existed; now it reports through the
	# same Report/Issues/Passed shape as every other failure this function can produce.
	try {
		$TypeCode = ConvertTo-DnsTypeCode -Type $Type
		$TypeDisplay = Format-DnsTypeName -Type $TypeCode
	}
	catch {
		Write-MyCatchAudit -Source 'Test-DnssecValidation: invalid -Type value' -ErrorRecord $_
		[void]$issues.Add("Invalid -Type value '$Type': $($_.Exception.Message)")
		return [PSCustomObject]@{
			Name           = $Name
			Type           = $Type
			TypeCode       = $null
			ValidationTime = (Get-Date) - $startTime
			Passed         = $false
			ZonesValidated = @{}
			Issues         = $issues
			Report         = $report
		}
	}

	if (-not $RootServers)
	{$RootServers = @(Get-DnsRootServerAddress)}

	Add-ReportEntry -Section 'INITIALIZATION' -Message "Starting DNSSEC validation for: $Name (Type: $TypeDisplay)"
	Add-ReportEntry -Section 'INITIALIZATION' -Message "Using $($RootServers.Count) root servers"

	# Initialize trust anchors
	try {
		Initialize-DnssecTrustAnchorFile
		Add-ReportEntry -Section 'INITIALIZATION' -Level 'SUCCESS' -Message 'Trust anchors initialized'
	}
	catch {
		Add-ReportEntry -Section 'INITIALIZATION' -Level 'WARNING' -Message "Trust anchor initialization failed: $($_.Exception.Message)"
	}

	# Step 1: Check trust anchors
	Add-ReportEntry -Section 'TRUST ANCHORS' -Message 'Checking configured trust anchors'
	$trustAnchors = @(Get-DnssecTrustAnchorStore)
	if ($trustAnchors -and $trustAnchors.Count -gt 0) {
		foreach ($anchor in $trustAnchors) {
			Add-ReportEntry -Section 'TRUST ANCHORS' -Message "Zone: $($anchor.Zone), KeyTag: $($anchor.KeyTag), Algorithm: $($anchor.Algorithm), DigestType: $($anchor.DigestType)"
		}
		Add-ReportEntry -Section 'TRUST ANCHORS' -Level 'SUCCESS' -Message "Found $($trustAnchors.Count) trust anchor(s)"
	}
	else {
		Add-ReportEntry -Section 'TRUST ANCHORS' -Level 'ERROR' -Message 'No trust anchors configured'
		[void]$issues.Add('No trust anchors found - DNSSEC validation cannot proceed')
	}

	# Step 2: Build zone path
	$fqdn = $Name.TrimEnd('.').ToLower()
	$labels = [DnsBinaryWriter]::SplitName($fqdn)
	# One cache for the zone-path lookups and the trust chain of this validation.
	$trustCache = @{}
	$zones = @('.')
	# The next zone below a name whose lookup failed: its real parent may be that name, so the parent's keys prove nothing about it.
	$parentUnknown = @{}
	$skippedName = ''
	for ($i = $labels.Count - 1; $i -ge 0; $i--) {
		$zoneName = ($labels[$i..($labels.Count - 1)] -join '.') + '.'
		# 0.8: only real zone apexes belong in the path. A host name such as www.example.com is not a zone, and
		# asking for its DS made every host name fail ("chain of trust is broken") on a correctly signed domain.
		$lookupFailed = $false
		if (Test-DnsZoneApex -Name $zoneName -RootServers $RootServers -Cache $trustCache -LookupFailed ([ref]$lookupFailed)) {
			$zones += $zoneName
			if ($skippedName) { $parentUnknown[$zoneName] = $skippedName; $skippedName = '' }
		}
		elseif ($lookupFailed) {
			$skippedName = $zoneName
			Add-ReportEntry -Section 'ZONE PATH' -Level 'WARNING' -Message "Could not find out whether $zoneName is a zone (SOA lookup failed) - skipped"
			[void]$issues.Add("SOA lookup for $zoneName failed, so it is not known whether it is a zone")
		}
		else {
			Add-ReportEntry -Section 'ZONE PATH' -Message "$zoneName is not a zone apex (no SOA of its own) - skipped"
		}
	}

	Add-ReportEntry -Section 'ZONE PATH' -Message "DNSSEC validation path: $($zones -join ' -> ')"

	# Step 3: Validate each zone in the chain
	$validatedZones = @{}

	# DNSKEYs authenticated so far, by zone. A child's DS RRset must be signed by its PARENT's keys, so the
	# parent has to be in here before the child can be verified.
	$zoneKeys = @{}

	# Root: 0.8 - the root DNSKEY RRset must actually match a configured trust anchor and be signed by it.
	# Before 0.8 the root was declared TRUSTED unconditionally (even with no anchors configured).
	$rootTrust = Get-DnssecTrustedKey -Zone '.' -RootServers $RootServers -Cache $trustCache
	if ($rootTrust.Status -eq 'Secure') {
		$zoneKeys['.'] = $rootTrust.Dnskeys
		$validatedZones['.'] = @{
			Zone     = '.'
			Status   = 'TRUSTED'
			Reason   = 'Root DNSKEY RRset anchored and signed'
			Verified = $true
		}
		Add-ReportEntry -Section 'ZONE VALIDATION' -Level 'SUCCESS' -Message "Root zone (.) is trusted: DNSKEY RRset matches a trust anchor and is validly signed"
	}
	if ($rootTrust.Status -ne 'Secure') {
		$rootStatus = 'UNANCHORED'
		if ($rootTrust.Status -eq 'Bogus') { $rootStatus = 'BOGUS' }
		$validatedZones['.'] = @{
			Zone     = '.'
			Status   = $rootStatus
			Reason   = $rootTrust.Reason
			Verified = $false
		}
		Add-ReportEntry -Section 'ZONE VALIDATION' -Level 'ERROR' -Message "Root zone (.) could NOT be anchored ($($rootTrust.Status)): $($rootTrust.Reason)"
		[void]$issues.Add("Root zone not anchored: $($rootTrust.Reason)")
	}

	# Validate each child zone
	for ($i = 1; $i -lt $zones.Count; $i++) {
		$childZone = $zones[$i]
		$parentZone = $zones[$i - 1]

		Add-ReportEntry -Section 'ZONE VALIDATION' -Message "========================================"
		Add-ReportEntry -Section 'ZONE VALIDATION' -Message "Validating zone: $childZone (parent: $parentZone)"

		try {
			if ($parentUnknown.ContainsKey($childZone)) {
				Add-ReportEntry -Section 'ZONE VALIDATION' -Level 'WARNING' -Message "$childZone cannot be verified: it is not known whether $($parentUnknown[$childZone]) is its parent zone"
				[void]$issues.Add("Cannot verify $childZone : the lookup for $($parentUnknown[$childZone]) failed")
				$validatedZones[$childZone] = @{
					Zone     = $childZone
					Status   = 'ERROR'
					Reason   = "Lookup for $($parentUnknown[$childZone]) failed, so the parent zone is not known"
					Verified = $false
				}
				continue
			}
			# Query for DS records in parent zone
			# 0.8: a child can only be verified through its parent's authenticated keys.
			if (-not $zoneKeys.ContainsKey($parentZone)) {
				Add-ReportEntry -Section 'ZONE VALIDATION' -Level 'WARNING' -Message "Parent zone $parentZone is not authenticated - cannot verify $childZone"
				[void]$issues.Add("Cannot verify $childZone : parent zone $parentZone is not authenticated")
				# Below a zone proven unsigned the child is unsigned too; anything else means the parent could not be established.
				$parentUnsigned = $validatedZones.ContainsKey($parentZone) -and $validatedZones[$parentZone].Status -eq 'UNSIGNED'
				$validatedZones[$childZone] = @{
					Zone     = $childZone
					Status   = $(if ($parentUnsigned) {'UNSIGNED'} else {'ERROR'})
					Reason   = "Parent zone $parentZone not authenticated"
					Verified = $false
				}
				continue
			}

			Add-ReportEntry -Section 'DS QUERY' -Message "Querying DS records for $childZone from parent zone $parentZone"
			# -Raw added 2026-09-15: same real bug as Resolve-Dnssec.ps1's identical pattern - without it
			# this gets the FORMATTED result (Status='Success', no .Reason property), so Status was NEVER
			# 'Final' and every zone reported "no DS records" or crashed on $dsResult.Reason (caught by
			# this try/catch and shown as an ERROR entry) regardless of whether the zone actually had one.
			$dsResult = Resolve-DnsIterative -name $childZone -type 43 -RootServers $RootServers -Raw

			if ($dsResult.Status -ne 'Final') {
				Add-ReportEntry -Section 'DS QUERY' -Level 'WARNING' -Message "DS query failed: $($dsResult.Reason)"
				[void]$issues.Add("DS lookup for $childZone failed: $($dsResult.Reason)")
				# A failed lookup says nothing about whether the zone is signed.
				$validatedZones[$childZone] = @{
					Zone     = $childZone
					Status   = 'ERROR'
					Reason   = 'DS lookup failed'
					Verified = $false
				}
				continue
			}

			$dsRecords = @($dsResult.Response.Answers | Where-Object { $_.Type -eq 43 })
			Add-ReportEntry -Section 'DS QUERY' -Level 'SUCCESS' -Message "Found $($dsRecords.Count) DS record(s)"

			# 0.8: an authoritative "no DS" (NODATA) is now returned as a Final answer with no DS records. That is an
			# unsigned delegation (or a stripped DS - not distinguishable without an NSEC proof), never SECURE.
			if ($dsRecords.Count -eq 0) {
				Add-ReportEntry -Section 'DS QUERY' -Level 'WARNING' -Message "No DS records published for $childZone in $parentZone - delegation is not secured"
				# Unsigned only when the parent proves the DS absent; an unproven "no DS" could be a stripped DS.
				$absence = Test-DnssecDsAbsence -Zone $childZone -ParentZone $parentZone -ParentKeys $zoneKeys[$parentZone] -Response $dsResult.Response
				$absenceStatus = 'ERROR'
				$absenceReason = "No DS records and the absence is not proven: $($absence.Reason)"
				if ($absence.Proven)
				{
					$absenceStatus = 'UNSIGNED'
					$absenceReason = 'No DS records (absence proven by the parent)'
				}
				[void]$issues.Add("$childZone : $absenceReason")
				$validatedZones[$childZone] = @{
					Zone     = $childZone
					Status   = $absenceStatus
					Reason   = $absenceReason
					Verified = $false
				}
				continue
			}

			# 0.8: the DS RRset must be validly signed by the parent zone's authenticated keys; an unsigned or
			# forged DS proves nothing about the child's keys.
			$dsSigCheck = Test-DnssecRrsetSignature -Rrset $dsRecords -Rrsigs @($dsResult.Response.Answers | Where-Object { $_.Type -eq 46 }) -KeyRecords $zoneKeys[$parentZone] -ZoneName $parentZone
			if (-not $dsSigCheck.Valid) {
				# A parent signature that cannot be checked makes the zone unsigned for this check, not broken (RFC 4035 5.2).
				$unusable = [bool]($dsSigCheck.PSObject.Properties['Unsupported'] -and $dsSigCheck.Unsupported)
				Add-ReportEntry -Section 'DS QUERY' -Level $(if ($unusable) {'WARNING'} else {'ERROR'}) -Message "DS RRset is not validly signed by parent ${parentZone}: $($dsSigCheck.Reason)"
				[void]$issues.Add("DS RRset for $childZone not validly signed by $parentZone : $($dsSigCheck.Reason)")
				$validatedZones[$childZone] = @{
					Zone     = $childZone
					Status   = $(if ($unusable) {'UNSIGNED'} else {'BOGUS'})
					Reason   = $(if ($unusable) {'DS RRset signed with an algorithm that is not accepted'} else {'DS RRset not validly signed by parent'})
					Verified = $false
				}
				continue
			}
			Add-ReportEntry -Section 'DS QUERY' -Level 'SUCCESS' -Message "DS RRset signature verified against $parentZone keys"

			foreach ($ds in $dsRecords) {
				$dsData = $ds.RDataObject
				Add-ReportEntry -Section 'DS DETAILS' -Message "DS: KeyTag=$($dsData.KeyTag), Algorithm=$($dsData.Algorithm), DigestType=$($dsData.DigestType), Digest=$(Format-HexString $dsData.Digest)"
			}

			# RFC 4035 5.2: when every DS uses an algorithm or digest type that is not accepted (such as SHA-1), the zone counts as unsigned.
			$usableDs = @($dsRecords | Where-Object {
					$dsData = $_.RDataObject
					$dsData.DigestType -ne 0 -and (Test-DnssecAlgorithmSupported -Algorithm ([int]$dsData.Algorithm)) -and (Test-DnssecAlgorithmSupported -DigestType ([int]$dsData.DigestType))
				})
			if ($usableDs.Count -eq 0) {
				Add-ReportEntry -Section 'DS QUERY' -Level 'WARNING' -Message "All DS records for $childZone use an algorithm or digest type that is not accepted - treated as unsigned"
				[void]$issues.Add("$childZone : no DS record with an accepted algorithm and digest type")
				$validatedZones[$childZone] = @{
					Zone     = $childZone
					Status   = 'UNSIGNED'
					Reason   = 'No DS record with an accepted algorithm and digest type (RSA/SHA-1 and DS digest type 1 are not accepted)'
					Verified = $false
				}
				continue
			}

			# Query for DNSKEY records in child zone
			Add-ReportEntry -Section 'DNSKEY QUERY' -Message "Querying DNSKEY records for $childZone"
			$dnskeyResult = Resolve-DnsIterative -name $childZone -type 48 -RootServers $RootServers -Raw

			if ($dnskeyResult.Status -ne 'Final') {
				Add-ReportEntry -Section 'DNSKEY QUERY' -Level 'ERROR' -Message "DNSKEY query failed: $($dnskeyResult.Reason)"
				[void]$issues.Add("Failed to retrieve DNSKEY for $childZone")
				# A failed lookup is not a broken signature.
				$validatedZones[$childZone] = @{
					Zone     = $childZone
					Status   = 'ERROR'
					Reason   = 'DNSKEY lookup failed'
					Verified = $false
				}
				continue
			}

			$dnskeyRecords = @($dnskeyResult.Response.Answers | Where-Object { $_.Type -eq 48 })
			$rrsigRecords = @($dnskeyResult.Response.Answers | Where-Object { $_.Type -eq 46 })

			Add-ReportEntry -Section 'DNSKEY QUERY' -Level 'SUCCESS' -Message "Found $($dnskeyRecords.Count) DNSKEY record(s) and $($rrsigRecords.Count) RRSIG record(s)"

			foreach ($dnskey in $dnskeyRecords) {
				$dnskeyData = $dnskey.RDataObject
				$keyType = if (($dnskeyData.Flags -band 0x0001) -ne 0) { 'KSK (Key Signing Key)' } else { 'ZSK (Zone Signing Key)' }
				Add-ReportEntry -Section 'DNSKEY DETAILS' -Message "DNSKEY: Flags=$($dnskeyData.Flags) ($keyType), Protocol=$($dnskeyData.Protocol), Algorithm=$($dnskeyData.Algorithm), KeyTag=$($dnskeyData.KeyTag)"
			}

			# Validate DS -> DNSKEY matching
			Add-ReportEntry -Section 'DS-DNSKEY VALIDATION' -Message "Validating DS records match DNSKEY records"
			$dsValidation = Test-DnssecDsForDnskey -DsRrset $usableDs -DnskeyRrset $dnskeyRecords -ChildZoneName $childZone

			$dsMatchedKeys = @(Get-DnssecDsMatchedKey -DsRecords $usableDs -DnskeyRecords $dnskeyRecords -Zone $childZone)
			$matchedDs = @($dsValidation | Where-Object { $_.Valid })
			if ($dsMatchedKeys.Count -eq 0) { $matchedDs = @() }
			if ($matchedDs -and $matchedDs.Count -gt 0) {
				Add-ReportEntry -Section 'DS-DNSKEY VALIDATION' -Level 'SUCCESS' -Message "$($matchedDs.Count) DS record(s) successfully matched to DNSKEY"
				foreach ($match in $matchedDs) {
					Add-ReportEntry -Section 'DS-DNSKEY VALIDATION' -Message "Matched: DS KeyTag=$($match.DsRecord.KeyTag)"
				}
			}
			else {
				Add-ReportEntry -Section 'DS-DNSKEY VALIDATION' -Level 'ERROR' -Message 'No DS records matched any DNSKEY'
				[void]$issues.Add("DS-DNSKEY validation failed for $childZone")
				$validatedZones[$childZone] = @{
					Zone     = $childZone
					Status   = 'BOGUS'
					Reason   = 'DS-DNSKEY mismatch'
					Verified = $false
				}
				continue
			}

			# Validate RRSIG signatures on DNSKEY RRset
			if ($rrsigRecords) {
				Add-ReportEntry -Section 'RRSIG VALIDATION' -Message "Validating RRSIG signatures on DNSKEY RRset"

				$validSigs = 0
				foreach ($rrsig in $rrsigRecords) {
					$rrsigData = $rrsig.RDataObject

					# Check time window
					$timeValid = Test-DnssecTimeWindow -Rrsig $rrsigData
					if (-not $timeValid) {
						Add-ReportEntry -Section 'RRSIG VALIDATION' -Level 'WARNING' -Message "RRSIG KeyTag=$($rrsigData.KeyTag) is outside validity window (Inception: $($rrsigData.Inception), Expiration: $($rrsigData.Expiration))"
						continue
					}

					Add-ReportEntry -Section 'RRSIG VALIDATION' -Message "RRSIG: KeyTag=$($rrsigData.KeyTag), Algorithm=$($rrsigData.Algorithm), TypeCovered=$($rrsigData.TypeCovered), SignerName=$($rrsigData.SignerName)"

					# Find matching DNSKEY
					if ([int]$rrsigData.TypeCovered -ne 48) { continue }

					# 0.8: only a key the DS authenticates may sign the DNSKEY RRset. Looking in the whole
					# (still unauthenticated) set let a forged set - real KSK plus an attacker's key, signed
					# by the attacker's key - pass.
					$signingKey = Get-DnssecSigningKey -Rrsig $rrsigData -DnskeyRrset $dsMatchedKeys
					if (-not $signingKey) {
						Add-ReportEntry -Section 'RRSIG VALIDATION' -Level 'WARNING' -Message "No DS-authenticated DNSKEY found for RRSIG KeyTag=$($rrsigData.KeyTag)"
						continue
					}

					if (-not (Test-DnssecRrsigLabel -Owner $dnskeyRecords[0].Name -Labels ([int]$rrsigData.Labels))) {
						Add-ReportEntry -Section 'RRSIG VALIDATION' -Level 'WARNING' -Message "RRSIG KeyTag=$($rrsigData.KeyTag): Labels exceeds the owner name's label count"
						continue
					}

					# Verify signature
					$signedData = Get-DnssecSignedData -Rrsig $rrsigData -Rrset $dnskeyRecords
					$sigValid = Test-DnssecSignature -SignedData $signedData -Rrsig $rrsigData -Dnskey $signingKey.RDataObject
					if ($sigValid) {
						Add-ReportEntry -Section 'RRSIG VALIDATION' -Level 'SUCCESS' -Message "Signature valid for RRSIG KeyTag=$($rrsigData.KeyTag)"
						$validSigs++
					}
					else {
						Add-ReportEntry -Section 'RRSIG VALIDATION' -Level 'WARNING' -Message "Signature verification FAILED for RRSIG KeyTag=$($rrsigData.KeyTag)"
					}
				}

				if ($validSigs -gt 0) {
					Add-ReportEntry -Section 'RRSIG VALIDATION' -Level 'SUCCESS' -Message "$validSigs valid signature(s) found"
				}
				else {
					Add-ReportEntry -Section 'RRSIG VALIDATION' -Level 'ERROR' -Message 'No valid signatures found'
					# Keys or signatures that cannot be checked at all make the zone unsigned, not broken; the trust walk makes that distinction.
					$zoneTrust = Get-DnssecTrustedKey -Zone $childZone -RootServers $RootServers -Cache $trustCache
					$unusable = ($zoneTrust.Status -eq 'Insecure')
					[void]$issues.Add($(if ($unusable) {"$childZone is treated as unsigned: $($zoneTrust.Reason)"} else {"RRSIG validation failed for $childZone"}))
					$validatedZones[$childZone] = @{
						Zone     = $childZone
						Status   = $(if ($unusable) {'UNSIGNED'} else {'BOGUS'})
						Reason   = $(if ($unusable) {$zoneTrust.Reason} else {'No valid signatures'})
						Verified = $false
					}
					continue
				}
			}
			else {
				Add-ReportEntry -Section 'RRSIG VALIDATION' -Level 'ERROR' -Message 'No RRSIG records found'
				[void]$issues.Add("No RRSIG records for $childZone")
				# 0.8: an unsigned DNSKEY RRset is unauthenticated - it must not be reported SECURE (it
				# previously fell through to the SECURE assignment below, after logging the error).
				$validatedZones[$childZone] = @{
					Zone     = $childZone
					Status   = 'BOGUS'
					Reason   = 'DNSKEY RRset has no RRSIG'
					Verified = $false
				}
				continue
			}

			$zoneKeys[$childZone] = $dnskeyRecords
			$validatedZones[$childZone] = @{
				Zone     = $childZone
				Status   = 'SECURE'
				Reason   = 'Full chain validated'
				Verified = $true
			}
			Add-ReportEntry -Section 'ZONE VALIDATION' -Level 'SUCCESS' -Message "Zone $childZone is SECURE"

		}
		catch {
			Add-ReportEntry -Section 'ZONE VALIDATION' -Level 'ERROR' -Message "Exception during validation: $($_.Exception.Message)"
			[void]$issues.Add("Exception validating $childZone : $($_.Exception.Message)")
			$validatedZones[$childZone] = @{
				Zone     = $childZone
				Status   = 'ERROR'
				Reason   = $_.Exception.Message
				Verified = $false
			}
		}
	}

	# Step 4: Validate the actual target record
	Add-ReportEntry -Section 'TARGET VALIDATION' -Message "========================================"
	Add-ReportEntry -Section 'TARGET VALIDATION' -Message "Validating target record: $Name (Type: $TypeDisplay)"

	try {
		$targetResult = Resolve-Dnssec -name $Name -type $TypeCode -RootServers $RootServers

		$targetValid = [bool]$targetResult.Valid
		$statusProperty = $targetResult.PSObject.Properties['Status']
		if ($statusProperty -and $statusProperty.Value)
		{$targetStatus = [string]$statusProperty.Value}
		if ($targetResult.Valid) {
			Add-ReportEntry -Section 'TARGET VALIDATION' -Level 'SUCCESS' -Message "Target record validation: SECURE"
			Add-ReportEntry -Section 'TARGET VALIDATION' -Message "Reason: $($targetResult.Reason)"

			if ($targetResult.Answer) {
				Add-ReportEntry -Section 'TARGET VALIDATION' -Message "Answer records found: $(@($targetResult.Answer).Count)"
				foreach ($answer in $targetResult.Answer) {
					$rdataInfo = if ($answer.RDataObject) { $answer.RDataObject.ToString() } else { "" }
					Add-ReportEntry -Section 'TARGET VALIDATION' -Message "  $($answer.Name) TTL=$($answer.Ttl) Type=$($answer.Type) $rdataInfo"
				}
			}
		}
		else {
			Add-ReportEntry -Section 'TARGET VALIDATION' -Level 'ERROR' -Message "Target record validation: NOT SECURE ($($targetStatus.ToUpper()))"
			Add-ReportEntry -Section 'TARGET VALIDATION' -Message "Reason: $($targetResult.Reason)"
			if ($targetStatus -in 'Insecure', 'Unsigned')
			{[void]$issues.Add("Target record is not signed (not validated): $($targetResult.Reason)")}
			else
			{[void]$issues.Add("Target record validation failed: $($targetResult.Reason)")}
		}
	}
	catch {
		Add-ReportEntry -Section 'TARGET VALIDATION' -Level 'ERROR' -Message "Exception: $($_.Exception.Message)"
		[void]$issues.Add("Target validation exception: $($_.Exception.Message)")
	}

	# Generate summary
	$endTime = Get-Date
	$duration = $endTime - $startTime

	Add-ReportEntry -Section 'SUMMARY' -Message "========================================"
	Add-ReportEntry -Section 'SUMMARY' -Message "DNSSEC Validation Summary for: $Name"
	Add-ReportEntry -Section 'SUMMARY' -Message "Validation completed in: $($duration.TotalSeconds) seconds"
	Add-ReportEntry -Section 'SUMMARY' -Message "Total zones in chain: $($zones.Count)"

	$secureZones = @($validatedZones.Values | Where-Object { $_.Status -eq 'SECURE' -or $_.Status -eq 'TRUSTED' }).Count
	$bogusZones = @($validatedZones.Values | Where-Object { $_.Status -eq 'BOGUS' -or $_.Status -eq 'ERROR' }).Count
	$unsignedZones = @($validatedZones.Values | Where-Object { $_.Status -eq 'UNSIGNED' }).Count

	Add-ReportEntry -Section 'SUMMARY' -Message "Secure zones: $secureZones"
	Add-ReportEntry -Section 'SUMMARY' -Message "Bogus zones: $bogusZones"
	Add-ReportEntry -Section 'SUMMARY' -Message "Unsigned zones: $unsignedZones"

	if ($issues.Count -gt 0) {
		Add-ReportEntry -Section 'SUMMARY' -Level 'WARNING' -Message "Issues found: $($issues.Count)"
		foreach ($issue in $issues) {
			Add-ReportEntry -Section 'ISSUES' -Level 'WARNING' -Message $issue
		}
	}
	else {
		Add-ReportEntry -Section 'SUMMARY' -Level 'SUCCESS' -Message "No issues found - DNSSEC is correctly implemented"
	}

	# Final verdict
	# The verdict names what was found: only a failed signature or link is "broken"; an unsigned name is not an attack signal.
	$errorZones = @($validatedZones.Values | Where-Object { $_.Status -eq 'ERROR' -or $_.Status -eq 'UNANCHORED' }).Count
	$brokenZones = @($validatedZones.Values | Where-Object { $_.Status -eq 'BOGUS' }).Count
	$verdictKind = 'Inconclusive'
	# NOT SIGNED needs the target itself proven Insecure/Unsigned and no zone that could not be examined; a failed lookup is Inconclusive.
	$notSigned = ($targetStatus -in 'Insecure', 'Unsigned')
	if ($notSigned -and $errorZones -eq 0 -and $brokenZones -eq 0)
	{$verdictKind = 'NotSigned'}
	if ($brokenZones -gt 0 -or $targetStatus -eq 'Bogus')
	{$verdictKind = 'Bogus'}
	$allSecure = $targetValid -and ($bogusZones -eq 0) -and ($validatedZones['.'].Verified -eq $true) -and ($validatedZones[$zones[-1]].Verified -eq $true)
	if ($allSecure) {
		Add-ReportEntry -Section 'VERDICT' -Level 'SUCCESS' -Message "DNSSEC VALIDATION: PASSED - Chain of trust is intact"
	}
	else {
		if ($verdictKind -eq 'Bogus')
		{Add-ReportEntry -Section 'VERDICT' -Level 'ERROR' -Message "DNSSEC VALIDATION: FAILED - Chain of trust is broken (a signature or link failed)"}
		if ($verdictKind -eq 'NotSigned')
		{Add-ReportEntry -Section 'VERDICT' -Level 'WARNING' -Message "DNSSEC VALIDATION: NOT SIGNED - the name or a zone above it is not protected by DNSSEC (Insecure; not an attack signal)"}
		if ($verdictKind -eq 'Inconclusive')
		{Add-ReportEntry -Section 'VERDICT' -Level 'WARNING' -Message "DNSSEC VALIDATION: INCONCLUSIVE - the result could not be established (target status: $targetStatus)"}
	}

	# Return the report and validation result
	return [PSCustomObject]@{
		Name           = $Name
		Type           = $TypeDisplay
		TypeCode       = $TypeCode
		ValidationTime = $duration
		Passed         = $allSecure
		Verdict        = $(if ($allSecure) {'Secure'} else {$verdictKind})
		ZonesValidated = $validatedZones
		Issues         = $issues
		Report         = $report
	}
}
