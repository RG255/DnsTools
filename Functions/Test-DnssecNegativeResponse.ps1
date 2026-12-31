function Test-DnssecNegativeResponse
{
	<#
		.SYNOPSIS
		Validates an authenticated denial of existence: a signed NXDOMAIN or NODATA answer.

		.DESCRIPTION
		Added in 0.8. A negative answer carries no records to sign, so it is authenticated by the SOA plus NSEC or NSEC3
		records in the authority section, each signed by the zone. This checks, against the zone's authenticated keys
		(Get-DnssecTrustedKey):

		- the SOA RRset names the zone and is validly signed;
		- NODATA (RCODE 0): a record matching the query name exists and its type bitmap lacks the queried type and CNAME;
		- NXDOMAIN (RCODE 3), NSEC: one NSEC covers the query name and one covers (or no NSEC matches) the wildcard
		  at the closest encloser;
		- NXDOMAIN (RCODE 3), NSEC3 (RFC 5155 section 8.4): the closest encloser matches a record, the next closer name
		  is covered, and the wildcard at the closest encloser is covered;
		- every record used carries a valid RRSIG from the zone.

		Status:
		  Secure         the denial is authenticated.
		  Insecure       the zone is provably unsigned; the denial cannot be authenticated and is not an attack signal.
		  Bogus          a signature is bad, the denial records are missing from a signed zone, or the proof does not hold.
		  Indeterminate  the zone's keys could not be established, or the response shape is not one this handles
		                 (for example a wildcard-synthesised NODATA or an opt-out span).

		.PARAMETER Response
		The DnsPacket of the negative answer.

		.PARAMETER QueryName
		The name that was asked for.

		.PARAMETER QueryType
		The numeric record type that was asked for.

		.PARAMETER RootServers
		Root server addresses used to authenticate the zone's keys.

		.PARAMETER Cache
		Trust cache shared with Get-DnssecTrustedKey.

		.PARAMETER Budget
		Optional shared signature-check budget of the validation this denial belongs to (see Test-DnssecRrsetSignature).

		.OUTPUTS
		[PSCustomObject] with Status, Kind (NXDOMAIN or NODATA) and Details (string[]).
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)]
		$Response,

		[Parameter(Mandatory)]
		[string]$QueryName,

		[Parameter(Mandatory)]
		[int]$QueryType,

		[string[]]$RootServers = (Get-DnsRootServerAddress),

		[hashtable]$Cache = @{},

		[hashtable]$Budget = $null
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$mk = { param($Status, $Kind, $Details) [pscustomobject]@{ Status = $Status; Kind = $Kind; Details = @($Details) } }
	$kind = 'NODATA'

	try
	{
		$rcode = [int]($Response.Header.Flags -band 0x000F)
		if ($rcode -eq 3)
		{$kind = 'NXDOMAIN'}
		if ($rcode -ne 3 -and $rcode -ne 0)
		{return & $mk 'Indeterminate' $kind "RCODE $rcode is not a negative answer this validates"}

		$qname = $QueryName.Trim().TrimEnd('.').ToLower()
		$authority = @($Response.Authority)
		$sigs = @($authority | Where-Object -FilterScript { $_.Type -eq 46 })

		$soa = @($authority | Where-Object -FilterScript { $_.Type -eq 6 })
		if ($soa.Count -eq 0)
		{return & $mk 'Indeterminate' $kind 'No SOA in the authority section'}
		$zone = $soa[0].Name.TrimEnd('.').ToLower()
		# 0.8: the SOA comes from the responder, so it proves nothing unless its zone actually contains the query name.
		# Without this a signed NSEC/SOA from an unrelated zone (the root, a parent) could be replayed as the proof.
		if ($zone -ne '' -and $qname -ne $zone -and -not (Test-DnsNameBelow -Name $qname -Ancestor $zone))
		{return & $mk 'Bogus' $kind "The SOA zone '$zone' does not contain the query name '$qname' - the denial is for a different zone"}
		# A DS lives in the PARENT zone. A DS-type denial that arrives with the CHILD's own SOA (zone == query name) was
		# produced by the child, which is not authoritative for DS and so cannot prove it absent.
		if ($QueryType -eq 43 -and $zone -eq $qname)
		{return & $mk 'Bogus' $kind "A DS denial for '$qname' came from the child zone itself; only the parent can prove a DS absent"}
		# One SOA RRset: records for other owners are ignored for the signature check below.
		$soa = @($soa | Where-Object -FilterScript { $_.Name.TrimEnd('.').ToLower() -eq $zone })

		if ($null -ne $Budget -and -not $Cache.ContainsKey('#budget'))
		{$Cache['#budget'] = $Budget}
		$trust = Get-DnssecTrustedKey -Zone $zone -RootServers $RootServers -Cache $Cache
		if ($trust.Status -ne 'Secure')
		{
			$mapped = $trust.Status
			return & $mk $mapped $kind "Zone '$zone' keys are not authenticated ($($trust.Status)): $($trust.Reason)"
		}

		$soaCheck = Test-DnssecRrsetSignature -Rrset $soa -Rrsigs $sigs -KeyRecords $trust.Dnskeys -ZoneName $zone
		if (-not $soaCheck.Valid)
		{return & $mk 'Bogus' $kind "SOA for '$zone' is not validly signed: $($soaCheck.Reason)"}

		$nsec = @($authority | Where-Object -FilterScript { $_.Type -eq 47 -and $_.RDataObject -is [DnsNsecRecord] })
		$nsec3 = @($authority | Where-Object -FilterScript { $_.Type -eq 50 -and $_.RDataObject -is [DnsNsec3Record] })
		if ($nsec.Count -eq 0 -and $nsec3.Count -eq 0)
		{
			# An NSEC3 record the parser ignored (unknown flags, RFC 5155) cannot be part of a proof, so the proof fails.
			$ignored = @($authority | Where-Object -FilterScript { $_.Type -eq 50 -and $_.RDataObject -isnot [DnsNsec3Record] }).Count
			$why = "Zone '$zone' is signed but the negative answer carries no NSEC/NSEC3 proof"
			if ($ignored -gt 0)
			{$why += " ($ignored NSEC3 record(s) were ignored: unknown flags)"}
			return & $mk 'Bogus' $kind $why
		}

		# Canonical RDATA of one record, used to tell two records at one owner apart.
		$rdataKey = {
			param($Rr)
			[BitConverter]::ToString([byte[]]@((Get-DnssecCanonicalRrsetData -Rrset @($Rr))[0].RdataWire))
		}

		# Two different records of one type at one owner cannot both be genuine: the answer is forged or corrupt.
		foreach ($group in @($nsec + $nsec3 | Group-Object -Property { '{0}|{1}' -f $_.Name.TrimEnd('.').ToLower(), $_.Type }))
		{
			$distinct = @($group.Group | ForEach-Object -Process { & $rdataKey $_ } | Select-Object -Unique)
			if ($distinct.Count -gt 1)
			{return & $mk 'Bogus' $kind "Conflicting NSEC/NSEC3 records at '$($group.Group[0].Name)': the denial is not trustworthy"}
		}

		# Signature check for one denial record. The cache is keyed on the record's full content (owner, type, rdata), so a
		# forged record can never inherit another record's result.
		$verified = @{}
		$sigOk = {
			param($Rr)
			$key = '{0}|{1}|{2}' -f $Rr.Name.ToLower(), $Rr.Type, (& $rdataKey $Rr)
			if (-not $verified.ContainsKey($key))
			{
				$verified[$key] = (Test-DnssecDenialRecordSignature -Record $Rr -Rrsigs $sigs -Keys $trust.Dnskeys -Zone $zone -Budget $Budget).Valid
			}
			return $verified[$key]
		}

		$typeBlocks = { param($Types) ($Types -contains $QueryType) -or ($Types -contains 5 -and $QueryType -ne 5) }

		# ------------------------------ NSEC ------------------------------
		if ($nsec.Count -gt 0)
		{
			$covers = {
				param($Rr, [string]$Name)
				return (Test-DnssecNsecSpan -Record $Rr -Name $Name)

			}

			if ($kind -eq 'NODATA')
			{
				$match = @($nsec | Where-Object -FilterScript { $_.Name.TrimEnd('.').ToLower() -eq $qname })
				if ($match.Count -eq 0)
				{return & $mk 'Indeterminate' $kind 'No NSEC matches the query name (a wildcard or empty-non-terminal NODATA is not handled)'}
				# A delegation NSEC (NS set, no SOA) belongs to the PARENT and proves only that no DS exists; for any other type the child must answer.
				$mt = @($match[0].RDataObject.Types)
				if ($mt -contains 2 -and $mt -notcontains 6 -and $QueryType -ne 43)
				{return & $mk 'Bogus' $kind "The NSEC at '$qname' is a delegation NSEC (NS, no SOA); it proves nothing about type $QueryType"}
				if (& $typeBlocks @($match[0].RDataObject.Types))
				{return & $mk 'Bogus' $kind "The NSEC at '$qname' lists the queried type (or a CNAME): the denial is false"}
				if (-not (& $sigOk $match[0]))
				{return & $mk 'Bogus' $kind "The NSEC at '$qname' is not validly signed by '$zone'"}
				return & $mk 'Secure' $kind "Signed NSEC at '$qname' proves no record of type $QueryType"
			}

			$cover = @($nsec | Where-Object -FilterScript { & $covers $_ $qname })
			if ($cover.Count -eq 0)
			{return & $mk 'Bogus' $kind "No NSEC covers '$qname'"}
			$owner = $cover[0].Name.TrimEnd('.').ToLower()
			# A delegation or DNAME record says nothing about names below its owner.
			$aboveName = {
				param($Rr, [string]$Name)
				(Test-DnsNameBelow -Name $Name -Ancestor $Rr.Name.TrimEnd('.').ToLower()) -and (Test-DnssecDelegationType -Types $Rr.RDataObject.Types)
			}
			if (& $aboveName $cover[0] $qname)
			{return & $mk 'Bogus' $kind "The covering NSEC at '$owner' is a delegation or DNAME above '$qname': this is not a proof"}
			$next = $cover[0].RDataObject.NextDomainName.TrimEnd('.').ToLower()

			# Closest encloser: the longest ancestor of the query name that is also an ancestor of the covering record's owner or next name.
			$ce = $zone
			$labels = @([DnsBinaryWriter]::SplitName($qname))
			for ($i = 1; $i -lt $labels.Count; $i++)
			{
				$candidate = ($labels[$i..($labels.Count - 1)] -join '.')
				$ownerBelow = ($owner -eq $candidate) -or (Test-DnsNameBelow -Name $owner -Ancestor $candidate)
				$nextBelow = ($next -eq $candidate) -or (Test-DnsNameBelow -Name $next -Ancestor $candidate)
				if ($ownerBelow -or $nextBelow)
				{
					$ce = $candidate
					break
				}
			}
			$wildcard = '*.' + $ce
			if ($ce -eq '')
			{$wildcard = '*'}
			$wildMatch = @($nsec | Where-Object -FilterScript { $_.Name.TrimEnd('.').ToLower() -eq $wildcard })
			if ($wildMatch.Count -gt 0)
			{return & $mk 'Bogus' $kind "A wildcard '$wildcard' exists, so '$qname' cannot be NXDOMAIN"}
			$wildCover = @($nsec | Where-Object -FilterScript { & $covers $_ $wildcard })
			if ($wildCover.Count -eq 0)
			{return & $mk 'Bogus' $kind "No NSEC covers the wildcard '$wildcard' at the closest encloser '$ce'"}
			if (& $aboveName $wildCover[0] $wildcard)
			{return & $mk 'Bogus' $kind "The NSEC covering '$wildcard' is a delegation or DNAME above it: this is not a proof"}

			if (-not (& $sigOk $cover[0]) -or -not (& $sigOk $wildCover[0]))
			{return & $mk 'Bogus' $kind "An NSEC used in the NXDOMAIN proof is not validly signed by '$zone'"}
			return & $mk 'Secure' $kind "Signed NSEC records cover '$qname' and the wildcard at '$ce'"
		}

		# ------------------------------ NSEC3 ------------------------------
		$params = $nsec3[0].RDataObject
		$alg = [int]$params.HashAlgorithm
		$iter = [int]$params.Iterations
		[byte[]]$salt = @($params.Salt)
		foreach ($other in $nsec3)
		{
			$o = $other.RDataObject
			if ([int]$o.HashAlgorithm -ne $alg -or [int]$o.Iterations -ne $iter -or [BitConverter]::ToString([byte[]]@($o.Salt)) -ne [BitConverter]::ToString($salt))
			{return & $mk 'Indeterminate' $kind 'The NSEC3 records in the response use different hash parameters'}
		}
		if ($alg -ne 1)
		{return & $mk 'Indeterminate' $kind "NSEC3 hash algorithm $alg is not supported"}
		if (-not (Test-DnssecNsec3IterationLimit -Iterations $iter))
		{return & $mk 'Indeterminate' $kind "NSEC3 iterations $iter exceed the $([int]$script:DnssecMaxNsec3Iterations) limit"}

		$hashHex = {
			param([string]$Name)
			[BitConverter]::ToString((Get-DnssecNsec3Hash -name ($Name + '.') -Algorithm $alg -Iterations $iter -salt $salt))
		}
		$coversHash = {
			param($Rr, [string]$H)
			if (@($Rr.RDataObject.OwnerHash).Count -ne @($Rr.RDataObject.NextHash).Count -or ($H.Length + 1) -ne (3 * @($Rr.RDataObject.OwnerHash).Count))
			{return $false}
			$a = [BitConverter]::ToString($Rr.RDataObject.OwnerHash)
			$b = [BitConverter]::ToString($Rr.RDataObject.NextHash)
			if ([string]::CompareOrdinal($a, $b) -lt 0)
			{return [string]::CompareOrdinal($a, $H) -lt 0 -and [string]::CompareOrdinal($H, $b) -lt 0}
			return [string]::CompareOrdinal($H, $a) -gt 0 -or [string]::CompareOrdinal($H, $b) -lt 0
		}
		$matchHash = {
			param([string]$H)
			@($nsec3 | Where-Object -FilterScript { [BitConverter]::ToString($_.RDataObject.OwnerHash) -eq $H })
		}

		if ($kind -eq 'NODATA')
		{
			$match = @(& $matchHash (& $hashHex $qname))
			if ($match.Count -eq 0)
			{return & $mk 'Indeterminate' $kind 'No NSEC3 matches the query name (an opt-out or wildcard NODATA is not handled)'}
			$mt3 = @($match[0].RDataObject.Types)
			if ($mt3 -contains 2 -and $mt3 -notcontains 6 -and $QueryType -ne 43)
			{return & $mk 'Bogus' $kind "The NSEC3 for '$qname' is a delegation NSEC3 (NS, no SOA); it proves nothing about type $QueryType"}
			if (& $typeBlocks @($match[0].RDataObject.Types))
			{return & $mk 'Bogus' $kind "The NSEC3 for '$qname' lists the queried type (or a CNAME): the denial is false"}
			if (-not (& $sigOk $match[0]))
			{return & $mk 'Bogus' $kind "The NSEC3 for '$qname' is not validly signed by '$zone'"}
			return & $mk 'Secure' $kind "Signed NSEC3 for '$qname' proves no record of type $QueryType"
		}

		# NXDOMAIN: closest encloser proof (RFC 5155 section 8.4)
		$labels = @([DnsBinaryWriter]::SplitName($qname))
		$ceName = $null
		$ceIndex = -1
		for ($i = 1; $i -lt $labels.Count; $i++)
		{
			$candidate = ($labels[$i..($labels.Count - 1)] -join '.')
			if (@(& $matchHash (& $hashHex $candidate)).Count -gt 0)
			{
				$ceName = $candidate
				$ceIndex = $i
				break
			}
		}
		if ($null -eq $ceName)
		{return & $mk 'Bogus' $kind "No NSEC3 matches any ancestor of '$qname' (no closest encloser)"}

		$nextCloser = ($labels[($ceIndex - 1)..($labels.Count - 1)] -join '.')
		$ncCover = @($nsec3 | Where-Object -FilterScript { & $coversHash $_ (& $hashHex $nextCloser) })
		if ($ncCover.Count -eq 0)
		{return & $mk 'Bogus' $kind "No NSEC3 covers the next closer name '$nextCloser'"}

		$wildcard = '*.' + $ceName
		$wHash = & $hashHex $wildcard
		if (@(& $matchHash $wHash).Count -gt 0)
		{return & $mk 'Bogus' $kind "A wildcard '$wildcard' exists, so '$qname' cannot be NXDOMAIN"}
		$wCover = @($nsec3 | Where-Object -FilterScript { & $coversHash $_ $wHash })
		if ($wCover.Count -eq 0)
		{return & $mk 'Bogus' $kind "No NSEC3 covers the wildcard '$wildcard' at the closest encloser '$ceName'"}

		$ceRr = @(& $matchHash (& $hashHex $ceName))
		$cet = @($ceRr[0].RDataObject.Types)
		if (Test-DnssecDelegationType -Types $cet)
		{return & $mk 'Bogus' $kind "The closest encloser '$ceName' is a delegation point or DNAME owner: it cannot be a closest encloser (RFC 5155 section 8.3)"}
		if (-not (& $sigOk $ceRr[0]) -or -not (& $sigOk $ncCover[0]) -or -not (& $sigOk $wCover[0]))
		{return & $mk 'Bogus' $kind "An NSEC3 used in the NXDOMAIN proof is not validly signed by '$zone'"}

		# An opt-out span only proves that no SIGNED delegation exists there: the name may exist as an unsigned delegation, so
		# the NXDOMAIN is not authenticated (RFC 5155 section 9.2).
		if (([int]$ncCover[0].RDataObject.Flags -band 1) -ne 0)
		{return & $mk 'Insecure' $kind "The NSEC3 covering '$nextCloser' is an opt-out span: an unsigned delegation may exist, so NXDOMAIN is not authenticated"}
		return & $mk 'Secure' $kind "Signed NSEC3 closest-encloser proof for '$qname' (encloser '$ceName')"
	}
	catch
	{
		Write-MyCatchAudit -Source "Test-DnssecNegativeResponse: unexpected error validating the denial for '$QueryName'" -ErrorRecord $_
		return & $mk 'Indeterminate' $kind "Unexpected error: $($_.Exception.Message)"
	}
}
