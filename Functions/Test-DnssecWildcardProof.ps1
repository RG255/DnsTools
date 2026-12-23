function Test-DnssecWildcardProof
{
	<#
		.SYNOPSIS
		Checks the signed proof that a wildcard-expanded answer's exact name does not exist (RFC 4035 section 5.3.4).

		.DESCRIPTION
		Added in 0.8. An RRset whose RRSIG has fewer labels than its owner name was synthesised from a wildcard. The signature
		alone is replayable (the same wildcard RRSIG fits any name under it), so a validator must also see a signed NSEC or
		NSEC3 record, in the authority section, showing that no closer match exists:

		NSEC   one NSEC covers the owner name.
		NSEC3  one NSEC3 covers the hash of the next closer name (the owner trimmed to LabelCount + 1 labels).

		Either record must be validly signed by the zone.

		.PARAMETER Owner
		The expanded owner name of the answer RRset.

		.PARAMETER LabelCount
		The RRSIG Labels field (labels of the wildcard owner, not counting '*').

		.PARAMETER Authority
		The authority-section records of the response.

		.PARAMETER Keys
		The zone's authenticated DNSKEY records.

		.PARAMETER Zone
		The signing zone.

		.PARAMETER Budget
		Optional shared signature-check budget (see Test-DnssecRrsetSignature).

		.OUTPUTS
		[PSCustomObject] with Proven ([bool]) and Reason ([string]).
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)]
		[string]$Owner,

		[Parameter(Mandatory)]
		[int]$LabelCount,

		[Parameter(Mandatory)]
		[AllowEmptyCollection()]
		[psobject[]]$Authority,

		[Parameter(Mandatory)]
		[AllowEmptyCollection()]
		[psobject[]]$Keys,

		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Zone,

		[hashtable]$Budget = $null
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$name = $Owner.Trim().TrimEnd('.').ToLower()
		# Authority records may come from several hops of a CNAME chain; only records inside the signing zone count here.
		$zoneName = $Zone.Trim().TrimEnd('.').ToLower()
		$Authority = @($Authority | Where-Object -FilterScript {
				$zoneName -eq '' -or $_.Name.TrimEnd('.').ToLower() -eq $zoneName -or (Test-DnsNameBelow -Name $_.Name.TrimEnd('.').ToLower() -Ancestor $zoneName)
			})
		$sigs = @($Authority | Where-Object -FilterScript { $_.Type -eq 46 })

		# The NEXT CLOSER name: the owner trimmed to LabelCount + 1 labels (RFC 4035 5.3.4). The proof must cover THAT name, not the
		# whole owner: if an intermediate name between the wildcard's parent and the owner exists, no wildcard applies, yet an
		# NSEC covering the full owner would still pass.
		$ownerLabels = @([DnsBinaryWriter]::SplitName($name) | Where-Object -FilterScript { $_ -ne '' })
		if ($ownerLabels.Count -le $LabelCount)
		{return [pscustomobject]@{ Proven = $false; Reason = 'The owner has no more labels than the RRSIG Labels field' }}
		$nextCloserName = ($ownerLabels[($ownerLabels.Count - $LabelCount - 1)..($ownerLabels.Count - 1)] -join '.')

		foreach ($rr in @($Authority | Where-Object -FilterScript { $_.Type -eq 47 -and $_.RDataObject -is [DnsNsecRecord] }))
		{
			if (-not (Test-DnssecNsecSpan -Record $rr -Name $nextCloserName))
			{continue}
			# A delegation or DNAME record says nothing about names below its owner.
			if ((Test-DnsNameBelow -Name $nextCloserName -Ancestor $rr.Name.TrimEnd('.').ToLower()) -and (Test-DnssecDelegationType -Types $rr.RDataObject.Types))
			{continue}
			if ((Test-DnssecDenialRecordSignature -Record $rr -Rrsigs $sigs -Keys $Keys -Zone $Zone -Budget $Budget).Valid)
			{return [pscustomobject]@{ Proven = $true; Reason = "Signed NSEC covers the next closer name '$nextCloserName'" }}
		}

		$nsec3 = @($Authority | Where-Object -FilterScript { $_.Type -eq 50 -and $_.RDataObject -is [DnsNsec3Record] })
		if ($nsec3.Count -eq 0)
		{return [pscustomobject]@{ Proven = $false; Reason = 'No NSEC/NSEC3 record in the response' }}

		$params = $nsec3[0].RDataObject
		foreach ($other in $nsec3)
		{
			$o = $other.RDataObject
			if ([int]$o.HashAlgorithm -ne [int]$params.HashAlgorithm -or [int]$o.Iterations -ne [int]$params.Iterations -or [BitConverter]::ToString([byte[]]@($o.Salt)) -ne [BitConverter]::ToString([byte[]]@($params.Salt)))
			{return [pscustomobject]@{ Proven = $false; Reason = 'The NSEC3 records in the response use different hash parameters' }}
		}
		if ([int]$params.HashAlgorithm -ne 1 -or -not (Test-DnssecNsec3IterationLimit -Iterations ([int]$params.Iterations)))
		{return [pscustomobject]@{ Proven = $false; Reason = 'NSEC3 parameters are not supported' }}
		[byte[]]$salt = @($params.Salt)

		$labels = @([DnsBinaryWriter]::SplitName($name))
		if ($labels.Count -le $LabelCount)
		{return [pscustomobject]@{ Proven = $false; Reason = 'The owner has no more labels than the RRSIG Labels field' }}
		$nextCloser = ($labels[($labels.Count - $LabelCount - 1)..($labels.Count - 1)] -join '.')
		$hash = Get-DnssecNsec3Hash -name ($nextCloser + '.') -Algorithm 1 -Iterations ([int]$params.Iterations) -salt $salt

		foreach ($rr in $nsec3)
		{
			if (-not (Test-DnssecNsec3Span -Record $rr -Hash $hash))
			{continue}
			if ((Test-DnssecDenialRecordSignature -Record $rr -Rrsigs $sigs -Keys $Keys -Zone $Zone -Budget $Budget).Valid)
			{return [pscustomobject]@{ Proven = $true; Reason = "Signed NSEC3 covers the next closer name '$nextCloser'" }}
		}

		return [pscustomobject]@{ Proven = $false; Reason = "No validly signed NSEC/NSEC3 covers '$name'" }
	}
	catch
	{
		Write-MyCatchAudit -Source "Test-DnssecWildcardProof: unexpected error for '$Owner'" -ErrorRecord $_
		return [pscustomobject]@{ Proven = $false; Reason = "Unexpected error: $($_.Exception.Message)" }
	}
}
