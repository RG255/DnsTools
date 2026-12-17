function Select-DnsReferral
{
	<#
		.SYNOPSIS
		Returns the referral a reply carries, if it leads from the current zone down towards the queried name.

		.DESCRIPTION
		A referral is followed only when the NS owner is strictly below the zone the queried servers were reached for,
		and is the queried name or one of its ancestors. A sideways or upward referral would let a server steer the
		resolver to addresses for names it has no authority over.

		Glue is split by where the nameserver name lies (RFC 9471, RFC 2181 section 5.4.1): glue for a name at or below
		the parent of the referring zone (in-domain and sibling glue; every name for a top-level or root referral) may be
		used directly to reach the delegated zone; other glue is only a fallback when the name cannot be resolved.

		.PARAMETER Response
		The parsed reply.

		.PARAMETER QueryName
		The name being resolved.

		.PARAMETER Zone
		The zone the queried servers are responsible for ('' is the root).

		.OUTPUTS
		Nothing, or [PSCustomObject] with Zone, NsNames, Glue and OtherGlue (string addresses).
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)]
		[object]$Response,

		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$QueryName,

		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Zone
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$name = $QueryName.TrimEnd('.').ToLower()
	$current = $Zone.TrimEnd('.').ToLower()

	$usable = @($Response.Authority | Where-Object -FilterScript {
			if ($_.Type -ne 2 -or -not $_.RDataObject -or (Get-DnsRecordClass -Record $_) -ne 1)
			{return $false}
			$owner = $_.Name.TrimEnd('.').ToLower()
			(Test-DnsNameBelow -Name $owner -Ancestor $current) -and (Test-DnsNameInZone -Name $name -Zone $owner)
		})
	if ($usable.Count -eq 0)
	{return}

	# One delegation per reply: the deepest owner.
	$owners = @($usable | ForEach-Object { $_.Name.TrimEnd('.').ToLower() } | Sort-Object -Property { [DnsBinaryWriter]::SplitName($_).Count } -Descending)
	$childZone = $owners[0]
	$nsNames = @($usable | Where-Object { $_.Name.TrimEnd('.').ToLower() -eq $childZone } |
			ForEach-Object { $_.RDataObject.NsName } | Where-Object { $_ } | Sort-Object -Unique)
	$wanted = @($nsNames | ForEach-Object { $_.TrimEnd('.').ToLower() })

	# Sibling glue: names under the parent of the referring zone ('' for a top-level or root referral).
	$zoneLabels = @([DnsBinaryWriter]::SplitName($current) | Where-Object -FilterScript { $_ -ne '' })
	$siblingBase = ''
	if ($zoneLabels.Count -gt 1)
	{$siblingBase = $zoneLabels[1..($zoneLabels.Count - 1)] -join '.'}

	$glue = New-Object -TypeName System.Collections.Generic.List[string]
	$otherGlue = New-Object -TypeName System.Collections.Generic.List[string]
	foreach ($rr in @($Response.Additional))
	{
		if ($rr.Type -notin 1, 28 -or -not $rr.RDataObject -or -not $rr.RDataObject.Address)
		{continue}
		$owner = $rr.Name.TrimEnd('.').ToLower()
		if ($wanted -notcontains $owner -or (Get-DnsRecordClass -Record $rr) -ne 1)
		{continue}
		if (Test-DnsNameInZone -Name $owner -Zone $siblingBase)
		{$glue.Add($rr.RDataObject.Address)}
		if (-not (Test-DnsNameInZone -Name $owner -Zone $siblingBase))
		{$otherGlue.Add($rr.RDataObject.Address)}
	}

	return [pscustomobject]@{
		Zone      = $childZone
		NsNames   = [string[]]$nsNames
		Glue      = [string[]]@($glue | Sort-Object -Unique)
		OtherGlue = [string[]]@($otherGlue | Sort-Object -Unique)
	}
}
