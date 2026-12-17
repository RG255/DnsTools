function Select-DnsAnswer
{
	<#
		.SYNOPSIS
		Returns the answer records a reply is entitled to give for a query.

		.DESCRIPTION
		Takes records owned by the queried name, then follows CNAMEs only while the target is at or below the zone the
		answering servers are responsible for. A target outside that zone is left for the caller to resolve itself;
		any records the server sent for it are dropped. RRSIGs are kept for the RRsets taken, and a DNAME above a taken
		CNAME is kept with its RRSIG. Records of a class other than IN are ignored.

		.PARAMETER Answers
		The reply's answer section.

		.PARAMETER QueryName
		The name asked about.

		.PARAMETER Type
		The type asked for (255 is ANY).

		.PARAMETER Zone
		The zone the answering servers are responsible for ('' is the root).

		.OUTPUTS
		[PSCustomObject] with Records (in the reply's order), HasData ([bool], data of the type was found for the final
		name) and FinalName (the end of the CNAME chain).
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)]
		[AllowNull()]
		[AllowEmptyCollection()]
		[object[]]$Answers,

		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$QueryName,

		[Parameter(Mandatory)]
		[int]$Type,

		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Zone
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$records = @($Answers | Where-Object -FilterScript { $null -ne $_ -and (Get-DnsRecordClass -Record $_) -eq 1 })
	$name = $QueryName.TrimEnd('.').ToLower()
	$taken = New-Object -TypeName System.Collections.Generic.HashSet[string]     # 'owner|type' of accepted RRsets
	$seen = New-Object -TypeName System.Collections.Generic.HashSet[string]      # names visited in the chain
	$aliases = New-Object -TypeName System.Collections.Generic.List[string]      # owners of followed CNAMEs
	$hasData = $false

	while ($seen.Add($name))
	{
		$own = @($records | Where-Object { $_.Name.TrimEnd('.').ToLower() -eq $name })
		$data = @($own | Where-Object { $_.Type -eq $Type -or ($Type -eq 255 -and $_.Type -ne 46) })
		if ($data.Count -gt 0)
		{
			foreach ($rr in $data)
			{$null = $taken.Add(('{0}|{1}' -f $name, $rr.Type))}
			$hasData = $true
			break
		}

		$cname = @($own | Where-Object { $_.Type -eq 5 -and $_.RDataObject })
		if ($cname.Count -eq 0 -or $Type -eq 5)
		{break}
		$null = $taken.Add('{0}|5' -f $name)
		$aliases.Add($name)
		$name = $cname[0].RDataObject.Target.TrimEnd('.').ToLower()
		if (-not (Test-DnsNameInZone -Name $name -Zone $Zone))
		{break}
	}

	foreach ($rr in $records)
	{
		if ($rr.Type -ne 39)
		{continue}
		$owner = $rr.Name.TrimEnd('.').ToLower()
		if (-not (Test-DnsNameInZone -Name $owner -Zone $Zone))
		{continue}
		if (@($aliases | Where-Object { Test-DnsNameBelow -Name $_ -Ancestor $owner }).Count -gt 0)
		{$null = $taken.Add('{0}|39' -f $owner)}
	}

	$selected = @($records | Where-Object -FilterScript {
			$owner = $_.Name.TrimEnd('.').ToLower()
			if ($_.Type -ne 46)
			{return $taken.Contains(('{0}|{1}' -f $owner, $_.Type))}
			# An RRSIG goes with its RRset; asked for by itself it is taken for the queried name only.
			if ($Type -in 46, 255 -and $owner -eq $QueryName.TrimEnd('.').ToLower())
			{return $true}
			$_.RDataObject -and $taken.Contains(('{0}|{1}' -f $owner, [int]$_.RDataObject.TypeCovered))
		})

	if ($Type -eq 46)
	{$hasData = @($selected | Where-Object { $_.Type -eq 46 -and $_.Name.TrimEnd('.').ToLower() -eq $name }).Count -gt 0}

	return [pscustomobject]@{
		Records   = [object[]]$selected
		HasData   = $hasData
		FinalName = $name
	}
}
