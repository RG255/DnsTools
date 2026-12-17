function Resolve-DnsNameserverSet
{
	<#
		.SYNOPSIS
		Returns addresses for some of a delegation's nameservers, with a bounded number of lookups.

		.DESCRIPTION
		Resolves nameserver names in random order and stops once two of them have given an address, after six names
		have been tried, or when the query budget is used up. A caller whose servers all fail calls again with the same
		-State to get addresses from the names not yet tried; the limit of six covers all calls.

		.PARAMETER NsNames
		The nameserver names of the referral.

		.PARAMETER BootstrapServers
		Server addresses the lookups start from.

		.PARAMETER Budget
		Hashtable with a Queries count shared by every nameserver lookup of one resolution.

		.PARAMETER State
		Hashtable kept by the caller for one delegation; pass an empty one first. A Seen set of addresses already in
		use may be supplied, and those are not returned again.

	.PARAMETER VisitedNames
		Names already being resolved further up; they are skipped, and names tried here are added.

		.OUTPUTS
		[string[]]
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseOutputTypeCorrectly', '',
		Justification = 'The list is returned as a string array; the analyzer cannot follow ToArray.')]
	[CmdletBinding()]
	[OutputType([string[]])]
	param(
		[Parameter(Mandatory)]
		[AllowEmptyCollection()]
		[string[]]$NsNames,

		[Parameter(Mandatory)]
		[string[]]$BootstrapServers,

		[Parameter(Mandatory)]
		[hashtable]$Budget,

		[Parameter(Mandatory)]
		[hashtable]$State,

		[AllowNull()]
		[System.Collections.Generic.HashSet[string]]$VisitedNames = $null,

		[int]$Depth = 0,

		[switch]$UseGlueOnly,
		[switch]$Trace
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if (-not $State.ContainsKey('Pending'))
	{
		$State.Pending = New-Object -TypeName 'System.Collections.Generic.Queue[string]'
		foreach ($ns in @($NsNames | Sort-Object -Property { Get-Random }))
		{$State.Pending.Enqueue($ns)}
		$State.Tried = 0
		if (-not $State.ContainsKey('Seen'))
		{$State.Seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]'}
	}

	$found = New-Object -TypeName System.Collections.Generic.List[string]
	$answered = 0

	while ($State.Pending.Count -gt 0 -and $State.Tried -lt 6 -and ($answered -lt 2 -or $found.Count -eq 0) -and $Budget.Queries -gt 0)
	{
		$ns = $State.Pending.Dequeue()
		$key = $ns.TrimEnd('.').ToLower()
		if ($null -ne $VisitedNames -and -not $VisitedNames.Add($key))
		{continue}

		$State.Tried++
		Write-Verbose -Message "Resolving NS name $key"
		$addresses = @(Resolve-NameserverAddress -nsName $ns -BootstrapServers $BootstrapServers -UseGlueOnly:$UseGlueOnly -Trace:$Trace -VisitedNames $VisitedNames -Depth $Depth -Budget $Budget |
				Where-Object -FilterScript { -not [string]::IsNullOrWhiteSpace($_) })
		if ($addresses.Count -gt 0)
		{$answered++}
		foreach ($a in $addresses)
		{
			if ($State.Seen.Add($a))
			{$found.Add($a)}
		}
	}

	return [string[]]@($found | Sort-Object -Unique)
}
