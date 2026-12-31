function Resolve-NameserverAddress
{
	<#
	.SYNOPSIS
		Resolves the IP addresses of a nameserver.

	.DESCRIPTION
		Resolves a nameserver hostname to IP addresses using bootstrap servers, handling glue records and recursive resolution.
		Referrals and answers are judged as in Resolve-DnsIterative (Select-DnsReferral, Select-DnsAnswer).

	.PARAMETER nsName
		The nameserver hostname to resolve.

	.PARAMETER BootstrapServers
		Array of bootstrap server IP addresses to use for initial queries.

	.PARAMETER UseGlueOnly
		Return glue addresses immediately without authoritative resolution (for testing).

	.PARAMETER Trace
		Enable verbose trace output for debugging nameserver resolution.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseOutputTypeCorrectly', '',
		Justification = 'False positive - the analyzer cannot track the [string[]]-typed $glueAddrs variable through the loop/if nesting back to its "return $glueAddrs" statement; the declared OutputType is correct (confirmed by the explicit [string[]] type on the assignment).')]
	[CmdletBinding()]
	[OutputType([String[]])]
	param(
		[Parameter(Mandatory)]
		[string]$nsName,

		[Parameter(Mandatory)]
		[string[]]$BootstrapServers,

		[switch]$UseGlueOnly,
		[switch]$Trace,

		# Internal, set on the recursive call. The visited set is SHARED down the whole recursion (it used to be
		# created fresh in every call, so two zones whose nameservers sit in each other's zones with no glue
		# recursed without limit), and Depth caps what the set cannot catch.
		[Parameter(DontShow)]
		[AllowNull()]
		[System.Collections.Generic.HashSet[string]]$VisitedNames = $null,

		[Parameter(DontShow)]
		[int]$Depth = 0,

		# Internal: the query count left for all nameserver lookups of one resolution.
		[Parameter(DontShow)]
		[AllowNull()]
		[hashtable]$Budget = $null
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if ($Depth -gt 6)
	{
		Write-Verbose -Message "Resolve-NameserverAddress: recursion depth limit reached resolving $nsName"
		return $null
	}

	if ($null -eq $Budget)
	{$Budget = @{ Queries = 100 }}

	$target = $nsName.TrimEnd('.').ToLower()
	$currentServers = $BootstrapServers | Sort-Object -Unique

	$visitedServerSets = New-Object System.Collections.Generic.HashSet[string]
	$currentZone = ''
	# The delegation being followed, for trying further nameserver names when its servers all fail.
	$delegation = $null
	$visitedNsNames    = $VisitedNames
	if ($null -eq $visitedNsNames)
	{$visitedNsNames = New-Object System.Collections.Generic.HashSet[string]}
	$null = $visitedNsNames.Add($target)

	$maxIterations = 40
	$iteration = 0

	while ($iteration++ -lt $maxIterations)
	{
		$setKey = '{0}|{1}' -f $currentZone, ($currentServers -join ',')
		if ($visitedServerSets.Contains($setKey)) {
			return $null
		}
		$null = $visitedServerSets.Add($setKey)

		$moved = $false
		foreach ($server in @(Get-DnsServerOrder -Server $currentServers))
		{
			try
			{
				$answers = New-Object System.Collections.Generic.List[string]
				$referral = $null
				$alias = $null

				foreach ($qType in 1, 28)
				{
					Write-Verbose -Message "Querying $server for $target (type $qType)"

					if ($Budget.Queries -le 0)
					{
						if ($answers.Count -gt 0)
						{break}
						return $null
					}
					$Budget.Queries--

					# Addresses already received are kept when the second question gets no answer.
					try
					{
						$query = New-DnsQueryPacket -name $target -type $qType -DoBit -NoRecursion
						$bytes = Invoke-DnsUdpQuery -server $server -query $query
						$resp  = ConvertFrom-DnsPacket -packet $bytes
					}
					catch
					{
						if ($answers.Count -eq 0)
						{throw}
						Write-MyCatchAudit -Source 'Resolve-NameserverAddress: the second address query failed - the addresses of the first one are used' -ErrorRecord $_
						break
					}

					Write-Verbose -Message "Received response: Q=$($resp.Questions[0].Name) AUTH=$(@($resp.Authority).Count)"
					If (2 -band ($env:MyFunctionTraceEnabled -as [Int]))
					{Write-MyFunctionTrace -Detail ('NameserverQuery:[{0} type={1}] Server:[{2}] Reply:[rcode={3} answers={4} authority={5} additional={6}]' -f $target, $qType, $server, ($resp.Header.Flags -band 0x000F), @($resp.Answers).Count, @($resp.Authority).Count, @($resp.Additional).Count)}

					$selection = Select-DnsAnswer -Answers @($resp.Answers) -QueryName $target -Type $qType -Zone $currentZone
					foreach ($rr in $selection.Records)
					{
						if ($rr.Type -eq $qType -and $rr.RDataObject -and $rr.RDataObject.Address)
						{$null = $answers.Add($rr.RDataObject.Address)}
					}
					if (-not $selection.HasData -and $selection.FinalName -ne $target)
					{$alias = $selection.FinalName}
					if ($null -eq $referral)
					{$referral = Select-DnsReferral -Response $resp -QueryName $target -Zone $currentZone}
				}

				if ($answers.Count -gt 0) {
					return ($answers | Sort-Object -Unique)
				}

				# A CNAME with no address for its target: resolve the target from the start.
				if ($alias)
				{
					if ($visitedNsNames.Contains($alias)) { continue }
					$aliasAddrs = Resolve-NameserverAddress -nsName $alias -BootstrapServers $BootstrapServers -UseGlueOnly:$UseGlueOnly -Trace:$Trace -VisitedNames $visitedNsNames -Depth ($Depth + 1) -Budget $Budget
					if ($aliasAddrs) { return $aliasAddrs }
					continue
				}

				if ($null -eq $referral) { continue }

				[string[]]$nextServers = $referral.Glue
				if ($UseGlueOnly)
				{
					if ($nextServers.Count -eq 0)
					{[string[]]$nextServers = $referral.OtherGlue}
					if ($nextServers.Count -gt 0)
					{
						Write-Verbose -Message "Returning glue addresses: $($nextServers -join ', ')"
						return $nextServers
					}
				}

				$nsState = @{ Seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' }
				foreach ($address in $nextServers)
				{$null = $nsState.Seen.Add($address)}
				if ($nextServers.Count -eq 0)
				{
					[string[]]$nextServers = @(Resolve-DnsNameserverSet -NsNames $referral.NsNames -BootstrapServers $BootstrapServers -Budget $Budget -State $nsState -VisitedNames $visitedNsNames -Depth ($Depth + 1) -UseGlueOnly:$UseGlueOnly -Trace:$Trace)
				}
				if ($nextServers.Count -eq 0)
				{[string[]]$nextServers = $referral.OtherGlue}

				# The delegated servers are asked next; their own addresses are never the answer.
				if ($nextServers.Count -gt 0)
				{
					$currentServers = @($nextServers | Sort-Object -Unique)
					$currentZone = $referral.Zone
					$delegation = @{ NsNames = $referral.NsNames; State = $nsState }
					$moved = $true
					break
				}
			}
			catch {
				# Trying the next server is correct; a single unreachable nameserver must not end the
				# lookup. But an entirely empty catch also hides genuine faults, and this function
				# returns $null on total failure - so the caller sees "could not resolve" with no way
				# to tell an unreachable server from a bug. Verbose leaves a trail, flow unchanged.
				Write-Verbose -Message ('Resolve-NameserverAddress: server query failed, trying next: {0}' -f $_.Exception.Message)
				If (2 -band ($env:MyFunctionTraceEnabled -as [Int]))
				{Write-MyFunctionTrace -Detail ('NameserverQuery:[{0}] Server:[{1}] Failed:[{2}]' -f $target, $server, $_.Exception.Message)}
				Write-MyCatchAudit -Source 'Resolve-NameserverAddress: one candidate nameserver failed to query - trying the next is correct, but the function returns $null on total failure with no way to tell an unreachable server from a bug' -ErrorRecord $_
			}
		}

		# Every server failed: try the delegation's remaining nameserver names.
		if (-not $moved -and $null -ne $delegation)
		{
			$more = @(Resolve-DnsNameserverSet -NsNames $delegation.NsNames -BootstrapServers $BootstrapServers -Budget $Budget -State $delegation.State -VisitedNames $visitedNsNames -Depth ($Depth + 1) -UseGlueOnly:$UseGlueOnly -Trace:$Trace)
			if ($more.Count -gt 0)
			{$currentServers = @($more)}
		}
	}

	return $null
}
