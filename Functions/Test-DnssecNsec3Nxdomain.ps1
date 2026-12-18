function Test-DnssecNsec3Nxdomain
{
	<#
	.SYNOPSIS
		Proves DNSSEC authenticated denial of existence for NSEC3 NXDOMAIN.

	.DESCRIPTION
		Validates that NSEC3 records correctly prove that a name does not exist in the zone.

	.PARAMETER QueryName
		The domain name that was queried.

	.PARAMETER Nsec3Records
		The NSEC3 records to validate against.

	.PARAMETER HashAlgorithm
		The NSEC3 hash algorithm.

	.PARAMETER Iterations
		The number of hash iterations used.
	#>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)]
		[string]$QueryName,

		[AllowEmptyCollection()]
		$Nsec3Records,

		[Parameter(Mandatory)]
		[int]$HashAlgorithm,

		[Parameter(Mandatory)]
		[int]$Iterations,

		[Parameter(Mandatory)]
		[AllowEmptyCollection()][byte[]]$salt
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if (-not (Test-DnssecNsec3IterationLimit -Iterations $Iterations))
	{
		return [pscustomobject]@{
			Nxdomain = $false
			Reason   = "NSEC3 iterations $Iterations exceed the $([int]$script:DnssecMaxNsec3Iterations) limit"
		}
	}

	# Every record must carry the parameters the caller names: a proof never mixes parameter sets.
	foreach ($candidate in @($Nsec3Records))
	{
		if ($candidate -isnot [DnsNsec3Record])
		{
			return [pscustomobject]@{
				Nxdomain = $false
				Reason   = 'The record list holds an entry that is not an NSEC3 record'
			}
		}
		if ([int]$candidate.HashAlgorithm -ne $HashAlgorithm -or [int]$candidate.Iterations -ne $Iterations -or [BitConverter]::ToString([byte[]]@($candidate.Salt)) -ne [BitConverter]::ToString([byte[]]@($salt)))
		{
			return [pscustomobject]@{
				Nxdomain = $false
				Reason   = 'The NSEC3 records use different hash parameters'
			}
		}
	}

	# 1. Closest Encloser
	$ce = Find-DnssecNsec3ClosestEncloser `
		-QueryName $QueryName `
		-Nsec3Records $Nsec3Records `
		-HashAlgorithm $HashAlgorithm `
		-Iterations $Iterations `
		-salt $salt

	if (-not $ce)
	{
		return [pscustomobject]@{
			Nxdomain = $false
			Reason   = 'No closest encloser found'
		}
	}

	if (Test-DnssecDelegationType -Types $ce.Record.Types)
	{
		return [pscustomobject]@{
			Nxdomain = $false
			Reason   = 'The closest encloser is a delegation or DNAME owner'
		}
	}

	# 2. Next Closer
	$nc = Find-DnssecNsec3NextCloser `
		-QueryName $QueryName `
		-ClosestEncloserName $ce.Name `
		-Nsec3Records $Nsec3Records `
		-HashAlgorithm $HashAlgorithm `
		-Iterations $Iterations `
		-salt $salt

	if (-not $nc)
	{
		return [pscustomobject]@{
			Nxdomain = $false
			Reason   = 'No covering NSEC3 record for next-closer name'
		}
	}

	# 3. Both proofs succeeded → NXDOMAIN
	return [pscustomobject]@{
		Nxdomain        = $true
		ClosestEncloser = $ce
		NextCloser      = $nc
	}
}
