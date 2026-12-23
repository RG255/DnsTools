function Test-DnssecDenialRecordSignature
{
	<#
		.SYNOPSIS
		Checks that one NSEC or NSEC3 record used as a denial proof is validly signed under its own name.

		.DESCRIPTION
		Added in 0.9.7. A record used to DENY something must be signed for the owner it carries. Signature validation
		rebuilds a wildcard owner when the RRSIG Labels field is lower than the owner's label count, which is right for an
		answer but wrong for a denial record: the signed NSEC of '*.example.com' could be renamed to 'www.example.com' and
		would still verify. This helper therefore ignores every RRSIG whose Labels value is lower than the owner's label
		count (a leading '*' is not counted), then verifies the record with Test-DnssecRrsetSignature.

		.PARAMETER Record
		The NSEC or NSEC3 resource record.

		.PARAMETER Rrsigs
		RRSIG records from the same response.

		.PARAMETER Keys
		The authenticated DNSKEY records of the signing zone.

		.PARAMETER Zone
		The signing zone.

		.PARAMETER Budget
		Optional shared signature-check budget (see Test-DnssecRrsetSignature).

		.OUTPUTS
		[PSCustomObject] with Valid ([bool]), Unsupported ([bool]) and Reason ([string]).
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)]
		[psobject]$Record,

		[Parameter(Mandatory)]
		[AllowEmptyCollection()]
		[psobject[]]$Rrsigs,

		[Parameter(Mandatory)]
		[AllowEmptyCollection()]
		[psobject[]]$Keys,

		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Zone,

		[hashtable]$Budget = $null
	)

	# Traced with -Option 5, 6 or 7 only: called once per record during proof checks.
	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	try
	{
		$ownerName = $Record.Name.Trim().TrimEnd('.').ToLower()
		$ownerLabels = @([DnsBinaryWriter]::SplitName($ownerName) | Where-Object -FilterScript { $_ -ne '' })
		$count = $ownerLabels.Count
		if ($count -gt 0 -and $ownerLabels[0] -eq '*')
		{$count--}

		$usable = New-Object -TypeName System.Collections.Generic.List[object]
		$dropped = 0
		foreach ($sigRr in $Rrsigs)
		{
			$sig = $sigRr.RDataObject
			if ($sig -is [DnsRrsigRecord] -and [int]$sig.TypeCovered -eq [int]$Record.Type -and $sigRr.Name.TrimEnd('.').ToLower() -eq $ownerName -and [int]$sig.Labels -lt $count)
			{
				$dropped++
				continue
			}
			$usable.Add($sigRr)
		}

		$result = Test-DnssecRrsetSignature -Rrset @($Record) -Rrsigs @($usable.ToArray()) -KeyRecords $Keys -ZoneName $Zone -Budget $Budget
		if (-not $result.Valid -and $dropped -gt 0)
		{
			return [pscustomobject]@{
				Valid       = $false
				Unsupported = $false
				Reason      = "$dropped RRSIG(s) over '$ownerName' have fewer labels than the owner (a wildcard signature cannot prove a denial); $($result.Reason)"
			}
		}
		return $result
	}
	catch
	{
		Write-MyCatchAudit -Source "Test-DnssecDenialRecordSignature: unexpected error for '$($Record.Name)'" -ErrorRecord $_
		return [pscustomobject]@{ Valid = $false; Unsupported = $false; Reason = "Unexpected error: $($_.Exception.Message)" }
	}
}
