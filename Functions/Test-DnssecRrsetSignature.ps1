function Test-DnssecRrsetSignature
{
	<#
		.SYNOPSIS
		Checks that an RRset carries at least one valid RRSIG made by one of a given set of trusted keys.

		.DESCRIPTION
		Added in 0.8. Unlike Test-DnssecRrsig (which verifies ONE RRSIG against whatever key set it is handed),
		this checks the things that make the answer mean something:

		- the RRSIG covers this RRset's type and is owned by the same name;
		- the RRSIG signer name is the expected zone (so a signature from an unrelated zone is not accepted);
		- EVERY trusted key with a matching tag and algorithm is tried, not just the first (key tags collide);
		- the key is a zone key, protocol 3, not revoked;
		- an unsupported algorithm (RSA/SHA-1 included) or a malformed key counts as a failed attempt, never as success;
		- an RSA key smaller than the DnssecMinRsaBits setting never makes the result Valid;
		- the result is Unsupported (callers report Insecure) only when the trusted keys hold NO usable algorithm and key
		  size, or when a key below the minimum size really did make the signature. A signature that merely names an unknown
		  algorithm or a weak key of a zone with usable keys is a failure (Bogus), RFC 4035 5.2 / RFC 6840 5.11;
		- the key-tag collision loop is bounded (8 keys per RRSIG, 64 signature checks per call, and the optional shared Budget of one validation).

		.PARAMETER Rrset
		The resource records being verified (one name, one type).

		.PARAMETER Rrsigs
		RRSIG resource records that may cover the RRset (others are ignored).

		.PARAMETER KeyRecords
		DNSKEY resource records the caller already trusts for ZoneName.

		.PARAMETER ZoneName
		The zone whose key must have signed (the required RRSIG signer name).

		.PARAMETER Budget
		Optional hashtable with an Attempts count shared by every call of one validation. Each signature check uses one; when it reaches
		zero no further check is run and the RRset is not validated.

		.OUTPUTS
		[PSCustomObject] with Valid ([bool]) and Reason ([string]).
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)]
		[psobject[]]$Rrset,

		[Parameter(Mandatory)]
		[AllowEmptyCollection()]
		[psobject[]]$Rrsigs,

		[Parameter(Mandatory)]
		[AllowEmptyCollection()]
		[psobject[]]$KeyRecords,

		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$ZoneName,

		[hashtable]$Budget = $null
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$ownerName = $Rrset[0].Name.TrimEnd('.').ToLower()
		$rrType = [int]$Rrset[0].Type
		$wantSigner = $ZoneName.TrimEnd('.').ToLower()
		$reasons = New-Object -TypeName System.Collections.Generic.List[string]
		$considered = 0
		$verdicts = 0       # attempts that produced a real answer (valid or invalid)
		$unsupported = 0    # RRSIGs whose algorithm this module cannot verify, or whose RSA key is below the minimum size
		$weakGenuine = 0    # signatures that do verify, but only under a key below the minimum size
		$attempts = 0       # signature checks actually run
		$maxCandidatesPerSig = 8
		$maxAttempts = 64

		# Whether the trusted keys offer any way to authenticate this zone at all.
		$usableKeys = @($KeyRecords | Where-Object -FilterScript {
				$k = $_.RDataObject
				$k -is [DnsDnskeyRecord] -and ($k.Flags -band 0x0100) -ne 0 -and ($k.Flags -band 0x0080) -eq 0 -and $k.Protocol -eq 3 -and
				(Test-DnssecAlgorithmSupported -Algorithm ([int]$k.Algorithm)) -and
				($k.Algorithm -notin 8, 10 -or (Get-DnssecRsaKeyBit -PublicKey ([byte[]]$k.PublicKey)) -ge [int]$script:DnssecMinRsaBits)
			})

		foreach ($sigRr in $Rrsigs)
		{
			$sig = $sigRr.RDataObject
			if ($sig -isnot [DnsRrsigRecord])
			{continue}
			if ([int]$sig.TypeCovered -ne $rrType)
			{continue}
			if ($sigRr.Name.TrimEnd('.').ToLower() -ne $ownerName)
			{continue}

			$considered++

			if ($sig.SignerName.TrimEnd('.').ToLower() -ne $wantSigner)
			{
				$reasons.Add("RRSIG signer '$($sig.SignerName)' is not the expected zone '$ZoneName'")
				continue
			}

			# RFC 4035 5.2: an algorithm we do not implement is "cannot verify", reported apart from "verified and wrong".
			if (-not (Test-DnssecAlgorithmSupported -Algorithm ([int]$sig.Algorithm)))
			{
				$unsupported++
				$reasons.Add("RRSIG algorithm $($sig.Algorithm) is not supported by this module")
				continue
			}

			$candidates = @($KeyRecords | Where-Object -FilterScript {
					$k = $_.RDataObject
					$k -is [DnsDnskeyRecord] -and $k.KeyTag -eq $sig.KeyTag -and $k.Algorithm -eq $sig.Algorithm -and
					($k.Flags -band 0x0100) -ne 0 -and ($k.Flags -band 0x0080) -eq 0 -and $k.Protocol -eq 3
				})
			if ($candidates.Count -eq 0)
			{
				$reasons.Add("No trusted DNSKEY for RRSIG key tag $($sig.KeyTag) algorithm $($sig.Algorithm)")
				continue
			}

			# Ceiling on the key-tag collision loop: a packet full of RRSIGs and same-tag keys must not turn into unbounded RSA/ECDSA work.
			if ($candidates.Count -gt $maxCandidatesPerSig)
			{
				$reasons.Add("RRSIG key tag $($sig.KeyTag): $($candidates.Count) trusted keys share this tag and algorithm; only the first $maxCandidatesPerSig are tried")
				$candidates = @($candidates | Select-Object -First $maxCandidatesPerSig)
			}

			foreach ($candidate in $candidates)
			{
				if ($attempts -ge $maxAttempts)
				{
					$reasons.Add("verification limit of $maxAttempts signature checks reached")
					break
				}
				if ($null -ne $Budget -and $Budget.Attempts -le 0)
				{
					$reasons.Add('the signature-check budget of this validation is used up')
					break
				}
				if ($null -ne $Budget)
				{$Budget.Attempts--}

				# A key below the DnssecMinRsaBits setting never gives Valid. When the zone also has usable keys, the signature
				# is checked anyway: only a genuine one may lower the result to Insecure.
				if ($sig.Algorithm -in 8, 10 -and (Get-DnssecRsaKeyBit -PublicKey ([byte[]]$candidate.RDataObject.PublicKey)) -lt [int]$script:DnssecMinRsaBits)
				{
					$unsupported++
					$reasons.Add("RRSIG key tag $($sig.KeyTag): RSA key is smaller than the $([int]$script:DnssecMinRsaBits)-bit minimum")
					if ($usableKeys.Count -gt 0)
					{
						$attempts++
						try
						{
							if ((Test-DnssecRrsig -Rrsig $sig -Rrset $Rrset -DnskeyRrset @($candidate) -AllowWeakRsaKey).Valid)
							{$weakGenuine++}
							else
							{$verdicts++}
						}
						catch
						{
							Write-MyCatchAudit -Source 'Test-DnssecRrsetSignature: check against an undersized RSA key threw - counted as a failed attempt' -ErrorRecord $_
							$verdicts++
						}
					}
					continue
				}

				$attempts++
				try
				{
					$check = Test-DnssecRrsig -Rrsig $sig -Rrset $Rrset -DnskeyRrset @($candidate)
					# Test-DnssecRrsig returns an OBJECT (Valid/Reason); an object is always truthy, so the
					# .Valid property must be read - testing the object itself accepts every signature.
					$verdicts++
					if ($check.Valid)
					{
						return [pscustomobject]@{
							Valid       = $true
							Unsupported = $false
							Reason      = "RRSIG key tag $($sig.KeyTag) verified"
						}
					}
					$reasons.Add("RRSIG key tag $($sig.KeyTag): $($check.Reason)")
				}
				catch
				{
					Write-MyCatchAudit -Source 'Test-DnssecRrsetSignature: signature check threw (e.g. unsupported algorithm) - counted as a failed attempt, never as success' -ErrorRecord $_
					$reasons.Add("RRSIG key tag $($sig.KeyTag): $($_.Exception.Message)")
				}
			}
		}

		if ($considered -eq 0)
		{
			return [pscustomobject]@{
				Valid       = $false
				Unsupported = $false
				Reason      = "No RRSIG covers type $rrType at $ownerName"
			}
		}

		$cannotVerify = $unsupported -gt 0
		if ($usableKeys.Count -gt 0)
		{$cannotVerify = $weakGenuine -gt 0}

		return [pscustomobject]@{
			Valid       = $false
			Unsupported = ($cannotVerify -and $verdicts -eq 0)
			Reason      = ($reasons -join '; ')
		}
	}
	catch
	{
		Write-MyCatchAudit -Source 'Test-DnssecRrsetSignature: unexpected error' -ErrorRecord $_
		return [pscustomobject]@{
			Valid       = $false
			Unsupported = $false
			Reason      = "Unexpected error verifying RRset: $($_.Exception.Message)"
		}
	}
}
