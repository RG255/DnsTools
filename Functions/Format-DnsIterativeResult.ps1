function Format-DnsIterativeResult
{
	<#
    .SYNOPSIS
        Formats the raw result from Resolve-DnsIterative into a user-friendly object.

    .DESCRIPTION
        Takes the internal result object from Resolve-DnsIterative (with Status, Response, Reason)
        and converts it to a user-friendly format suitable for interactive use.

    .PARAMETER Result
        The raw result object from Resolve-DnsIterative.

    .PARAMETER QueryName
        The original query name (for display purposes).

    .PARAMETER QueryType
        The original query type (for display purposes).

    .EXAMPLE
        $raw = Resolve-DnsIterative -Name "example.com" -Type A -Raw
        Format-DnsIterativeResult -Result $raw -QueryName "example.com" -QueryType "A(1)"
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory, ValueFromPipeline)]
		[PSCustomObject]$Result,

		[Parameter(Mandatory)]
		[string]$QueryName,

		[Parameter(Mandatory)]
		[string]$QueryType
	)

	begin {
		If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	}

	process {
		if ($Result.Status -eq 'Final' -and $Result.Response) {
			# Successful resolution - format the answers
			$answers = @()

			if ($Result.Response.Answers -and @($Result.Response.Answers).Count -gt 0) {
				foreach ($record in $Result.Response.Answers) {
					$answers += Format-DnsRecord -Record $record -Section 'Answer'
				}
			}

			$authority = @()
			if ($Result.Response.Authority -and @($Result.Response.Authority).Count -gt 0) {
				foreach ($record in $Result.Response.Authority) {
					$authority += Format-DnsRecord -Record $record -Section 'Authority'
				}
			}

			$additional = @()
			if ($Result.Response.Additional -and @($Result.Response.Additional).Count -gt 0) {
				foreach ($record in $Result.Response.Additional) {
					# Skip OPT records from additional section display
					if ($record.Type -ne 41) {
						$additional += Format-DnsRecord -Record $record -Section 'Additional'
					}
				}
			}

			# Extract server from Reason
			$server = $Result.Reason -replace 'Answer found from ', ''

			# Decode header flags
			$headerFlags = $Result.Response.Header.Flags
			$flagList = @()
			if ($headerFlags -band 0x8000) { $flagList += 'QR' }      # Query/Response
			if ($headerFlags -band 0x0400) { $flagList += 'AA' }      # Authoritative Answer
			if ($headerFlags -band 0x0200) { $flagList += 'TC' }      # Truncated
			if ($headerFlags -band 0x0100) { $flagList += 'RD' }      # Recursion Desired
			if ($headerFlags -band 0x0080) { $flagList += 'RA' }      # Recursion Available
			if ($headerFlags -band 0x0020) { $flagList += 'AD' }      # Authenticated Data (DNSSEC)
			if ($headerFlags -band 0x0010) { $flagList += 'CD' }      # Checking Disabled (DNSSEC)

			# Extract OpCode (bits 11-14)
			$opCode = ($headerFlags -shr 11) -band 0x0F
			$opCodeName = switch ($opCode) {
				0 { 'QUERY' }
				1 { 'IQUERY' }
				2 { 'STATUS' }
				4 { 'NOTIFY' }
				5 { 'UPDATE' }
				default { "OPCODE$opCode" }
			}

			# The OPT record (if any) carries the upper 8 bits of the response code: full code = extended * 16 + header bits.
			$optRecord = $null
			if ($Result.Response.PSObject.Properties['Opt'])
			{$optRecord = $Result.Response.Opt}
			$rCode = $headerFlags -band 0x000F
			if ($null -ne $optRecord)
			{$rCode = ([int]$optRecord.ExtendedRcode * 16) + $rCode}
			$rCodeName = switch ($rCode) {
				0 { 'NOERROR' }
				1 { 'FORMERR' }
				2 { 'SERVFAIL' }
				3 { 'NXDOMAIN' }
				4 { 'NOTIMP' }
				5 { 'REFUSED' }
				6 { 'YXDOMAIN' }
				7 { 'YXRRSET' }
				8 { 'NXRRSET' }
				9 { 'NOTAUTH' }
				10 { 'NOTZONE' }
				16 { 'BADVERS' }
				17 { 'BADKEY' }
				18 { 'BADTIME' }
				19 { 'BADMODE' }
				20 { 'BADNAME' }
				21 { 'BADALG' }
				22 { 'BADTRUNC' }
				23 { 'BADCOOKIE' }
				default { 'RCODE' }
			}
			$rCodeFormatted = "$rCodeName($rCode)"

			$flagsFormatted = "0x{0:X4} ({1})" -f $headerFlags, ($flagList -join ', ')

			# Extract EDNS/OPT information if present
			$ednsInfo = $null
			if ($null -ne $optRecord) {
				$opt = $optRecord
				$ednsFlags = @()
				if ($opt.Flags -band 0x8000) { $ednsFlags += 'DO' }  # DNSSEC OK
				$ednsFlagsStr = if ($ednsFlags.Count -gt 0) { $ednsFlags -join ', ' } else { 'None' }

				# Extended DNS Errors (RFC 8914, option 15): info code and text; the text comes from the network, so control characters are escaped.
				$extendedErrors = @()
				$optBytes = @($opt.Options)
				$pos = 0
				while ($pos + 4 -le $optBytes.Count) {
					$optCode = ([int]$optBytes[$pos] -shl 8) -bor [int]$optBytes[$pos + 1]
					$optLen = ([int]$optBytes[$pos + 2] -shl 8) -bor [int]$optBytes[$pos + 3]
					$pos += 4
					if ($pos + $optLen -gt $optBytes.Count) { break }
					if ($optCode -eq 15 -and $optLen -ge 2) {
						# An error without text has nothing after its code: a range there would be past the end of the option.
						$textBytes = [byte[]]@()
						if ($optLen -gt 2) { $textBytes = [byte[]]@($optBytes[($pos + 2)..($pos + $optLen - 1)]) }
						$extendedErrors += [PSCustomObject]@{
							InfoCode  = ([int]$optBytes[$pos] -shl 8) -bor [int]$optBytes[$pos + 1]
							ExtraText = [DnsText]::Decode($textBytes)
						}
					}
					$pos += $optLen
				}

				$ednsInfo = [PSCustomObject]@{
					Version        = $opt.Version
					UdpPayloadSize = $opt.UdpPayloadSize
					Flags          = "0x{0:X4} ({1})" -f $opt.Flags, $ednsFlagsStr
					ExtendedRCode  = $opt.ExtendedRcode
					ExtendedErrors = $extendedErrors
				}
			}

			$formatted = [PSCustomObject]@{
				QueryName       = $QueryName
				QueryType       = $QueryType
				Status          = 'Success'
				Server          = $server
				Flags           = $flagsFormatted
				OpCode          = $opCodeName
				RCode           = $rCodeFormatted
				AnswerCount     = ($Result.Response.Answers | Measure-Object).Count
				Answers         = $answers
				AuthorityCount  = ($Result.Response.Authority | Measure-Object).Count
				Authority       = $authority
				AdditionalCount = ($additional | Measure-Object).Count
				Additional      = $additional
			}

			# Add EDNS info if present
			if ($ednsInfo) {
				$formatted | Add-Member -NotePropertyName 'EDNS' -NotePropertyValue $ednsInfo -Force
			}

			# DoT / DoH: the server certificate (Subject, Issuer, NotAfter, Protocol, RevocationStatus, RevocationNote).
			if ($Result.PSObject.Properties['Tls']) {
				$formatted | Add-Member -NotePropertyName 'Tls' -NotePropertyValue $Result.Tls -Force
			}

			return $formatted
		}
		else {
			# Failed or bailed out
			$failed = [PSCustomObject]@{
				QueryName = $QueryName
				QueryType = $QueryType
				Status    = $Result.Status
				Reason    = $Result.Reason
				Message   = $Result.Reason
			}
			if ($Result.PSObject.Properties['Tls']) {
				$failed | Add-Member -NotePropertyName 'Tls' -NotePropertyValue $Result.Tls -Force
			}
			return $failed
		}
	}
}

function Format-DnsRecord
{
	<#
    .SYNOPSIS
        Formats a single DNS resource record for display.

    .DESCRIPTION
        Converts a DnsResourceRecord object into a user-friendly PSCustomObject
        with type-specific properties extracted from RDataObject.

    .PARAMETER Record
        The DNS resource record to format.

    .PARAMETER Section
        The section this record came from (Answer, Authority, Additional).
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)]
		$Record,

		[Parameter(Mandatory)]
		[ValidateSet('Answer', 'Authority', 'Additional')]
		[string]$Section
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	# Traced with -Option 5, 6 or 7 only: runs once per DNS record.
	$typeName = Format-DnsTypeName -Type $Record.Type
	$rdata = $Record.RDataObject

	# Build base properties
	$props = [ordered]@{
		Name    = $Record.Name
		Type    = $typeName
		TTL     = $Record.Ttl
		Section = $Section
	}

	# Add type-specific data
	switch ($Record.Type) {
		1 {  # A
			if ($rdata -and $rdata.Address) {
				$props['Address'] = $rdata.Address
			}
		}
		28 { # AAAA
			if ($rdata -and $rdata.Address) {
				$props['Address'] = $rdata.Address
			}
		}
		2 {  # NS
			if ($rdata -and $rdata.NsName) {
				$props['NameServer'] = $rdata.NsName
			}
		}
		5 {  # CNAME
			if ($rdata -and $rdata.Target) {
				$props['CanonicalName'] = $rdata.Target
			}
		}
		6 {  # SOA
			if ($rdata) {
				$props['MName'] = $rdata.MName
				$props['RName'] = $rdata.RName
				$props['Serial'] = $rdata.Serial
				$props['Refresh'] = $rdata.Refresh
				$props['Retry'] = $rdata.Retry
				$props['Expire'] = $rdata.Expire
				$props['Minimum'] = $rdata.Minimum
			}
		}
		12 { # PTR
			if ($rdata -and $rdata.Pointer) {
				$props['PtrName'] = $rdata.Pointer
			}
		}
		15 { # MX
			if ($rdata) {
				$props['Priority'] = "Priority($($rdata.Preference))"
				$props['Exchange'] = $rdata.Exchange
			}
		}
		16 { # TXT
			if ($rdata -and $rdata.Strings) {
				$props['Text'] = $rdata.Strings -join ''
			}
		}
		35 { # NAPTR
			if ($rdata) {
				$props['Order'] = $rdata.Order
				$props['Preference'] = $rdata.Preference
				$props['Flags'] = $rdata.Flags
				$props['Services'] = $rdata.Services
				$props['Regexp'] = $rdata.Regexp
				$props['Replacement'] = $rdata.Replacement
			}
		}
		39 { # DNAME
			if ($rdata -and $rdata.Target) {
				$props['Target'] = $rdata.Target
			}
		}
		44 { # SSHFP
			if ($rdata) {
				$sshAlgName = if ($script:SshfpAlgorithmMap.ContainsKey([int]$rdata.Algorithm)) {
					$script:SshfpAlgorithmMap[[int]$rdata.Algorithm]
				} else { 'Unknown' }
				$props['Algorithm'] = "$sshAlgName($($rdata.Algorithm))"
				$sshFpName = if ($script:SshfpFingerprintTypeMap.ContainsKey([int]$rdata.FingerprintType)) {
					$script:SshfpFingerprintTypeMap[[int]$rdata.FingerprintType]
				} else { 'Unknown' }
				$props['FingerprintType'] = "$sshFpName($($rdata.FingerprintType))"
				$props['Fingerprint'] = $rdata.GetFingerprintHex()
			}
		}
		52 { # TLSA
			if ($rdata) {
				$usageName = if ($script:TlsaUsageMap.ContainsKey([int]$rdata.CertUsage)) {
					$script:TlsaUsageMap[[int]$rdata.CertUsage]
				} else { 'Unknown' }
				$props['CertUsage'] = "$usageName($($rdata.CertUsage))"
				$selectorName = if ($script:TlsaSelectorMap.ContainsKey([int]$rdata.Selector)) {
					$script:TlsaSelectorMap[[int]$rdata.Selector]
				} else { 'Unknown' }
				$props['Selector'] = "$selectorName($($rdata.Selector))"
				$matchingName = if ($script:TlsaMatchingTypeMap.ContainsKey([int]$rdata.MatchingType)) {
					$script:TlsaMatchingTypeMap[[int]$rdata.MatchingType]
				} else { 'Unknown' }
				$props['MatchingType'] = "$matchingName($($rdata.MatchingType))"
				$props['CertificateData'] = ($rdata.CertificateData | ForEach-Object { $_.ToString('x2') }) -join ''
			}
		}
		17 { # RP
			if ($rdata) {
				$props['MailBox'] = $rdata.MailBox
				$props['TxtDomain'] = $rdata.TxtDomain
			}
		}
		45 { # IPSECKEY
			if ($rdata) {
				$props['Precedence'] = $rdata.Precedence
				$gwTypeName = switch ($rdata.GatewayType) {
					0 { 'None' }
					1 { 'IPv4' }
					2 { 'IPv6' }
					3 { 'DomainName' }
					default { 'Unknown' }
				}
				$props['GatewayType'] = "$gwTypeName($($rdata.GatewayType))"
				$props['Gateway'] = $rdata.Gateway
				$ipsecAlgName = switch ($rdata.Algorithm) {
					0 { 'None' }
					1 { 'DSA' }
					2 { 'RSA' }
					3 { 'ECDSA' }
					default { 'Unknown' }
				}
				$props['Algorithm'] = "$ipsecAlgName($($rdata.Algorithm))"
				$props['PublicKey'] = [Convert]::ToBase64String($rdata.PublicKey)
			}
		}
		61 { # OPENPGPKEY
			if ($rdata) {
				$props['PublicKey'] = [Convert]::ToBase64String($rdata.PublicKey)
			}
		}
		33 { # SRV
			if ($rdata) {
				$props['Priority'] = $rdata.Priority
				$props['Weight'] = $rdata.Weight
				$props['Port'] = $rdata.Port
				$props['Target'] = $rdata.Target
			}
		}
		43 { # DS
			if ($rdata) {
				$props['KeyTag'] = $rdata.KeyTag
				$props['Algorithm'] = Format-DnssecAlgorithmName -Algorithm $rdata.Algorithm
				$digestName = switch ($rdata.DigestType) {
					1 { 'SHA-1' }
					2 { 'SHA-256' }
					4 { 'SHA-384' }
					default { "Unknown($($rdata.DigestType))" }
				}
				$props['DigestType'] = "$digestName($($rdata.DigestType))"
				$props['Digest'] = $rdata.GetDigestHex()
			}
		}
		46 { # RRSIG
			if ($rdata) {
				$props['TypeCovered'] = Format-DnsTypeName -Type $rdata.TypeCovered
				$props['Algorithm'] = Format-DnssecAlgorithmName -Algorithm $rdata.Algorithm
				$props['Labels'] = $rdata.Labels
				$props['OriginalTtl'] = $rdata.OriginalTtl
				$props['KeyTag'] = $rdata.KeyTag
				$props['SignerName'] = $rdata.SignerName
				# Convert Unix timestamps to readable dates
				$epoch = [DateTime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
				$props['Expiration'] = $epoch.AddSeconds($rdata.Expiration).ToString('yyyy-MM-dd HH:mm:ss UTC')
				$props['Inception'] = $epoch.AddSeconds($rdata.Inception).ToString('yyyy-MM-dd HH:mm:ss UTC')
			}
		}
		47 { # NSEC
			if ($rdata) {
				# 0.8: class properties are NextDomainName / Types; NextName / TypeBitMaps do not exist and threw under StrictMode on any signed negative answer.
				$props['NextName'] = $rdata.NextDomainName
				$props['TypeBitMaps'] = ($rdata.Types | ForEach-Object { Format-DnsTypeName -Type $_ }) -join ', '
			}
		}
		48 { # DNSKEY
			if ($rdata) {
				# Decode DNSKEY flags
				$flagList = @()
				if ($rdata.Flags -band 0x0100) { $flagList += 'ZONE' }
				if ($rdata.Flags -band 0x0080) { $flagList += 'REVOKE' }
				if ($rdata.Flags -band 0x0001) { $flagList += 'SEP' }
				$flagDesc = if ($flagList.Count -gt 0) { $flagList -join ', ' } else { 'None' }
				$props['Flags'] = "$($rdata.Flags) ($flagDesc)"
				$props['KeyType'] = if ($rdata.Flags -band 1) { 'KSK' } else { 'ZSK' }
				$props['KeyTag'] = $rdata.KeyTag
				$props['Protocol'] = $rdata.Protocol
				$props['Algorithm'] = Format-DnssecAlgorithmName -Algorithm $rdata.Algorithm
			}
		}
		50 { # NSEC3
			if ($rdata) {
				$hashAlgName = switch ($rdata.HashAlgorithm) {
					1 { 'SHA-1' }
					default { 'Unknown' }
				}
				$props['HashAlgorithm'] = "$hashAlgName($($rdata.HashAlgorithm))"
				$optOut = if ($rdata.Flags -band 0x01) { 'Yes' } else { 'No' }
				$props['Flags'] = "$($rdata.Flags) (OptOut: $optOut)"
				$props['Iterations'] = $rdata.Iterations
				if ($rdata.Types) {
					$props['TypeBitMaps'] = ($rdata.Types | ForEach-Object { Format-DnsTypeName -Type $_ }) -join ', '
				}
			}
		}
		256 { # URI
			if ($rdata) {
				$props['Priority'] = $rdata.Priority
				$props['Weight'] = $rdata.Weight
				$props['Target'] = $rdata.Target
			}
		}
		257 { # CAA
			if ($rdata) {
				$props['Flags'] = $rdata.Flags
				$props['Tag'] = $rdata.Tag
				$props['Value'] = $rdata.Value
			}
		}
		default {
			# A type with no display code of its own: the RDATA length and the bytes as hex.
			$props['RDataLength'] = @($Record.RawRData).Count
			$props['RData'] = (@($Record.RawRData) | ForEach-Object { $_.ToString('x2') }) -join ''
		}
	}

	# A known type whose data could not be read into an object (for example an ignored NSEC3) still shows its raw data.
	if ($null -eq $rdata -and -not $props.Contains('RDataLength'))
	{
		$props['RDataLength'] = @($Record.RawRData).Count
		$props['RData'] = (@($Record.RawRData) | ForEach-Object { $_.ToString('x2') }) -join ''
	}

	return [PSCustomObject]$props
}
