function Resolve-DnsIterative
{
	<#
    .SYNOPSIS
        Performs iterative DNS resolution starting from root servers.

    .DESCRIPTION
        Resolves a DNS name by iteratively querying from root servers through authoritative nameservers to find the answer.
        Use -Name for forward DNS lookups and -IPAddr for reverse (PTR) lookups.

        Every outcome, including a caller usage mistake (e.g. omitting -Type), comes back as a
        returned object with a Status property - never a thrown exception - so programmatic callers
        can always branch on $result.Status without needing try/catch. Status values: Success (an answer,
        including a definitive NXDOMAIN or NODATA, which has AnswerCount 0 and the response code in RCode),
        BailOut (resolution could not complete - see Message), Partial (-DualStack: one of A/AAAA failed or
        the two could not be merged), InvalidArgument (a caller-usage mistake, such as omitting -Type or
        specifying both -DoT and -DoH). The DNSSEC verdict of -ValidateDnssec is a separate property,
        DnssecStatus (Secure, Insecure, Unsigned, Indeterminate or Bogus).

    .PARAMETER Name
        The fully qualified domain name to resolve. Use this for forward DNS lookups.

    .PARAMETER IPAddr
        The IP address (IPv4 or IPv6) for reverse DNS (PTR) lookup.
        Automatically converts to the appropriate in-addr.arpa or ip6.arpa name.

    .PARAMETER Type
        The DNS record type to query: a name (A, AAAA, MX, ...) or a numeric type code. Required with -Name.
        Not valid with -IPAddr (PTR is automatic) or -DualStack.

    .PARAMETER RootServers
        Root server addresses to start from. By default the module's root hints are used (loaded on first need;
        a -DoT or -DoH lookup without -ValidateDnssec does not load them).

    .PARAMETER Trace
        Enable verbose trace output for debugging DNS resolution.

    .PARAMETER ValidateDnssec
        Validate the answer against the IANA root trust anchor (DS and DNSKEY chain, RRSIG, and signed denial of
        existence). Adds DnssecStatus (Secure, Insecure, Unsigned, Indeterminate or Bogus) and DnssecDetails
        properties to the output, plus DnskeyRecords and DsRecords when keys were involved.

    .PARAMETER DualStack
        Query for both A and AAAA records and merge the results.
        Replaces -Type: the two cannot be used together.

    .PARAMETER DoT
        DNS-over-TLS server address. Queries use TLS instead of iterative UDP resolution.
        The DoT server performs recursive resolution on your behalf.
        Format: hostname or IP, with optional :port (default port: 853)
        Examples: "1.1.1.1", "dns.google:853", "cloudflare-dns.com"

    .PARAMETER DoH
        DNS-over-HTTPS endpoint URL. Queries use HTTPS instead of iterative UDP resolution.
        The DoH server performs recursive resolution on your behalf.
        Must be an HTTPS URL.
        Examples: "https://dns.google/dns-query", "https://1.1.1.1/dns-query"

    .PARAMETER DoHTimeoutSeconds
        DoH only: how many seconds each request may take, 1 to 300 (default 10). Applied to every request separately.

    .PARAMETER RequireRevocationStatus
        DoT / DoH: also refuse a server certificate whose revocation status cannot be determined. A revoked
        certificate is always refused. For DoH the query also fails (unsupported platform) when the module cannot attach
        its certificate check to the connection.

    .EXAMPLE
        Resolve-DnsIterative -Name cloudflare.com -Type A
        Resolves the A records for cloudflare.com

    .EXAMPLE
        Resolve-DnsIterative -Name cloudflare.com -DualStack
        Resolves both A and AAAA records for cloudflare.com

    .EXAMPLE
        Resolve-DnsIterative -IPAddr 1.1.1.1
        Performs a reverse DNS lookup for 1.1.1.1

    .EXAMPLE
        Resolve-DnsIterative -IPAddr 2606:4700:4700::1111
        Performs a reverse DNS lookup for the IPv6 address

    .EXAMPLE
        Resolve-DnsIterative -Name cloudflare.com -Type A -DoT "1.1.1.1"
        Resolves A records using DNS-over-TLS via Cloudflare

    .EXAMPLE
        Resolve-DnsIterative -Name cloudflare.com -Type A -DoH "https://dns.google/dns-query"
        Resolves A records using DNS-over-HTTPS via Google

    .EXAMPLE
        Resolve-DnsIterative -Name example.com -DualStack -DoT "dns.quad9.net:853"
        Resolves both A and AAAA records using DNS-over-TLS via Quad9

    .EXAMPLE
        $r = Resolve-DnsIterative -Name cloudflare.com -Type A -ValidateDnssec
        $r.DnssecStatus
        Validates the answer from the root down; DnssecStatus is Secure for a fully authenticated answer.
    #>
	[CmdletBinding(DefaultParameterSetName = 'NameSet')]
	param(
		[Parameter(Mandatory, ParameterSetName = 'NameSet', Position = 0)]
		[Parameter(Mandatory, ParameterSetName = 'DualStackSet', Position = 0)]
		[string]$Name,

		[Parameter(Mandatory, ParameterSetName = 'AddressSet', Position = 0)]
		[string]$IPAddr,

		# No [ValidateSet(...)] and no inline [ArgumentCompleter(...)] here on purpose. ValidateSet was
		# tried first and removed - confirmed live 2026-09-15: when a parameter carries BOTH ValidateSet
		# and ArgumentCompleter, PowerShell's completion engine only invokes the ArgumentCompleter once
		# at least one character has been typed, silently falling back to ValidateSet's own raw
		# (mnemonic names and numeric codes mixed together) completion for a bare Tab press on an empty
		# word instead. The completer itself has since moved to Register-DnsTypeCompleter.ps1 (shared
		# with ConvertTo-DnsTypeCode, which has the identical "name or code" contract) via
		# Register-ArgumentCompleter, rather than staying duplicated here as an inline attribute.
		# Validation happens via ConvertTo-DnsTypeCode's own "Unknown DNS record type: $Type" check a
		# few lines down instead of at parameter-bind time - still fails fast, just very slightly later
		# in the function body, not before it starts.
		[Parameter(ParameterSetName = 'NameSet')]
		$Type,

		# No default: the root hints are loaded below, and only for a call that uses them.
		[string[]]$RootServers,

		[switch]$Trace,

		[Parameter(DontShow)]
		[switch]$UseGlueOnly,

		[Parameter(DontShow)]
		[switch]$Raw,

		# Internal: CNAME-follow depth. A CNAME loop (a -> b -> a) used to recurse without limit.
		[Parameter(DontShow)]
		[int]$Depth = 0,

		# Internal: the name came from a DNS reply (alias target, zone name), so only the limits of DNS itself are checked.
		[Parameter(DontShow)]
		[switch]$FromReply,

		[switch]$ValidateDnssec,

		[Parameter(Mandatory, ParameterSetName = 'DualStackSet')]
		[switch]$DualStack,

		[Parameter()]
		[string]$DoT,

		[Parameter()]
		[string]$DoH,

		# DoH only: seconds each request may take (applied per request).
		[ValidateRange(1, 300)]
		[int]$DoHTimeoutSeconds = 10,

		# DoT / DoH: fail the connection when the server certificate's revocation status cannot be determined
		# (a certificate that is revoked always fails).
		[switch]$RequireRevocationStatus
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	# CNAME chain limit (resolvers conventionally stop at 8-16); reached only by a loop or a pathological chain.
	if ($Depth -gt 8) {
		return [PSCustomObject]@{
			QueryName = $Name
			QueryType = $null
			Status    = 'BailOut'
			Reason    = "CNAME chain longer than 8 (loop?) while resolving $Name"
			Message   = "CNAME chain longer than 8 (loop?) while resolving $Name"
		}
	}

	# Parameter syntax validation, moved out of [ValidateScript(...)] attributes and into the function
	# body 2026-09-15 (see .DESCRIPTION) so a caller-usage mistake reports as Status='InvalidArgument'
	# instead of throwing a ParameterBindingException - matching the DoT/DoH-exclusivity and -Type
	# checks just below. Each Message states the SPECIFIC defect (which label, which length, which
	# character) rather than a bare "Invalid X" - Test-DnsNameSyntax's own Reason already does this for
	# -Name; the -IPAddr/-DoT/-DoH checks here are inline since each is a single TryParse/regex test,
	# not worth a dedicated helper function of their own.
	if ($PSCmdlet.ParameterSetName -eq 'NameSet' -or $PSCmdlet.ParameterSetName -eq 'DualStackSet') {
		$nameCheck = Test-DnsNameSyntax -Name $Name -FromReply:$FromReply
		if (-not $nameCheck.IsValid) {
			return [PSCustomObject]@{
				QueryName = $Name
				QueryType = $null
				Status    = 'InvalidArgument'
				Reason    = $nameCheck.Reason
				Message   = $nameCheck.Reason
			}
		}
	}

	if ($PSCmdlet.ParameterSetName -eq 'AddressSet') {
		$parsedIp = $null
		if (-not [System.Net.IPAddress]::TryParse($IPAddr, [ref]$parsedIp)) {
			return [PSCustomObject]@{
				QueryName = $IPAddr
				QueryType = $null
				Status    = 'InvalidArgument'
				Reason    = "The -IPAddr value '$IPAddr' is not a valid IPv4 or IPv6 address."
				Message   = "The -IPAddr value '$IPAddr' is not a valid IPv4 or IPv6 address."
			}
		}
	}

	if ($DoT -and $DoT -notmatch '^(\[[0-9a-fA-F:]+\](:\d+)?|[a-zA-Z0-9.\-]+(:\d+)?)$') {
		return [PSCustomObject]@{
			QueryName = $Name
			QueryType = $null
			Status    = 'InvalidArgument'
			Reason    = "The -DoT value '$DoT' is not a valid hostname/IP with an optional :port (e.g. '1.1.1.1', 'dns.google:853', '[2606:4700::1]:853')."
			Message   = "The -DoT value '$DoT' is not a valid hostname/IP with an optional :port (e.g. '1.1.1.1', 'dns.google:853', '[2606:4700::1]:853')."
		}
	}

	if ($DoH -and $DoH -notmatch '^https://(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.\-]+)(:\d+)?(/[^\s]*)?$') {
		return [PSCustomObject]@{
			QueryName = $Name
			QueryType = $null
			Status    = 'InvalidArgument'
			Reason    = "The -DoH value '$DoH' is not a valid HTTPS URL (e.g. 'https://dns.google/dns-query')."
			Message   = "The -DoH value '$DoH' is not a valid HTTPS URL (e.g. 'https://dns.google/dns-query')."
		}
	}

	# Validate transport parameter exclusivity
	# Returned as a Status object (not thrown) for the same reason as the -Type check below: this
	# function already reports every other outcome (Final/BailOut/Indeterminate/Partial/...) as data a
	# caller checks via $result.Status, not via try/catch - a caller-usage mistake like this is no
	# different in kind from "resolution failed", and forcing a try/catch onto only THIS one case
	# (found live 2026-09-15, reported by the user, for the -Type check) made it impossible to handle
	# programmatically the same simple way as everything else this function can return.
	if ($DoT -and $DoH) {
		return [PSCustomObject]@{
			QueryName = $Name
			QueryType = $null
			Status    = 'InvalidArgument'
			Reason    = "The -DoT and -DoH parameters are mutually exclusive. Specify only one."
			Message   = "The -DoT and -DoH parameters are mutually exclusive. Specify only one."
		}
	}

	# Handle Address parameter - convert to reverse DNS name for PTR lookup
	$isPtrLookup = $false
	if ($PSCmdlet.ParameterSetName -eq 'AddressSet') {
		# $IPAddr already passed the -IPAddr syntax check above, so a failure here is an internal bug in
		# ConvertTo-ReverseDnsName itself, not a caller mistake - reported as BailOut (not InvalidArgument)
		# and via Write-MyCatchAudit, same convention as every other unexpected-failure path in this
		# function, instead of letting it propagate as a raw uncaught exception (found live 2026-09-15
		# during the try/catch coverage audit - this call had no guard at all).
		try {
			$Name = ConvertTo-ReverseDnsName -IPAddress $IPAddr
		}
		catch {
			Write-MyCatchAudit -Source 'Resolve-DnsIterative: ConvertTo-ReverseDnsName failed for an already-validated -IPAddr value' -ErrorRecord $_
			return [PSCustomObject]@{
				QueryName = $IPAddr
				QueryType = $null
				Status    = 'BailOut'
				Reason    = "Failed to convert '$IPAddr' to a reverse-DNS name: $($_.Exception.Message)"
				Message   = "Failed to convert '$IPAddr' to a reverse-DNS name: $($_.Exception.Message)"
			}
		}
		$isPtrLookup = $true
		Write-Verbose -Message "PTR query: converted $IPAddr (read as $($parsedIp.ToString())) to $Name"
	}

	# Handle DualStack mode - query both A and AAAA and merge results
	if ($DualStack) {
		$commonParams = @{
			Name = $Name
			RootServers = $RootServers
			Trace = $Trace
			UseGlueOnly = $UseGlueOnly
			Raw = $Raw
			ValidateDnssec = $ValidateDnssec
		}

		# Pass transport parameters if specified
		if ($DoT) { $commonParams['DoT'] = $DoT }
		if ($DoH) { $commonParams['DoH'] = $DoH }
		if ($DoT -or $DoH) {
			$commonParams['DoHTimeoutSeconds'] = $DoHTimeoutSeconds
			$commonParams['RequireRevocationStatus'] = $RequireRevocationStatus
		}

		$resultA = Resolve-DnsIterative @commonParams -Type 'A'
		$resultAAAA = Resolve-DnsIterative @commonParams -Type 'AAAA'

		# For Raw mode, return both results in a combined object
		if ($Raw) {
			return [PSCustomObject]@{
				A = $resultA
				AAAA = $resultAAAA
			}
		}

		# For formatted mode, merge if both succeeded and metadata matches
		# First check if both have Success status (BailOut results don't have Server/Flags/RCode)
		$bothSuccess = ($resultA.Status -eq 'Success' -and $resultAAAA.Status -eq 'Success')

		# 0.8: only the response code has to agree. Requiring the SAME server and flags meant the merge almost
		# never happened, because each of the two lookups picks its own random root and authoritative server.
		$canMerge = $bothSuccess -and ($resultA.RCode -eq $resultAAAA.RCode)

		if ($canMerge) {
			# Merge the answers from both queries
			$mergedAnswers = @()
			if ($resultA.Answers) { $mergedAnswers += $resultA.Answers }
			if ($resultAAAA.Answers) { $mergedAnswers += $resultAAAA.Answers }

			# Use A result as base and update with merged data
			$merged = [PSCustomObject]@{
				QueryName       = $resultA.QueryName
				QueryType       = 'A+AAAA'
				Status          = $resultA.Status
				Server          = $(if ($resultA.Server -eq $resultAAAA.Server) { $resultA.Server } else { 'A: {0}; AAAA: {1}' -f $resultA.Server, $resultAAAA.Server })
				Flags           = $resultA.Flags
				OpCode          = $resultA.OpCode
				RCode           = $resultA.RCode
				AnswerCount     = $mergedAnswers.Count
				Answers         = $mergedAnswers
				AuthorityCount  = $resultA.AuthorityCount
				Authority       = $resultA.Authority
				AdditionalCount = $resultA.AdditionalCount
				Additional      = $resultA.Additional
			}

			# Copy DNSSEC info if present. The two lookups are validated separately; when they disagree the merged
			# result must carry the WORSE status (a Secure A must not hide a Bogus AAAA).
			$detailSource = $resultA
			if ($resultA.PSObject.Properties['DnssecStatus']) {
				$severity = @('Secure', 'Insecure', 'Unsigned', 'Indeterminate', 'Bogus')
				$mergedStatus = $resultA.DnssecStatus
				if ($resultAAAA.PSObject.Properties['DnssecStatus'] -and [array]::IndexOf($severity, [string]$resultAAAA.DnssecStatus) -gt [array]::IndexOf($severity, [string]$mergedStatus)) {
					$mergedStatus = $resultAAAA.DnssecStatus
					$detailSource = $resultAAAA
				}
				$merged | Add-Member -NotePropertyName 'DnssecStatus' -NotePropertyValue $mergedStatus -Force
			}
			# The details, keys and DS records belong to the lookup whose status was kept (the worse one).
			if ($detailSource.PSObject.Properties['DnssecDetails']) {
				$merged | Add-Member -NotePropertyName 'DnssecDetails' -NotePropertyValue $detailSource.DnssecDetails -Force
			}
			if ($detailSource.PSObject.Properties['DnskeyRecords']) {
				$merged | Add-Member -NotePropertyName 'DnskeyRecords' -NotePropertyValue $detailSource.DnskeyRecords -Force
			}
			if ($detailSource.PSObject.Properties['DsRecords']) {
				$merged | Add-Member -NotePropertyName 'DsRecords' -NotePropertyValue $detailSource.DsRecords -Force
			}

			return $merged
		}
		else {
			# Cannot merge - determine the appropriate status and message
			$statusMessage = if ($resultA.Status -ne 'Success' -and $resultAAAA.Status -ne 'Success') {
				'Both A and AAAA queries failed'
			} elseif ($resultA.Status -ne 'Success') {
				"A query failed: $($resultA.Message)"
			} elseif ($resultAAAA.Status -ne 'Success') {
				"AAAA query failed: $($resultAAAA.Message)"
			} else {
				'Results could not be merged: the A and AAAA response codes differ'
			}

			return [PSCustomObject]@{
				QueryName = $Name
				QueryType = 'A+AAAA'
				Status    = 'Partial'
				Reason    = $statusMessage
				Message   = $statusMessage
				A         = $resultA
				AAAA      = $resultAAAA
			}
		}
	}

	# Handle PTR lookup from -IPAddr parameter
	if ($isPtrLookup) {
		$TypeCode = 12  # PTR
		$TypeDisplay = 'PTR(12)'
	}
	else {
		# Require type parameter when not in DualStack mode. Returned as a Status object, not thrown -
		# see the -DoT/-DoH check above for why: a caller checking $result.Status can handle this
		# exactly like every other outcome this function reports, with no try/catch required.
		if (-not $Type) {
			return [PSCustomObject]@{
				QueryName = $Name
				QueryType = $null
				Status    = 'InvalidArgument'
				Reason    = "The -Type parameter is required unless -DualStack is specified. Example: -Type A (or AAAA, MX, TXT, NS, ...; press Tab after -Type to see the full list, or pass a numeric type code such as 15)."
				Message   = "The -Type parameter is required unless -DualStack is specified. Example: -Type A (or AAAA, MX, TXT, NS, ...; press Tab after -Type to see the full list, or pass a numeric type code such as 15)."
			}
		}

		# Convert type name to code if needed
		$TypeCode = ConvertTo-DnsTypeCode -Type $Type
		$TypeDisplay = Format-DnsTypeName -Type $TypeCode
	}

	# Iterative resolution and DNSSEC validation start from the root; a DoT / DoH query without validation does not.
	if (-not $RootServers -and (-not ($DoT -or $DoH) -or $ValidateDnssec)) {
		$RootServers = @(Get-DnsRootServerAddress)
	}

	# Helper to return result with optional formatting
	function ReturnResult {
		param($RawResult)

		If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

		# Every result carries both Reason and Message.
		if (-not $RawResult.PSObject.Properties['Reason'])
		{$RawResult | Add-Member -NotePropertyName 'Reason' -NotePropertyValue $(if ($RawResult.PSObject.Properties['Message']) {$RawResult.Message} else {''}) -Force}
		if (-not $RawResult.PSObject.Properties['Message'])
		{$RawResult | Add-Member -NotePropertyName 'Message' -NotePropertyValue $RawResult.Reason -Force}

		# Perform DNSSEC validation if requested and we have a response
		$dnssecResult = $null
		if ($ValidateDnssec -and $RawResult.Status -eq 'Final' -and $RawResult.Response) {
			$dnssecResult = ValidateDnssecResponse -Response $RawResult.Response -QueryName $fqdn -RootServers $RootServers
		}

		If (2 -band ($env:MyFunctionTraceEnabled -as [Int]))
		{
			Write-MyFunctionTrace -Detail ('Result:[{0} {1}] Status:[{2}] Reason:[{3}]' -f $fqdn, $TypeDisplay, $RawResult.Status, $RawResult.Reason)
			if ($dnssecResult)
			{Write-MyFunctionTrace -Detail ('Dnssec:[{0} {1}] Status:[{2}] Details:[{3}]' -f $fqdn, $TypeDisplay, $dnssecResult['Status'], (@($dnssecResult['Details']) -join '; '))}
		}

		if ($Raw) {
			if ($dnssecResult) {
				$RawResult | Add-Member -NotePropertyName 'DnssecValidation' -NotePropertyValue $dnssecResult -Force
			}
			return $RawResult
		}
		# A fault in the display code is reported as such; it must not fall into the per-server catch and look like a failed server.
		try
		{$formatted = Format-DnsIterativeResult -Result $RawResult -QueryName $Name -QueryType $TypeDisplay}
		catch
		{
			Write-MyCatchAudit -Source 'Resolve-DnsIterative: the answer could not be formatted' -ErrorRecord $_
			$text = "The answer was received but could not be formatted: $($_.Exception.Message)"
			return [PSCustomObject]@{
				QueryName = $Name
				QueryType = $TypeDisplay
				Status    = 'BailOut'
				Reason    = $text
				Message   = $text
			}
		}
		if ($dnssecResult) {
			# Bracket notation, not dot notation: ValidateDnssecResponse's 'Unsigned'/'Indeterminate'
			# returns are @{ Status = ...; Details = ... } ONLY - no DnskeyRecords/DsRecords keys at
			# all (those only exist on the 'Secure'/'Bogus' path, once DNSKEY/DS retrieval actually
			# ran). Dot notation on a genuinely absent hashtable key throws "The property '...' cannot
			# be found on this object" under this module's own Set-StrictMode -Version Latest -
			# confirmed live 2026-09-15 resolving www.microsoft.com -ValidateDnssec (an unsigned name):
			# the thrown exception was swallowed by the OUTER per-server try/catch a few lines up
			# (logged as "server query failed, trying next"), discarding an already-successful CNAME
			# chain resolution and leaving the iterative loop to eventually hit its own
			# server-set-cycle bailout instead - a real answer silently replaced by a misleading one.
			# Same root cause and same fix as Get-MyError.ps1's identical bug the same day.
			$formatted | Add-Member -NotePropertyName 'DnssecStatus' -NotePropertyValue $dnssecResult['Status'] -Force
			$formatted | Add-Member -NotePropertyName 'DnssecDetails' -NotePropertyValue $dnssecResult['Details'] -Force
			if ($dnssecResult['DnskeyRecords']) {
				$formatted | Add-Member -NotePropertyName 'DnskeyRecords' -NotePropertyValue $dnssecResult['DnskeyRecords'] -Force
			}
			if ($dnssecResult['DsRecords']) {
				$formatted | Add-Member -NotePropertyName 'DsRecords' -NotePropertyValue $dnssecResult['DsRecords'] -Force
			}
		}
		return $formatted
	}

	# Helper function to validate DNSSEC signatures on response.
	# 0.8: delegates to Test-DnssecResponseSignature. The earlier inline version fetched the DNSKEY from the
	# same untrusted resolution, never matched the DS it fetched, never checked the signer against the owner
	# name and only looked at RRSIGs that were present - so a forged answer with its own DNSKEY and RRSIGs
	# was reported 'Secure'. Now every answer RRset must verify against keys authenticated to a trust anchor.
	function ValidateDnssecResponse {
		param(
			$Response,
			[string]$QueryName,
			[string[]]$RootServers
		)

		If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

		try {
			$check = $null
			if (@($Response.Answers).Count -eq 0) {
				# 0.8: a negative answer is authenticated from its SOA + NSEC/NSEC3 records (see Test-DnssecNegativeResponse).
				$negCheck = Test-DnssecNegativeResponse -Response $Response -QueryName $QueryName -QueryType $TypeCode -RootServers $RootServers
				$check = [pscustomobject]@{
					Status        = $negCheck.Status
					Details       = @($negCheck.Details)
					DnskeyRecords = @()
					DsRecords     = @()
				}
			}
			if ($null -eq $check) {
				$check = Test-DnssecResponseSignature -Answers @($Response.Answers) -Authority @($Response.Authority) -Response $Response -QueryName $QueryName -QueryType $TypeCode -RootServers $RootServers
			}

			if ($check.Status -in 'Unsigned', 'Insecure', 'Indeterminate') {
				return @{
					Status = $check.Status
					Details = @($check.Details)
				}
			}

			$formattedDnskeys = @()
			foreach ($dnskey in @($check.DnskeyRecords)) {
				$formattedDnskeys += Format-DnsRecord -Record $dnskey -Section 'Answer'
			}
			$formattedDs = @()
			foreach ($ds in @($check.DsRecords)) {
				$formattedDs += Format-DnsRecord -Record $ds -Section 'Answer'
			}

			return @{
				Status = $check.Status
				Details = @($check.Details)
				DnskeyRecords = $formattedDnskeys
				DsRecords = $formattedDs
			}
		}
		catch {
			Write-MyCatchAudit -Source 'Resolve-DnsIterative: ValidateDnssecResponse failed' -ErrorRecord $_
			return @{
				Status = 'Indeterminate'
				Details = @("DNSSEC validation error: $($_.Exception.Message)")
			}
		}
	}

	$fqdn = $Name.TrimEnd('.').ToLower()

	# If DoT or DoH specified, perform direct recursive query (not iterative)
	if ($DoT -or $DoH) {
		Write-Verbose -Message "Using encrypted transport - delegating iteration to resolver"

		$tlsInfo = $null
		try {
			# New-DnsQueryPacket/ConvertFrom-DnsWireBuffer moved inside this try 2026-09-15 (found
			# unguarded during the try/catch coverage audit) - a malformed packet here is the same kind
			# of transport-path failure as the DoH/DoT query below, and the existing catch already
			# reports it as BailOut via the same Reason shape.
			$queryBytes = New-DnsQueryPacket -name $fqdn -type $TypeCode -DoBit
			$queryPacket = ConvertFrom-DnsWireBuffer -bytes $queryBytes

			if ($DoH) {
				$client = [DnsDohClient]::new($DoH)
				$client.TimeoutSeconds = $DoHTimeoutSeconds
				$client.RequireRevocationStatus = [bool]$RequireRevocationStatus
				try { $resp = $client.Query($queryPacket) }
				finally { $tlsInfo = $client.TlsInfo }
				$serverInfo = $DoH
			} else {
				# Parse DoT server:port
				$dotHost = $DoT
				# [addr] with no port: strip the brackets (they were only stripped when a port followed, so the connect used the literal '[addr]').
				if ($DoT -match '^\[([^\]]+)\]$') {
					$dotHost = $Matches[1]
				}
				$dotPort = 853
				if ($DoT -match '^\[([^\]]+)\]:(\d+)$') {
					$dotHost = $Matches[1]
					$dotPort = [int]$Matches[2]
				} elseif ($DoT -match '^([^:]+):(\d+)$' -and $DoT -notmatch ':.*:') {
					$dotHost = $Matches[1]
					$dotPort = [int]$Matches[2]
				}
				$client = [DnsDotClient]::new($dotHost, $dotPort)
				$client.RequireRevocationStatus = [bool]$RequireRevocationStatus
				try { $resp = $client.Query($queryPacket) }
				finally { $tlsInfo = $client.TlsInfo }
				$serverInfo = "${dotHost}:${dotPort}"
			}

			Write-DnsTlsDetail -TlsInfo $tlsInfo
			$rawResult = [pscustomobject]@{
				Status   = 'Final'
				Response = $resp
				Reason   = "Answer from $serverInfo"
			}
			if ($tlsInfo) { $rawResult | Add-Member -NotePropertyName 'Tls' -NotePropertyValue $tlsInfo -Force }
			return (ReturnResult -RawResult $rawResult)
		}
		catch {
			$rawResult = [pscustomobject]@{
				Status = 'BailOut'
				Reason = "Transport error: $($_.Exception.Message)"
			}
			Write-DnsTlsDetail -TlsInfo $tlsInfo
			if ($tlsInfo) { $rawResult | Add-Member -NotePropertyName 'Tls' -NotePropertyValue $tlsInfo -Force }
			return (ReturnResult -RawResult $rawResult)
		}
	}

	# Randomize server order for load distribution, then deduplicate
	$currentServers = $RootServers | Sort-Object { Get-Random } | Select-Object -Unique
	$visitedServerSets = New-Object System.Collections.Generic.HashSet[string]
	# The zone the current servers were reached for; referrals and answer data are judged against it.
	$currentZone = ''
	# Shared by all nameserver lookups of this resolution.
	$queryBudget = @{ Queries = 100 }
	# The delegation being followed, for trying further nameserver names when its servers all fail.
	$delegation = $null

	$maxIterations = 40
	$iteration = 0

	# Captures the most recent per-server failure (e.g. a malformed-packet parse exception from
	# ConvertFrom-DnsPacket) so it can be surfaced in the eventual BailOut's Reason instead of only
	# reaching -Verbose/Write-MyCatchAudit - added 2026-09-15 after confirming the low-level DNS wire
	# parsers (DnsBinaryReader, DnsPacket, etc.) already throw specific, useful messages ("DNS name
	# compression loop detected at offset 42") that were being silently dropped by the catch below once
	# every server in the set had failed, leaving the caller with only a generic "Max iterations
	# reached" / "Server-set cycle detected" and no way to tell WHY without re-running with -Verbose.
	$lastServerError = $null

	while ($iteration++ -lt $maxIterations)
	{
		$setKey = ($currentServers -join ',')
		if ($currentZone)
		{$setKey = '{0} {1}' -f $currentZone, $setKey}
		if ($visitedServerSets.Contains($setKey)) {
			$reason = "Server-set cycle detected: $setKey"
			if ($lastServerError) { $reason += " (last error: $lastServerError)" }
			$rawResult = [pscustomobject]@{
				Status = 'BailOut'
				Reason = $reason
			}
			return (ReturnResult -RawResult $rawResult)
		}
		[void]$visitedServerSets.Add($setKey)

		$moved = $false
		foreach ($server in @(Get-DnsServerOrder -Server $currentServers))
		{
			try
			{
				Write-Verbose -Message "Querying $server for $fqdn (type $TypeDisplay)"

				$query = New-DnsQueryPacket -name $fqdn -type $TypeCode -DoBit -NoRecursion
				$bytes = Invoke-DnsUdpQuery -server $server -query $query
				$resp  = ConvertFrom-DnsPacket -packet $bytes

				If (2 -band ($env:MyFunctionTraceEnabled -as [Int]))
				{Write-MyFunctionTrace -Detail ('Query:[{0} {1}] Server:[{2}] Reply:[rcode={3} answers={4} authority={5} additional={6}]' -f $fqdn, $TypeDisplay, $server, ($resp.Header.Flags -band 0x000F), @($resp.Answers).Count, @($resp.Authority).Count, @($resp.Additional).Count)}

				if ($resp.Answers -and @($resp.Answers).Count -gt 0) {
					# Only records this server is entitled to give for the name are kept (see Select-DnsAnswer).
					$selection = Select-DnsAnswer -Answers @($resp.Answers) -QueryName $fqdn -Type $TypeCode -Zone $currentZone
					# Refilled in place so the packet keeps its own list object (assigning an array also converts, on 5.1 and 7).
					$list = $resp.Answers
					if ($list -is [System.Collections.IList] -and -not $list.IsFixedSize) {
						$list.Clear()
						foreach ($rr in $selection.Records)
						{$null = $list.Add($rr)}
					}
					else
					{$resp.Answers = $selection.Records}

					if ($selection.Records.Count -gt 0) {
						$cnameRecords = @($selection.Records | Where-Object { $_.Type -eq 5 })

						# A CNAME without data for its target: resolve the target and join the two answers.
						if (-not $selection.HasData -and $cnameRecords.Count -gt 0 -and $TypeCode -notin @(43, 46, 47, 48, 50)) {
							Write-Verbose -Message "Following CNAME: $fqdn -> $($selection.FinalName)"

							$cnameResult = Resolve-DnsIterative -name $selection.FinalName -type $TypeCode -RootServers $RootServers -Trace:$Trace -UseGlueOnly:$UseGlueOnly -Depth ($Depth + 1) -FromReply -Raw

							if ($cnameResult.Status -eq 'Final') {
								# Combine the CNAME chain with the final answer
								$combinedAnswers = @($selection.Records) + @($cnameResult.Response.Answers)
								$cnameResult.Response.Answers = $combinedAnswers
								# This hop's denial records and signatures (a wildcard CNAME proof lives there) are kept for validation.
								$carried = @($resp.Authority | Where-Object { $_.Type -in 46, 47, 50 })
								$already = $cnameResult.Response.PSObject.Properties['CarriedAuthority']
								if ($already) { $carried += @($already.Value) }
								$cnameResult.Response | Add-Member -NotePropertyName 'CarriedAuthority' -NotePropertyValue $carried -Force
								$cnameResult.Reason = "CNAME chain resolved via $server"
							}

							$rawResult = $cnameResult
							return (ReturnResult -RawResult $rawResult)
						}

						$rawResult = [pscustomobject]@{
							Status   = 'Final'
							Response = $resp
							Reason   = "Answer found from $server"
						}
						return (ReturnResult -RawResult $rawResult)
					}

					$lastServerError = "the answer section held nothing for $fqdn (from $server)"
				}

				# 0.8: an answer with no records is not always a referral. Two shapes end the resolution:
				#   - a definitive negative: RCODE 3 (NXDOMAIN), or NOERROR with an SOA in Authority and no referral
				#     (NODATA - the name exists, not this type);
				#   - a server fault (SERVFAIL / REFUSED / FORMERR / NOTIMP): this server cannot answer, try
				#     the next one rather than treat the reply as an answer.
				$rcode = [int]($resp.Header.Flags -band 0x000F)
				# The OPT record adds the upper 8 bits of the response code; any extended code (BADVERS and the like) is a server fault.
				if ($resp.PSObject.Properties['Opt'] -and $null -ne $resp.Opt -and [int]$resp.Opt.ExtendedRcode -ne 0)
				{$rcode = ([int]$resp.Opt.ExtendedRcode * 16) + $rcode}
				$authNs = @($resp.Authority | Where-Object { $_.Type -eq 2 })
				$authSoa = @($resp.Authority | Where-Object { $_.Type -eq 6 })
				if ($rcode -in 1, 2, 4, 5 -or $rcode -ge 16) {
					$lastServerError = "server returned RCODE $rcode (from $server)"
					Write-Verbose -Message "Resolve-DnsIterative: $lastServerError - trying next server"
					continue
				}
				# Only a referral that moves down towards the name is followed.
				$referral = Select-DnsReferral -Response $resp -QueryName $fqdn -Zone $currentZone
				if ($rcode -eq 3 -or ($authSoa.Count -gt 0 -and $null -eq $referral)) {
					$negative = if ($rcode -eq 3) { 'NXDOMAIN' } else { 'NODATA' }
					$rawResult = [pscustomobject]@{
						Status   = 'Final'
						Response = $resp
						Reason   = "Answer found from $server"
						Negative = $negative
					}
					return (ReturnResult -RawResult $rawResult)
				}

				if ($null -eq $referral) {
					if ($authNs.Count -gt 0)
					{$lastServerError = "referral does not lead from '$currentZone' towards $fqdn (from $server)"}
					continue
				}

				# In-domain or sibling glue; else resolve some of the nameserver names; other glue only when none resolves.
				$nextServers = @($referral.Glue)
				$nsState = @{ Seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' }
				foreach ($address in $nextServers)
				{$null = $nsState.Seen.Add($address)}
				if ($nextServers.Count -eq 0) {
					$nextServers = @(Resolve-DnsNameserverSet -NsNames $referral.NsNames -BootstrapServers $RootServers -Budget $queryBudget -State $nsState -UseGlueOnly:$UseGlueOnly -Trace:$Trace)
				}
				if ($nextServers.Count -eq 0)
				{$nextServers = @($referral.OtherGlue)}

				if ($nextServers.Count -gt 0) {
					$currentServers = $nextServers
					$currentZone = $referral.Zone
					$delegation = @{ NsNames = $referral.NsNames; State = $nsState }
					$moved = $true
					break
				}
			}
			catch {
				# Moving on to the next server is correct - one unreachable nameserver must not end
				# the resolution. But a TOTALLY empty catch also swallows genuine faults (a null
				# reference, a typo in a property name), which then present as "no servers
				# responded" with nothing anywhere to say otherwise. Verbose keeps the control
				# flow identical while leaving a trail when every server appears to fail.
				$lastServerError = "$($_.Exception.Message) (from $server)"
				If (2 -band ($env:MyFunctionTraceEnabled -as [Int]))
				{Write-MyFunctionTrace -Detail ('Query:[{0} {1}] Server:[{2}] Failed:[{3}]' -f $fqdn, $TypeDisplay, $server, $_.Exception.Message)}
				Write-Verbose -Message ('Resolve-DnsIterative: server query failed, trying next: {0}' -f $_.Exception.Message)
				Write-MyCatchAudit -Source 'Resolve-DnsIterative: one nameserver in the candidate set failed to query - trying the next one is correct, but this leaves a trail for the every-server-fails case' -ErrorRecord $_
			}
		}

		# Every server failed: try the delegation's remaining nameserver names.
		if (-not $moved -and $null -ne $delegation) {
			$more = @(Resolve-DnsNameserverSet -NsNames $delegation.NsNames -BootstrapServers $RootServers -Budget $queryBudget -State $delegation.State -UseGlueOnly:$UseGlueOnly -Trace:$Trace)
			if ($more.Count -gt 0)
			{$currentServers = $more}
		}
	}

	$reason = "Max iterations ($maxIterations) reached"
	if ($lastServerError) { $reason += " (last error: $lastServerError)" }
	$rawResult = [pscustomobject]@{
		Status = 'BailOut'
		Reason = $reason
	}
	return (ReturnResult -RawResult $rawResult)
}
