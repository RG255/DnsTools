class DnsDohClient {
	[string] $Endpoint

	# Per-request time limit, applied to each query (not to the shared client).
	[int]    $TimeoutSeconds = 10

	# $true makes a certificate whose revocation status cannot be determined fail the query (a revoked one always does).
	[bool]   $RequireRevocationStatus = $false

	# Server certificate details of the last query: Subject, Issuer, NotAfter, Protocol, RevocationStatus, RevocationNote.
	[object] $TlsInfo = $null

	# One HttpClient per certificate policy, shared by all queries with that policy (a chain walk issues dozens; per-query
	# clients cost a TCP + TLS handshake each). The policy is fixed when the client is made, so a query cannot change it
	# under another. Must stay [object]: 5.1 cannot resolve [System.Net.Http.HttpClient] at class parse time.
	static [object] $SharedClient = $null
	static [object] $StrictClient = $null

	# The certificate-check helper wired into each client's handler ($null when the client was supplied from outside, or the
	# platform's handler cannot take a certificate callback).
	static [object] $SharedCheck = $null
	static [object] $StrictCheck = $null

	static [object] $PoolLock = [object]::new()

	# Test seam: a script block that takes the handler and returns the certificate check (or throws). $null in production, where
	# New-DnsTlsCertificateCheck is called. A class method on 5.1 cannot see a function mocked in module scope, hence the member.
	static [object] $CheckFactory = $null

	DnsDohClient([string]$endpoint)
	{$this.Endpoint = $endpoint}

	[DnsPacket] Query([DnsPacket]$packet)
	{
		$queryBytes = $packet.ToArray()
		$content = $null
		$request = $null
		$response = $null
		$cts = $null
		$this.TlsInfo = $null
		$check = $null
		$before = 0

		try {
			# Queries carry the DNS wire format and must never travel in clear text.
			if ($this.Endpoint -notmatch '^https://')
			{throw 'the DoH endpoint must be an https:// URL'}

			$strict = $this.RequireRevocationStatus
			$http = $null
			[System.Threading.Monitor]::Enter([DnsDohClient]::PoolLock)
			try
			{
				$http = [DnsDohClient]::SharedClient
				$check = [DnsDohClient]::SharedCheck
				if ($strict)
				{
					$http = [DnsDohClient]::StrictClient
					$check = [DnsDohClient]::StrictCheck
				}

				if ($null -eq $http)
				{
					# 5.1 does not load System.Net.Http by default (7 does).
					Add-Type -AssemblyName System.Net.Http

					# The handler carries the TLS policy: TLS 1.2 / 1.3 only, and the certificate callback (revocation + details).
					# HttpClientHandler.SslProtocols exists on PowerShell 7 and on .NET Framework 4.7.2+; where it does not, the
					# platform default stays in force.
					$handler = New-Object -TypeName System.Net.Http.HttpClientHandler
					# A DoH endpoint answers directly; a redirect (on 5.1 even to plain HTTP) is never followed.
					$handler.AllowAutoRedirect = $false
					try
					{$handler.SslProtocols = (Get-DnsTlsProtocolSet)}
					catch
					{Write-MyCatchAudit -Source 'DnsDohClient: this platform cannot set the TLS protocol list on the HTTP handler - the platform default stays in force' -ErrorRecord $_}

					$check = $null
					try
					{
						if ($null -ne [DnsDohClient]::CheckFactory)
						{$check = & ([DnsDohClient]::CheckFactory) $handler}
						else
						{$check = New-DnsTlsCertificateCheck -HttpHandler $handler}
						$check.FailOnUnknownRevocation = $strict
					}
					catch
					{
						Write-MyCatchAudit -Source 'DnsDohClient: this platform cannot take a certificate callback on the HTTP handler - certificate revocation is NOT checked for DoH' -ErrorRecord $_
						# Strict mode must not fall back to an unchecked connection: drop the handler, send nothing, cache nothing.
						if ($strict)
						{
							$handler.Dispose()
							throw 'this platform cannot attach the certificate check to the DoH connection, so revocation status cannot be verified and -RequireRevocationStatus is set (unsupported platform; use DoT or omit -RequireRevocationStatus)'
						}
						$check = $null
					}

					# The timeout is applied per request below; the client itself must not cut a request short at the first value used.
					$http = New-Object -TypeName System.Net.Http.HttpClient -ArgumentList $handler
					$http.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
					# RFC 8484: some servers insist on an explicit Accept for the wire format.
					$null = $http.DefaultRequestHeaders.Accept.ParseAdd('application/dns-message')
					if ($strict)
					{
						[DnsDohClient]::StrictCheck = $check
						[DnsDohClient]::StrictClient = $http
					}
					if (-not $strict)
					{
						[DnsDohClient]::SharedCheck = $check
						[DnsDohClient]::SharedClient = $http
					}
				}
			}
			finally
			{[System.Threading.Monitor]::Exit([DnsDohClient]::PoolLock)}

			# A handshake recorded after this point belongs to this query.
			if ($null -ne $check)
			{$before = $check.Sequence}

			$content = New-Object -TypeName System.Net.Http.ByteArrayContent -ArgumentList (,$queryBytes)
			$content.Headers.ContentType = 'application/dns-message'

			# PowerShell 7 (.NET Core) can speak HTTP/2, which some resolvers (Quad9) require: ask for 2.0 but allow falling back to
			# 1.1 so HTTP/1.1-only endpoints still work. 5.1 (.NET Framework) is HTTP/1.1 only and has no version policy property.
			$isCore = ($global:PSVersionTable.PSEdition -eq 'Core')
			$method = New-Object -TypeName System.Net.Http.HttpMethod -ArgumentList 'POST'
			$request = New-Object -TypeName System.Net.Http.HttpRequestMessage -ArgumentList $method, $this.Endpoint
			$request.Content = $content
			if ($isCore)
			{
				$request.Version = [Version]'2.0'
				# HttpVersionPolicy.RequestVersionOrLower, as an integer: the enum type does not exist on 5.1.
				$request.VersionPolicy = 0
			}

			# Per-request limit. GetAwaiter().GetResult() rethrows the real exception; .Result would bury it in an AggregateException.
			$cts = New-Object -TypeName System.Threading.CancellationTokenSource
			$cts.CancelAfter([int]($this.TimeoutSeconds * 1000))
			try
			{$response = $http.SendAsync($request, $cts.Token).GetAwaiter().GetResult()}
			catch
			{
				if ($cts.IsCancellationRequested)
				{throw "the DoH request timed out after $($this.TimeoutSeconds) seconds"}
				throw
			}

			if ($null -ne $check)
			{
				$authority = ([System.Uri]$this.Endpoint).Authority
				$seen = $check.GetInfo($authority)
				if ($null -ne $seen)
				{
					$this.TlsInfo = [pscustomobject]@{
						Subject          = $seen.Subject
						Issuer           = $seen.Issuer
						NotAfter         = $seen.NotAfter
						Protocol         = ''
						RevocationStatus = $seen.RevocationStatus
						RevocationNote   = $seen.RevocationNote
					}
					# A connection kept from an earlier, lenient query is checked again against THIS query's policy.
					if ($this.RequireRevocationStatus -and $seen.RevocationStatus -eq 'Unknown')
					{throw "the server certificate's revocation status could not be determined and unknown status is set to fail"}
				}
			}

			if (-not $response.IsSuccessStatusCode)
			{throw (Get-DnsDohHttpFailureMessage -StatusCode ([string]$response.StatusCode) -IsCore $isCore)}

			$respBytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
			# Same acceptance rule as the UDP and TCP paths: matching ID, QR set, and the question we asked.
			if (-not (Test-DnsReplyMatch -Query $queryBytes -Reply $respBytes))
			{throw 'response does not match the query (ID / QR / question)'}
			return [DnsPacket]::Parse($respBytes)
		}
		catch {
			$text = Resolve-DnsClientError -Exception $_.Exception
			if ($null -ne $check)
			{
				# A rejected certificate: say why (revoked, status unknown and required, not accepted) and keep what was seen.
				# Only a handshake with this endpoint made during this query counts.
				$seen = $null
				if ($this.Endpoint -match '^https://')
				{$seen = $check.GetInfo(([System.Uri]$this.Endpoint).Authority)}
				if ($null -ne $seen -and $seen.Sequence -gt $before)
				{
					if ($null -eq $this.TlsInfo)
					{
						$this.TlsInfo = [pscustomobject]@{
							Subject          = $seen.Subject
							Issuer           = $seen.Issuer
							NotAfter         = $seen.NotAfter
							Protocol         = ''
							RevocationStatus = $seen.RevocationStatus
							RevocationNote   = $seen.RevocationNote
						}
					}
					if ($seen.RevocationStatus -in 'Revoked', 'Rejected' -or ($this.RequireRevocationStatus -and $seen.RevocationStatus -eq 'Unknown'))
					{$text = "$($seen.RevocationNote) ($text)"}
				}
			}
			throw "DoH query failed: $text"
		}
		finally {
			if ($null -ne $cts)
			{$cts.Dispose()}
			if ($null -ne $response)
			{$response.Dispose()}
			if ($null -ne $request)
			{$request.Dispose()}
			if ($null -ne $content)
			{$content.Dispose()}
		}
	}
}
