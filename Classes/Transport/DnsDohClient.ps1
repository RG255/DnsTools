class DnsDohClient {
	[string] $Endpoint

	# Per-request time limit, applied to each query (not to the shared client).
	[int]    $TimeoutSeconds = 10

	# $true makes a certificate whose revocation status cannot be determined fail the query (a revoked one always does).
	[bool]   $RequireRevocationStatus = $false

	# Server certificate details of the last query: Subject, Issuer, NotAfter, Protocol, RevocationStatus, RevocationNote.
	[object] $TlsInfo = $null

	# One HttpClient shared by all queries (a chain walk issues dozens; per-query clients cost a TCP + TLS handshake each).
	# Must stay [object]: 5.1 cannot resolve [System.Net.Http.HttpClient] at class parse time.
	static [object] $SharedClient = $null

	# The certificate-check helper wired into SharedClient's handler ($null when the client was supplied from outside, or the
	# platform's handler cannot take a certificate callback).
	static [object] $SharedCheck = $null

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

		try {
			# Queries carry the DNS wire format and must never travel in clear text.
			if ($this.Endpoint -notmatch '^https://')
			{throw 'the DoH endpoint must be an https:// URL'}

			if ($null -eq [DnsDohClient]::SharedClient)
			{
				# 5.1 does not load System.Net.Http by default (7 does).
				Add-Type -AssemblyName System.Net.Http

				# The handler carries the TLS policy: TLS 1.2 / 1.3 only, and the certificate callback (revocation + details).
				# HttpClientHandler.SslProtocols exists on PowerShell 7 and on .NET Framework 4.7.2+; where it does not, the
				# platform default stays in force.
				$handler = New-Object -TypeName System.Net.Http.HttpClientHandler
				try
				{$handler.SslProtocols = (Get-DnsTlsProtocolSet)}
				catch
				{Write-MyCatchAudit -Source 'DnsDohClient: this platform cannot set the TLS protocol list on the HTTP handler - the platform default stays in force' -ErrorRecord $_}

				$check = $null
				try
				{
					$check = New-DnsTlsCertificateCheck -HttpHandler $handler
				}
				catch
				{
					Write-MyCatchAudit -Source 'DnsDohClient: this platform cannot take a certificate callback on the HTTP handler - certificate revocation is NOT checked for DoH' -ErrorRecord $_
					$check = $null
				}

				# The timeout is applied per request below; the client itself must not cut a request short at the first value used.
				$client = New-Object -TypeName System.Net.Http.HttpClient -ArgumentList $handler
				$client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
				# RFC 8484: some servers insist on an explicit Accept for the wire format.
				$null = $client.DefaultRequestHeaders.Accept.ParseAdd('application/dns-message')
				[DnsDohClient]::SharedCheck = $check
				[DnsDohClient]::SharedClient = $client
			}

			$check = [DnsDohClient]::SharedCheck
			if ($null -ne $check)
			{
				$check.FailOnUnknownRevocation = $this.RequireRevocationStatus
				$check.Reset()
			}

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
			{$response = ([DnsDohClient]::SharedClient).SendAsync($request, $cts.Token).GetAwaiter().GetResult()}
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
			$shared = [DnsDohClient]::SharedCheck
			if ($null -ne $shared)
			{
				# A rejected certificate: say why (revoked, status unknown and required, not accepted) and keep what was seen.
				if ($null -eq $this.TlsInfo -and $shared.Last)
				{
					$this.TlsInfo = [pscustomobject]@{
						Subject          = $shared.Last.Subject
						Issuer           = $shared.Last.Issuer
						NotAfter         = $shared.Last.NotAfter
						Protocol         = ''
						RevocationStatus = $shared.Last.RevocationStatus
						RevocationNote   = $shared.Last.RevocationNote
					}
				}
				if ($shared.FailureReason)
				{$text = "$($shared.FailureReason) ($text)"}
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
