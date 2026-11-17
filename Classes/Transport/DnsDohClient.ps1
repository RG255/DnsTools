class DnsDohClient {
	[string] $Endpoint
	[int]    $TimeoutSeconds = 10

	# One HttpClient shared by all queries (a chain walk issues dozens; per-query clients cost a TCP + TLS handshake each).
	# Must stay [object]: 5.1 cannot resolve [System.Net.Http.HttpClient] at class parse time.
	static [object] $SharedClient = $null

	DnsDohClient([string]$endpoint)
	{$this.Endpoint = $endpoint}

	[DnsPacket] Query([DnsPacket]$packet)
	{
		$queryBytes = $packet.ToArray()
		$content = $null
		$request = $null
		$response = $null

		try {
			# Queries carry the DNS wire format and must never travel in clear text.
			if ($this.Endpoint -notmatch '^https://')
			{throw 'the DoH endpoint must be an https:// URL'}

			if ($null -eq [DnsDohClient]::SharedClient)
			{
				# 5.1 does not load System.Net.Http by default (7 does).
				Add-Type -AssemblyName System.Net.Http
				$client = New-Object -TypeName System.Net.Http.HttpClient
				$client.Timeout = [TimeSpan]::FromSeconds($this.TimeoutSeconds)
				# RFC 8484: some servers insist on an explicit Accept for the wire format.
				$null = $client.DefaultRequestHeaders.Accept.ParseAdd('application/dns-message')
				[DnsDohClient]::SharedClient = $client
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

			$response = ([DnsDohClient]::SharedClient).SendAsync($request).Result
			if (-not $response.IsSuccessStatusCode)
			{throw (Get-DnsDohHttpFailureMessage -StatusCode ([string]$response.StatusCode) -IsCore $isCore)}

			$respBytes = $response.Content.ReadAsByteArrayAsync().Result
			# Same acceptance rule as the UDP and TCP paths: matching ID, QR set, and the question we asked.
			if (-not (Test-DnsReplyMatch -Query $queryBytes -Reply $respBytes))
			{throw 'response does not match the query (ID / QR / question)'}
			return [DnsPacket]::Parse($respBytes)
		}
		catch {
			throw "DoH query failed: $($_.Exception.Message)"
		}
		finally {
			if ($null -ne $response)
			{$response.Dispose()}
			if ($null -ne $request)
			{$request.Dispose()}
			if ($null -ne $content)
			{$content.Dispose()}
		}
	}
}
