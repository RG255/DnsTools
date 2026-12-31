class DnsDotClient {
	[string] $Server
	[int]    $Port
	[int]    $TimeoutMs = 5000

	# $true makes a certificate whose revocation status cannot be determined fail the connection (a revoked one always does).
	[bool]   $RequireRevocationStatus = $false

	# One deadline for the whole query (connect, handshake, send and every read): started by Query().
	hidden [System.Diagnostics.Stopwatch] $Clock = $null

	# Server certificate details of the last query: Subject, Issuer, NotAfter, Protocol, RevocationStatus, RevocationNote.
	[object] $TlsInfo = $null

	DnsDotClient([string]$server, [int]$port = 853)
	{
		$this.Server = $server
		$this.Port   = $port
	}

	# Reads exactly $count bytes. A TLS read can return fewer, and 0 means the peer closed the connection -
	# the old loop spun forever on 0.
	hidden [byte[]] ReadExact([System.IO.Stream]$stream, [int]$count)
	{
		$buf = New-Object -TypeName byte[] -ArgumentList $count
		$got = 0
		while ($got -lt $count)
		{
			if ($null -ne $this.Clock -and $stream.CanTimeout)
			{
				$left = $this.TimeoutMs - $this.Clock.ElapsedMilliseconds
				if ($left -le 0)
				{throw "the DNS response did not arrive within $($this.TimeoutMs) ms"}
				$stream.ReadTimeout = [int]$left
			}
			$n = $stream.Read($buf, $got, $count - $got)
			if ($n -le 0)
			{throw 'connection closed before the full DNS response arrived'}
			$got += $n
		}
		return $buf
	}

	# Flattens the helper's record of the handshake (and the negotiated protocol, when the stream is known) for the result object.
	hidden [object] DescribeTls([object]$check, [object]$ssl)
	{
		$last = $check.Last
		if ($null -eq $last)
		{return $null}
		$protocol = ''
		if ($null -ne $ssl)
		{$protocol = [string]$ssl.SslProtocol}
		return [pscustomobject]@{
			Subject          = $last.Subject
			Issuer           = $last.Issuer
			NotAfter         = $last.NotAfter
			Protocol         = $protocol
			RevocationStatus = $last.RevocationStatus
			RevocationNote   = $last.RevocationNote
		}
	}

	[DnsPacket] Query([DnsPacket]$packet)
	{
		$queryBytes = $packet.ToArray()
		$tcp = $null
		$ssl = $null
		$check = $null
		$this.TlsInfo = $null
		$this.Clock = [System.Diagnostics.Stopwatch]::StartNew()

		try {
			$target = New-DnsTcpClient -Server $this.Server
			$tcp = $target.Client
			$pending = $tcp.BeginConnect($target.Address, $this.Port, $null, $null)
			if (-not $pending.AsyncWaitHandle.WaitOne($this.TimeoutMs))
			{throw "connect to $($this.Server):$($this.Port) timed out after $($this.TimeoutMs) ms"}
			$tcp.EndConnect($pending)
			$tcp.ReceiveTimeout = $this.TimeoutMs
			$tcp.SendTimeout = $this.TimeoutMs

			# The platform's validation decides (chain to a trusted root, name matches $this.Server, not expired); the callback
			# only adds the revocation policy and records the certificate. TLS 1.2 / 1.3 only, never the system default.
			$check = New-DnsTlsCertificateCheck
			$check.FailOnUnknownRevocation = $this.RequireRevocationStatus
			$ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList $tcp.GetStream(), $false, $check.SslCallback
			$left = [int][Math]::Max(1, $this.TimeoutMs - $this.Clock.ElapsedMilliseconds)
			$ssl.ReadTimeout = $left
			$ssl.WriteTimeout = $left
			# The handshake is bounded by the overall deadline: its reads restart the socket timeout, so wait on the task and close the socket when time is up.
			$handshake = $ssl.AuthenticateAsClientAsync($this.Server, $null, (Get-DnsTlsProtocolSet), $true)
			$left = [int][Math]::Max(1, $this.TimeoutMs - $this.Clock.ElapsedMilliseconds)
			if (-not ([System.IAsyncResult]$handshake).AsyncWaitHandle.WaitOne($left))
			{
				$tcp.Close()
				throw "the TLS handshake with $($this.Server):$($this.Port) did not finish within $($this.TimeoutMs) ms"
			}
			$handshake.GetAwaiter().GetResult()
			$this.TlsInfo = $this.DescribeTls($check, $ssl)

			$lenBytes = [BitConverter]::GetBytes([uint16]$queryBytes.Length)
			if ([BitConverter]::IsLittleEndian)
			{[Array]::Reverse($lenBytes)}

			$ssl.Write($lenBytes, 0, 2)
			$ssl.Write($queryBytes, 0, $queryBytes.Length)
			$ssl.Flush()

			$lenBuf = $this.ReadExact($ssl, 2)
			if ([BitConverter]::IsLittleEndian)
			{[Array]::Reverse($lenBuf)}
			$respLen = [int][BitConverter]::ToUInt16($lenBuf, 0)
			if ($respLen -lt 12)
			{throw "invalid DNS response length $respLen"}

			$resp = $this.ReadExact($ssl, $respLen)
			# Same acceptance rule as the UDP and TCP paths: matching ID, QR set, and the question we asked.
			if (-not (Test-DnsReplyMatch -Query $queryBytes -Reply $resp))
			{throw 'response does not match the query (ID / QR / question)'}
			return [DnsPacket]::Parse($resp)
		}
		catch {
			$text = Resolve-DnsClientError -Exception $_.Exception
			if ($null -ne $check)
			{
				# A rejected certificate: say why (revoked, status unknown and required, not accepted) and keep what was seen.
				if ($check.Last)
				{$this.TlsInfo = $this.DescribeTls($check, $null)}
				if ($check.FailureReason)
				{$text = "$($check.FailureReason) ($text)"}
			}
			throw "DoT query failed: $text"
		}
		finally {
			if ($null -ne $ssl)
			{$ssl.Dispose()}
			if ($null -ne $tcp)
			{$tcp.Close()}
		}
	}
}
