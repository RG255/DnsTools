function Invoke-DnsUdpQuery
{
	<#
	.SYNOPSIS
		Sends a DNS query via UDP and returns the response.

	.DESCRIPTION
		Sends a DNS query packet to a server via UDP and waits for the response with timeout.

	.PARAMETER server
		The DNS server IP address to query.

	.PARAMETER query
		The DNS query packet in wire format bytes.

	.PARAMETER port
		The port number to query (default: 53).

	.PARAMETER TimeoutMs
		The timeout in milliseconds (default: 3000).

	.EXAMPLE
		$query = New-DnsQueryPacket -name example.com -type 1
		$reply = Invoke-DnsUdpQuery -server 1.1.1.1 -query $query
		(ConvertFrom-DnsPacket -packet $reply).Answers
		Builds an A query, sends it to a resolver and shows the answer records.
	#>
	param(
		[string]$server,
		[byte[]]$query,
		[int]$port = 53,
		[int]$TimeoutMs = 3000
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	# 0.8: the socket's address family must match the server's. A default (IPv4) UdpClient cannot Connect() to an
	# IPv6 server ("socket is not connected"), so every IPv6 root / glue address failed before sending anything.
	$family = [System.Net.Sockets.AddressFamily]::InterNetwork
	$parsedServer = $null
	if ([System.Net.IPAddress]::TryParse($server, [ref]$parsedServer))
	{$family = $parsedServer.AddressFamily}
	$udp = New-Object -TypeName System.Net.Sockets.UdpClient -ArgumentList $family
	$udp.Client.ReceiveTimeout = $TimeoutMs

	try
	{
		$udp.Connect($server, $port)
		$null = $udp.Send($query, $query.Length)

		$anyAddress = [System.Net.IPAddress]::Any
		if ($family -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6)
		{$anyAddress = [System.Net.IPAddress]::IPv6Any}
		$remote = New-Object -TypeName System.Net.IPEndPoint -ArgumentList ($anyAddress, 0)
		# 0.8: accept only a reply that answers THIS query: same 16-bit ID, QR set, and the same question (name, type,
		# class, compared case-insensitively). Anything else is discarded and the wait continues until the deadline,
		# so a stale or spoofed datagram can neither be parsed as the answer nor end the wait early.
		$deadline = [Diagnostics.Stopwatch]::StartNew()
		$resp = $null
		while ($null -eq $resp)
		{
			if ($deadline.ElapsedMilliseconds -gt $TimeoutMs)
			{throw "DNS query to ${server}:$port timed out after $TimeoutMs ms (no matching reply)"}
			$candidate = $udp.Receive([ref]$remote)
			$isReply = Test-DnsReplyMatch -Query $query -Reply $candidate
			if ($isReply)
			{$resp = $candidate}
			if (-not $isReply)
			{Write-Verbose -Message "Discarded a datagram from $server that does not match the query (ID/question)"}
		}

		# 0.8: TC (truncated, byte 2 bit 0x02) means the UDP answer is incomplete - e.g. a large DNSKEY RRset
		# arrives without its RRSIG. Parsing it as complete made signed zones such as .org look unsigned or
		# bogus. Repeat the query over TCP (RFC 7766) and return that full answer instead.
		if ($resp.Length -ge 4 -and ($resp[2] -band 0x02) -ne 0)
		{
			Write-Verbose -Message "UDP response from $server truncated (TC) - retrying over TCP"
			# One deadline for the whole TCP exchange (connect, send and every read), like the UDP wait above.
			$tcpClock = [Diagnostics.Stopwatch]::StartNew()
			$tcpTarget = New-DnsTcpClient -Server $server
			$tcp = $tcpTarget.Client
			try
			{
				$pending = $tcp.BeginConnect($tcpTarget.Address, $port, $null, $null)
				if (-not $pending.AsyncWaitHandle.WaitOne($TimeoutMs))
				{throw "TCP connect to ${server}:$port timed out after $TimeoutMs ms"}
				$tcp.EndConnect($pending)
				$remaining = [int]([Math]::Max(1, $TimeoutMs - $tcpClock.ElapsedMilliseconds))
				$tcp.ReceiveTimeout = $remaining
				$tcp.SendTimeout = $remaining
				$stream = $tcp.GetStream()

				$frame = New-Object -TypeName byte[] -ArgumentList ($query.Length + 2)
				$frame[0] = [byte](($query.Length -shr 8) -band 0xFF)
				$frame[1] = [byte]($query.Length -band 0xFF)
				[Array]::Copy($query, 0, $frame, 2, $query.Length)
				$stream.Write($frame, 0, $frame.Length)
				$stream.Flush()

				# Read exactly N bytes: a TCP read can return fewer, and 0 means the peer closed.
				$readExact = {
					param([int]$Count)
					$buf = New-Object -TypeName byte[] -ArgumentList $Count
					$got = 0
					while ($got -lt $Count)
					{
						if ($tcpClock.ElapsedMilliseconds -ge $TimeoutMs)
						{throw "TCP DNS response from ${server}:$port did not arrive within $TimeoutMs ms"}
						$tcp.ReceiveTimeout = [int]([Math]::Max(1, $TimeoutMs - $tcpClock.ElapsedMilliseconds))
						$n = $stream.Read($buf, $got, $Count - $got)
						if ($n -le 0)
						{throw "TCP connection to ${server}:$port closed before the full DNS response arrived"}
						$got += $n
					}
					, $buf
				}

				$lenBuf = & $readExact 2
				$respLen = ([int]$lenBuf[0] -shl 8) -bor [int]$lenBuf[1]
				if ($respLen -lt 12)
				{throw "TCP DNS response from ${server}:$port has an invalid length ($respLen)"}
				$tcpReply = [byte[]](& $readExact $respLen)
				# 0.8: the TCP answer must answer THIS query too (ID, QR, question), exactly like a UDP reply.
				if (-not (Test-DnsReplyMatch -Query $query -Reply $tcpReply))
				{throw "TCP DNS response from ${server}:$port does not match the query (ID/question)"}
				return $tcpReply
			}
			finally
			{$tcp.Close()}
		}

		return $resp
	}
	finally
	{$udp.Close()}
}
