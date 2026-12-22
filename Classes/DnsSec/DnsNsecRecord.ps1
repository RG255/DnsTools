class DnsNsecRecord {
	[string] $NextDomainName
	[int[]]  $Types

	DnsNsecRecord([string]$next,[int[]]$types)
	{
		$this.NextDomainName = $next
		$this.Types          = $types
	}

	static [string] ReadUncompressedName([DnsBinaryReader]$r)
	{
		$labels = New-Object -TypeName System.Collections.Generic.List[string]

		while ($true)
		{
			$len = $r.ReadUInt8()
			if ($len -eq 0)
			{break}

			# RDATA names are never compressed (RFC 4034 section 4.1.1), so a pointer octet is invalid here too.
			if ($len -gt 63)
			{throw "Invalid DNS label length $len in NSEC next name"}
			$labelBytes = $r.ReadBytes($len)
			# Presentation format as in DnsBinaryReader.ReadName (RFC 4343): lower case, '\.' and '\\', other unusual bytes as '\DDD'.
			$sb = New-Object -TypeName System.Text.StringBuilder
			foreach ($lb in $labelBytes)
			{
				$v = [int]$lb
				if ($v -ge 65 -and $v -le 90)
				{$v += 32}
				if ($v -eq 0x2E)
				{[void]$sb.Append('\.')}
				elseif ($v -eq 0x5C)
				{[void]$sb.Append('\\')}
				elseif ($v -lt 0x21 -or $v -gt 0x7E)
				{[void]$sb.Append('\' + $v.ToString('000'))}
				else
				{[void]$sb.Append([char]$v)}
			}
			$labels.Add($sb.ToString())
		}

		return ($labels -join '.')
	}

	static [DnsNsecRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$startPos = $r.Position
		$endPos   = $startPos + $len
		$next = ([DnsNsecRecord]::ReadUncompressedName($r)).ToLowerInvariant()
		$typs = New-Object -TypeName System.Collections.Generic.List[int]

		while ($r.Position -lt $endPos)
		{
			$block = $r.ReadUInt8()
			$len   = $r.ReadUInt8()

			if ($len -lt 1 -or $len -gt 32)
			{throw "Invalid NSEC bitmap length: $len"}

			$bits  = $r.ReadBytes($len)

			for ($b = 0; $b -lt $bits.Length; $b++)
			{
				for ($bit = 0; $bit -lt 8; $bit++)
				{
					if ($bits[$b] -band (1 -shl (7-$bit)))
					{$null = $typs.Add($block * 256 + $b*8 + $bit)}
				}
			}
		}

		return [DnsNsecRecord]::new($next, $typs.ToArray())
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteName($this.NextDomainName)

		$byBlock = @{}
		foreach ($t in $this.Types)
		{
			$block  = [int]([math]::Floor($t / 256))
			$offset = $t % 256
			if (-not $byBlock.ContainsKey($block))
			{$byBlock[$block] = New-Object -TypeName System.Collections.Generic.List[int]}
			$null = $byBlock[$block].Add($offset)
		}

		foreach ($kv in $byBlock.GetEnumerator() | Sort-Object -Property Key)
		{
			$block   = [byte]$kv.Key
			$offsets = $kv.Value | Sort-Object
			$maxByte = [int]([math]::Floor(($offsets | Measure-Object -Maximum).Maximum / 8))
			$bitmap  = New-Object -TypeName 'byte[]' -ArgumentList ($maxByte+1)

			foreach ($o in $offsets)
			{
				$b   = [int]([math]::Floor($o / 8))
				$bit = $o % 8
				$bitmap[$b] = $bitmap[$b] -bor (1 -shl (7-$bit))
			}

			$w.WriteUInt8($block)
			$w.WriteUInt8([byte]$bitmap.Length)
			$w.WriteBytes($bitmap)
		}

		return $w.ToArray()
	}
}