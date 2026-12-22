class DnsBinaryWriter {
	[System.Collections.Generic.List[byte]] $Buffer

	DnsBinaryWriter()
	{$this.Buffer = [System.Collections.Generic.List[byte]]::new()}

	[void]WriteByte([byte]$b)
	{$this.Buffer.Add($b)}

	[void]WriteBytes([byte[]]$bytes)
	{$this.Buffer.AddRange($bytes)}

	[void]WriteUInt8([byte]$value)
	{$this.Buffer.Add($value)}

	[void]WriteUInt16BE([uint16]$value)
	{
		$bytes = [BitConverter]::GetBytes($value)
		if ([BitConverter]::IsLittleEndian)
		{[Array]::Reverse($bytes)}
		$this.Buffer.AddRange($bytes)
	}

	[void]WriteUInt32BE([uint32]$value)
	{
		$bytes = [BitConverter]::GetBytes($value)
		if ([BitConverter]::IsLittleEndian)
		{[Array]::Reverse($bytes)}
		$this.Buffer.AddRange($bytes)
	}

	[void]WriteName([string]$name)
	{
		if ([string]::IsNullOrWhiteSpace($name))
		{
			$this.Buffer.Add(0)
			return
		}

		$labels = [DnsBinaryWriter]::SplitName($name)
		foreach ($label in $labels)
		{
			$bytes = [DnsBinaryWriter]::LabelBytes([string]$label)
			if ($bytes.Length -gt 63) { throw "DNS label longer than 63 octets: $label" }
			$this.Buffer.Add([byte]$bytes.Length)
			$this.Buffer.AddRange($bytes)
		}

		$this.Buffer.Add(0)
	}

	# Splits a presentation-format name into its labels at every UNESCAPED dot (RFC 4343: '\.' is a dot inside a label,
	# '\\' a backslash, '\DDD' a byte). Trailing dots (the root) yield no label; the root itself yields an empty array.
	static [string[]] SplitName([string]$name)
	{
		$labels = New-Object -TypeName 'System.Collections.Generic.List[string]'
		if ([string]::IsNullOrEmpty($name))
		{return [string[]]@()}
		$sb = New-Object -TypeName System.Text.StringBuilder
		$i = 0
		while ($i -lt $name.Length)
		{
			$c = $name[$i]
			if ($c -eq [char]'\' -and ($i + 1) -lt $name.Length)
			{
				[void]$sb.Append($c)
				[void]$sb.Append($name[$i + 1])
				$i += 2
				continue
			}
			if ($c -eq [char]'.')
			{
				$labels.Add($sb.ToString())
				[void]$sb.Clear()
				$i++
				continue
			}
			[void]$sb.Append($c)
			$i++
		}
		$labels.Add($sb.ToString())
		while ($labels.Count -gt 0 -and $labels[$labels.Count - 1].Length -eq 0)
		{$labels.RemoveAt($labels.Count - 1)}
		return $labels.ToArray()
	}

	# The wire bytes of ONE presentation-format label: '\DDD' (decimal), '\x' (the character x) and plain characters;
	# A-Z is lower-cased, any other non-ASCII character becomes '?'.
	static [byte[]] LabelBytes([string]$label)
	{
		$out = New-Object -TypeName 'System.Collections.Generic.List[byte]'
		$i = 0
		while ($i -lt $label.Length)
		{
			$c = $label[$i]
			$v = -1
			if ($c -eq [char]'\' -and ($i + 1) -lt $label.Length)
			{
				if (($i + 3) -lt $label.Length -and $label.Substring($i + 1, 3) -match '^[0-9]{3}$' -and [int]$label.Substring($i + 1, 3) -le 255)
				{
					$v = [int]$label.Substring($i + 1, 3)
					$i += 4
				}
				else
				{
					$v = 63
					if ([int]$label[$i + 1] -le 127) { $v = [int]$label[$i + 1] }
					$i += 2
				}
			}
			else
			{
				$v = 63
				if ([int]$c -le 127) { $v = [int]$c }
				$i++
			}
			if ($v -ge 65 -and $v -le 90)
			{$v += 32}
			$out.Add([byte]$v)
		}
		return $out.ToArray()
	}

	# The uncompressed, lower-cased wire form of a presentation-format name (the canonical form for signing and NSEC3).
	static [byte[]] NameToWire([string]$name)
	{
		$out = New-Object -TypeName 'System.Collections.Generic.List[byte]'
		foreach ($label in [DnsBinaryWriter]::SplitName($name))
		{
			$bytes = [DnsBinaryWriter]::LabelBytes([string]$label)
			if ($bytes.Length -gt 63)
			{throw "DNS label longer than 63 octets: $label"}
			$out.Add([byte]$bytes.Length)
			$out.AddRange($bytes)
		}
		$out.Add(0)
		return $out.ToArray()
	}

	[void]WriteOptRecord([switch]$DoBit)
	{
		$this.WriteByte(0x00)
		$this.WriteUInt16BE(41)
		# 1232 octets: the size that avoids IP fragmentation (DNS flag day 2020); a longer answer is retried over TCP.
		$this.WriteUInt16BE(1232)
		$this.WriteByte(0x00)
		$this.WriteByte(0x00)
		$flags = if ($DoBit)
		{0x8000}
		else
		{0x0000}
		$this.WriteUInt16BE([uint16]$flags)
		$this.WriteUInt16BE(0)
	}

	[byte[]] ToArray()
	{return $this.Buffer.ToArray()}
}
