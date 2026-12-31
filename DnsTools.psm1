#requires -Version 5.1

Set-StrictMode -Version Latest

# ============================================================
# Load Classes
# ============================================================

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
class DnsBinaryReader {
	[byte[]] $Buffer
	[int]    $Position
	# Reads stop here. The packet length, or the end of the current record's RDATA while it is being parsed.
	[int]    $End

	DnsBinaryReader([byte[]]$buffer)
	{
		$this.Buffer   = $buffer
		$this.Position = 0
		$this.End      = $this.Buffer.Length
	}

	hidden [void]EnsureAvailable([int]$count)
	{
		if ($this.Position + $count -le $this.End)
		{return}
		if ($this.End -lt $this.Buffer.Length)
		{throw 'Attempt to read beyond the end of the record data (RDLENGTH).'}
		throw 'Attempt to read beyond end of DNS packet.'
	}

	[byte] ReadUInt8()
	{
		$this.EnsureAvailable(1)
		$b = $this.Buffer[$this.Position]
		$this.Position++
		return [byte]$b
	}

	[uint16] ReadUInt16BE()
	{
		$this.EnsureAvailable(2)
		$slice = $this.Buffer[$this.Position..($this.Position+1)]
		$this.Position += 2
		if ([BitConverter]::IsLittleEndian)
		{[Array]::Reverse($slice)}
		return [BitConverter]::ToUInt16($slice, 0)
	}

	[uint32] ReadUInt32BE()
	{
		$this.EnsureAvailable(4)
		$slice = $this.Buffer[$this.Position..($this.Position+3)]
		$this.Position += 4
		if ([BitConverter]::IsLittleEndian)
		{[Array]::Reverse($slice)}
		return [BitConverter]::ToUInt32($slice, 0)
	}

	[uint64] ReadUInt64BE()
	{
		$this.EnsureAvailable(8)
		$slice = $this.Buffer[$this.Position..($this.Position+7)]
		$this.Position += 8
		if ([BitConverter]::IsLittleEndian)
		{[Array]::Reverse($slice)}
		return [BitConverter]::ToUInt64($slice, 0)
	}

	[byte[]] ReadBytes([int]$count)
	{
		if ($count -lt 0)
		{throw "Invalid DNS read length: $count"}
		# A zero-length read must NOT use the range below: Position..(Position-1) is a DESCENDING range
		# in PowerShell and returns two bytes, so an empty TXT string / empty RDATA read garbage.
		if ($count -eq 0)
		{return [byte[]]@()}
		$this.EnsureAvailable($count)
		$slice = $this.Buffer[$this.Position..($this.Position + $count - 1)]
		$this.Position += $count
		return $slice
	}

	[string] ReadName()
	{
		$labels = New-Object System.Collections.Generic.List[string]
		$visitedOffsets = New-Object System.Collections.Generic.HashSet[int]

		# We track the current read position separately from $this.Position
		# so that pointer jumps do not overwrite the main reader position.
		$pos = $this.Position

		# Track the final position in the wire format (after compression pointer if any)
		$finalPosition = $null

		# A valid name has at most 127 labels, so it never needs more pointers; without a limit a chain costs quadratic time.
		$pointerCount = 0

		# Octets of the name so far, starting with the terminating root byte.
		$wireLength = 1

		# The part of the name stored here must stay inside the record; a compression pointer leads back into the packet.
		$limit = $this.End

		while ($true)
		{
			# Detect loops BEFORE reading anything at this offset
			if (-not $visitedOffsets.Add($pos)) {
				throw "DNS name compression loop detected at offset $pos"
			}

			# Ensure we can read at least one byte
			if ($pos -ge $limit) {
				throw "DNS name read beyond packet bounds at offset $pos"
			}

			$len = $this.Buffer[$pos]

			# End of name
			if ($len -eq 0) {
				$pos++
				# Only update final position if we haven't encountered a pointer yet
				if ($null -eq $finalPosition) {
					$finalPosition = $pos
				}
				break
			}

			# Compression pointer
			if (($len -band 0xC0) -eq 0xC0) {
				# Need two bytes for a pointer
				if ($pos + 1 -ge $limit) {
					throw "DNS compression pointer truncated at offset $pos"
				}

				$b1 = $this.Buffer[$pos]
				$b2 = $this.Buffer[$pos + 1]

				$pointer = (($b1 -band 0x3F) * 256) + $b2

				if ($pointer -ge $this.Buffer.Length) {
					throw "DNS compression pointer out of bounds: $pointer"
				}

				# RFC 1035 section 4.1.4: a pointer refers to a prior occurrence.
				if ($pointer -ge $pos) {
					throw "DNS compression pointer at offset $pos does not point to earlier data"
				}

				$pointerCount++
				if ($pointerCount -gt 127) {
					throw "DNS name uses more than 127 compression pointers at offset $pos"
				}

				# Set final position to after the 2-byte pointer (only first time)
				if ($null -eq $finalPosition) {
					$finalPosition = $pos + 2
				}

				# Move pos to the pointer target to continue reading the name
				$limit = $this.Buffer.Length
				$pos = $pointer
				continue
			}

			# Normal label
			if ($len -gt 63) {
				throw "Invalid DNS label length $len at offset $pos"
			}

			# Ensure label bytes exist
			if ($pos + 1 + $len -gt $limit) {
				throw "DNS label overruns packet at offset $pos"
			}

			# RFC 1035 section 3.1: a name is at most 255 octets on the wire (length bytes, labels and the root byte),
			# counted over the whole name even when it is assembled from compression pointers.
			$wireLength += ($len + 1)
			if ($wireLength -gt 255) {
				throw "DNS name longer than 255 octets at offset $pos"
			}

			# Extract label
			$labelBytes = $this.Buffer[($pos + 1)..($pos + $len)]
			# Presentation format (RFC 4343): A-Z lower-cased; '.' as '\.', '\' as '\\', bytes outside 0x21-0x7E as '\DDD'.
			# Two different wire labels therefore never render as the same string, and WriteName reverses it exactly.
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
			$label = $sb.ToString()
			$labels.Add($label)

			# Advance past label
			$pos += ($len + 1)
		}

		# Update the main reader position to the final wire format position
		$this.Position = $finalPosition

		return ($labels -join '.')
	}
}
class DnsHeader {
	[uint16]$Id
	[uint16]$Flags
	[uint16]$QdCount
	[uint16]$AnCount
	[uint16]$NsCount
	[uint16]$ArCount

	DnsHeader([uint16]$id, [uint16]$flags, [uint16]$qd, [uint16]$an, [uint16]$ns, [uint16]$ar)
	{
		$this.Id      = $id
		$this.Flags   = $flags
		$this.QdCount = $qd
		$this.AnCount = $an
		$this.NsCount = $ns
		$this.ArCount = $ar
	}

	static [DnsHeader] Parse([DnsBinaryReader]$r)
	{
		$idValue      = $r.ReadUInt16BE()
		$flagsValue   = $r.ReadUInt16BE()
		$qdValue      = $r.ReadUInt16BE()
		$anValue      = $r.ReadUInt16BE()
		$nsValue      = $r.ReadUInt16BE()
		$arValue      = $r.ReadUInt16BE()
		return [DnsHeader]::new($idValue, $flagsValue, $qdValue, $anValue, $nsValue, $arValue)
	}

	[void]Write([DnsBinaryWriter]$w)
	{
		$w.WriteUInt16BE($this.Id)
		$w.WriteUInt16BE($this.Flags)
		$w.WriteUInt16BE($this.QdCount)
		$w.WriteUInt16BE($this.AnCount)
		$w.WriteUInt16BE($this.NsCount)
		$w.WriteUInt16BE($this.ArCount)
	}
}
class DnsQuestion {
	[string]$Name
	[uint16]$Type
	[uint16]$Class

	DnsQuestion([string]$name, [uint16]$type, [uint16]$class)
	{
		$this.Name  = $name
		$this.Type  = $type
		$this.Class = $class
	}

	static [DnsQuestion] Parse([DnsBinaryReader]$r)
	{
		$nameValue  = $r.ReadName()
		$typeValue  = $r.ReadUInt16BE()
		$classValue = $r.ReadUInt16BE()
		return [DnsQuestion]::new($nameValue, $typeValue, $classValue)
	}

	[void]Write([DnsBinaryWriter]$w)
	{
		$w.WriteName($this.Name)
		$w.WriteUInt16BE($this.Type)
		$w.WriteUInt16BE($this.Class)
	}
}
class DnsText {
	# Shows raw bytes as text: ASCII and valid UTF-8 as is; control characters, bytes that are not valid UTF-8 and the
	# backslash itself as \DDD (decimal). Encode() is the exact inverse, so ToWire() gives back the original bytes.
	static [string] Decode([byte[]]$bytes)
	{
		if ($null -eq $bytes -or $bytes.Length -eq 0)
		{return ''}
		$strict = [System.Text.UTF8Encoding]::new($false, $true)
		$sb = [System.Text.StringBuilder]::new()
		$i = 0
		while ($i -lt $bytes.Length)
		{
			$c = [int]$bytes[$i]
			if ($c -ge 0x20 -and $c -le 0x7E -and $c -ne 0x5C)
			{
				$null = $sb.Append([char]$c)
				$i++
				continue
			}
			$n = 0
			if ($c -ge 0xC2 -and $c -le 0xDF) {$n = 2}
			elseif ($c -ge 0xE0 -and $c -le 0xEF) {$n = 3}
			elseif ($c -ge 0xF0 -and $c -le 0xF4) {$n = 4}
			if ($n -gt 0 -and ($i + $n) -le $bytes.Length)
			{
				$text = $null
				try
				{$text = $strict.GetString($bytes, $i, $n)}
				catch
				{$text = $null}
				if ($null -ne $text -and -not [char]::IsControl($text, 0))
				{
					$null = $sb.Append($text)
					$i += $n
					continue
				}
			}
			$null = $sb.Append('\').Append($c.ToString('000'))
			$i++
		}
		return $sb.ToString()
	}

	static [byte[]] Encode([string]$text)
	{
		$out = [System.Collections.Generic.List[byte]]::new()
		if ([string]::IsNullOrEmpty($text))
		{return $out.ToArray()}
		$utf8 = [System.Text.UTF8Encoding]::new($false)
		$run = [System.Text.StringBuilder]::new()
		$i = 0
		while ($i -lt $text.Length)
		{
			if ($text[$i] -eq '\' -and ($i + 4) -le $text.Length -and $text.Substring($i + 1, 3) -match '^[0-9]{3}$')
			{
				$value = [int]$text.Substring($i + 1, 3)
				if ($value -le 255)
				{
					if ($run.Length -gt 0)
					{
						$out.AddRange($utf8.GetBytes($run.ToString()))
						$null = $run.Clear()
					}
					$out.Add([byte]$value)
					$i += 4
					continue
				}
			}
			$null = $run.Append($text[$i])
			$i++
		}
		if ($run.Length -gt 0)
		{$out.AddRange($utf8.GetBytes($run.ToString()))}
		return $out.ToArray()
	}
}
class DnsARecord {
	[string]$Address
	static [DnsARecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		if ($len -ne 4)
		{throw "Invalid A record length: $len (expected 4)"}
		$bytes = $r.ReadBytes($len)
		return [DnsARecord]@{
			Address = ([System.Net.IPAddress]::new($bytes)).ToString()
		}
	}
}
class DnsAaaaRecord {
	[string]$Address
	static [DnsAaaaRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		if ($len -ne 16)
		{throw "Invalid AAAA record length: $len (expected 16)"}
		$bytes = $r.ReadBytes($len)
		return [DnsAaaaRecord]@{
			Address = ([System.Net.IPAddress]::new($bytes)).ToString()
		}
	}
}
class DnsCnameRecord {
	[string]$Target

	DnsCnameRecord([string]$target)
	{$this.Target = $target}

	static [DnsCnameRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$name = $r.ReadName()
		return [DnsCnameRecord]::new($name)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteName($this.Target)
		return $w.ToArray()
	}
}
class DnsMxRecord {
	[uint16]$Preference
	[string]$Exchange

	DnsMxRecord([uint16]$pref, [string]$exch)
	{
		$this.Preference = $pref
		$this.Exchange   = $exch
	}

	static [DnsMxRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$pref = $r.ReadUInt16BE()
		$exch = $r.ReadName()
		return [DnsMxRecord]::new($pref, $exch)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt16BE($this.Preference)
		$w.WriteName($this.Exchange)
		return $w.ToArray()
	}
}
class DnsTxtRecord {
	[string[]]$Strings

	DnsTxtRecord([string[]]$strings)
	{$this.Strings = $strings}

	static [DnsTxtRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$startPos   = $r.Position
		$endPos     = $startPos + $len
		$strs = New-Object -TypeName System.Collections.Generic.List[string]

		while ($r.Position -lt $endPos)
		{
			$len   = $r.ReadUInt8()
			$bytes = $r.ReadBytes($len)
			$null     = $strs.Add([DnsText]::Decode($bytes))
		}

		return [DnsTxtRecord]::new($strs.ToArray())
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		foreach ($s in $this.Strings)
		{
			$bytes = [DnsText]::Encode($s)
			$w.WriteUInt8([byte]$bytes.Length)
			$w.WriteBytes($bytes)
		}
		return $w.ToArray()
	}
}
class DnsSrvRecord {
	[uint16]$Priority
	[uint16]$Weight
	[uint16]$Port
	[string]$Target

	DnsSrvRecord([uint16]$pri,[uint16]$wgt,[uint16]$port,[string]$target)
	{
		$this.Priority = $pri
		$this.Weight   = $wgt
		$this.Port     = $port
		$this.Target   = $target
	}

	static [DnsSrvRecord] Parse([DnsBinaryReader]$r, [int]$len)

	{
		$pri  = $r.ReadUInt16BE()
		$wgt  = $r.ReadUInt16BE()
		$prt = $r.ReadUInt16BE()
		$tgt  = $r.ReadName()
		return [DnsSrvRecord]::new($pri,$wgt,$prt,$tgt)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt16BE($this.Priority)
		$w.WriteUInt16BE($this.Weight)
		$w.WriteUInt16BE($this.Port)
		$w.WriteName($this.Target)
		return $w.ToArray()
	}
}
class DnsNsRecord {
	[string]$NsName

	DnsNsRecord([string]$name)
	{$this.NsName = $name}

	static [DnsNsRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$name = $r.ReadName()
		return [DnsNsRecord]::new($name)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteName($this.NsName)
		return $w.ToArray()
	}
}
class DnsPtrRecord {
	[string]$Pointer

	DnsPtrRecord([string]$pointer) {
		$this.Pointer = $pointer
	}

	static [DnsPtrRecord] Parse([DnsBinaryReader]$r, [int]$len) {
		$name = $r.ReadName()
		return [DnsPtrRecord]::new($name)
	}

	[byte[]]ToWire() {
		$w = [DnsBinaryWriter]::new()
		$w.WriteName($this.Pointer)
		return $w.ToArray()
	}
}
class DnsSoaRecord {
	[string]$MName      # Primary nameserver
	[string]$RName      # Responsible person email (@ replaced with .)
	[uint32]$Serial     # Zone serial number
	[uint32]$Refresh    # Seconds between zone refreshes
	[uint32]$Retry      # Seconds between retry attempts
	[uint32]$Expire     # Seconds until zone is no longer authoritative
	[uint32]$Minimum    # Minimum TTL for negative caching

	DnsSoaRecord(
		[string]$mname,
		[string]$rname,
		[uint32]$serial,
		[uint32]$refresh,
		[uint32]$retry,
		[uint32]$expire,
		[uint32]$minimum
	)
	{
		$this.MName   = $mname
		$this.RName   = $rname
		$this.Serial  = $serial
		$this.Refresh = $refresh
		$this.Retry   = $retry
		$this.Expire  = $expire
		$this.Minimum = $minimum
	}

	static [DnsSoaRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$mn   = $r.ReadName()
		$rn   = $r.ReadName()
		$ser  = $r.ReadUInt32BE()
		$rfr = $r.ReadUInt32BE()
		$rty   = $r.ReadUInt32BE()
		$xpr  = $r.ReadUInt32BE()
		$min = $r.ReadUInt32BE()

		return [DnsSoaRecord]::new(
			$mn, $rn, $ser,
			$rfr, $rty, $xpr, $min
		)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteName($this.MName)
		$w.WriteName($this.RName)
		$w.WriteUInt32BE($this.Serial)
		$w.WriteUInt32BE($this.Refresh)
		$w.WriteUInt32BE($this.Retry)
		$w.WriteUInt32BE($this.Expire)
		$w.WriteUInt32BE($this.Minimum)
		return $w.ToArray()
	}
}
class DnsCaaRecord {
	[byte]$Flags        # Flags byte (bit 0 = critical flag)
	[string]$Tag        # Property tag (e.g., "issue", "issuewild", "iodef")
	[string]$Value      # Property value

	DnsCaaRecord([byte]$flags, [string]$tg, [string]$value)
	{
		$this.Flags = $flags
		$this.Tag   = $tg
		$this.Value = $value
	}

	static [DnsCaaRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$startPos = $r.Position
		$endPos   = $startPos + $len

		$flgs    = $r.ReadUInt8()
		$tgLen   = $r.ReadUInt8()
		$tgBytes    = $r.ReadBytes($tgLen)
		$tg      = [DnsText]::Decode($tgBytes)

		$remaining   = $endPos - $r.Position
		$valueBytes  = $r.ReadBytes($remaining)
		$val    = [DnsText]::Decode($valueBytes)

		return [DnsCaaRecord]::new($flgs, $tg, $val)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt8($this.Flags)

		$tgBytes = [DnsText]::Encode($this.Tag)
		$w.WriteUInt8([byte]$tgBytes.Length)
		$w.WriteBytes($tgBytes)

		$valueBytes = [DnsText]::Encode($this.Value)
		$w.WriteBytes($valueBytes)

		return $w.ToArray()
	}

	[bool] IsCritical()
	{
		return ($this.Flags -band 128) -ne 0
	}
}
class DnsDnameRecord {
	[string]$Target

	DnsDnameRecord([string]$target)
	{
		$this.Target = $target
	}

	static [DnsDnameRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$name = $r.ReadName()
		return [DnsDnameRecord]::new($name)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteName($this.Target)
		return $w.ToArray()
	}
}
class DnsNaptrRecord {
	[uint16]$Order            # Order of processing
	[uint16]$Preference       # Preference within same order
	[string]$Flags            # Flags (e.g., "S", "A", "U", "P")
	[string]$Services         # Available services
	[string]$Regexp           # Regular expression for rewriting
	[string]$Replacement      # Replacement domain name

	DnsNaptrRecord(
		[uint16]$ord,
		[uint16]$preference,
		[string]$flags,
		[string]$services,
		[string]$regexp,
		[string]$replacement
	)
	{
		$this.Order = $ord
		$this.Preference = $preference
		$this.Flags = $flags
		$this.Services = $services
		$this.Regexp = $regexp
		$this.Replacement = $replacement
	}

	static [string] ReadCharacterString([DnsBinaryReader]$r)
	{
		$len = $r.ReadUInt8()
		if ($len -eq 0) { return '' }
		$bytes = $r.ReadBytes($len)
		# Latin-1 maps every byte to one character, so ToWire writes back exactly the octets that were signed.
		return [System.Text.Encoding]::GetEncoding(28591).GetString($bytes)
	}

	static [DnsNaptrRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$ord = $r.ReadUInt16BE()
		$pref = $r.ReadUInt16BE()
		$flgs = [DnsNaptrRecord]::ReadCharacterString($r)
		$svcs = [DnsNaptrRecord]::ReadCharacterString($r)
		$rgx = [DnsNaptrRecord]::ReadCharacterString($r)
		$repl = $r.ReadName()

		return [DnsNaptrRecord]::new(
			$ord, $pref, $flgs,
			$svcs, $rgx, $repl
		)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt16BE($this.Order)
		$w.WriteUInt16BE($this.Preference)

		# Write flags as character string
		$flagsBytes = [System.Text.Encoding]::GetEncoding(28591).GetBytes($this.Flags)
		$w.WriteUInt8([byte]$flagsBytes.Length)
		$w.WriteBytes($flagsBytes)

		# Write services as character string
		$servicesBytes = [System.Text.Encoding]::GetEncoding(28591).GetBytes($this.Services)
		$w.WriteUInt8([byte]$servicesBytes.Length)
		$w.WriteBytes($servicesBytes)

		# Write regexp as character string
		$regexpBytes = [System.Text.Encoding]::GetEncoding(28591).GetBytes($this.Regexp)
		$w.WriteUInt8([byte]$regexpBytes.Length)
		$w.WriteBytes($regexpBytes)

		# Write replacement domain name
		$w.WriteName($this.Replacement)

		return $w.ToArray()
	}
}
class DnsSshfpRecord {
	[byte]$Algorithm          # 1=RSA, 2=DSS, 3=ECDSA, 4=Ed25519
	[byte]$FingerprintType    # 1=SHA-1, 2=SHA-256
	[byte[]]$Fingerprint      # Public key fingerprint

	DnsSshfpRecord([byte]$alg, [byte]$fpType, [byte[]]$fp)
	{
		$this.Algorithm = $alg
		$this.FingerprintType = $fpType
		$this.Fingerprint = $fp
	}

	static [DnsSshfpRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$startPos = $r.Position
		$alg = $r.ReadUInt8()
		$fpt = $r.ReadUInt8()
		$remaining = $len - ($r.Position - $startPos)
		$fp = $r.ReadBytes($remaining)

		return [DnsSshfpRecord]::new($alg, $fpt, $fp)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt8($this.Algorithm)
		$w.WriteUInt8($this.FingerprintType)
		$w.WriteBytes($this.Fingerprint)
		return $w.ToArray()
	}

	[string]GetFingerprintHex()
	{
		return ($this.Fingerprint | ForEach-Object { $_.ToString('x2') }) -join ''
	}
}
class DnsTlsaRecord {
	[byte]$CertUsage           # 0-3: PKIX-TA, PKIX-EE, DANE-TA, DANE-EE
	[byte]$Selector            # 0=Full cert, 1=SubjectPublicKeyInfo
	[byte]$MatchingType        # 0=Full, 1=SHA-256, 2=SHA-512
	[byte[]]$CertificateData   # Certificate association data

	DnsTlsaRecord([byte]$usage, [byte]$sel, [byte]$matching, [byte[]]$data)
	{
		$this.CertUsage = $usage
		$this.Selector = $sel
		$this.MatchingType = $matching
		$this.CertificateData = $data
	}

	static [DnsTlsaRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$startPos = $r.Position
		$usage = $r.ReadUInt8()
		$sel = $r.ReadUInt8()
		$mtch = $r.ReadUInt8()
		$remaining = $len - ($r.Position - $startPos)
		$data = $r.ReadBytes($remaining)

		return [DnsTlsaRecord]::new($usage, $sel, $mtch, $data)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt8($this.CertUsage)
		$w.WriteUInt8($this.Selector)
		$w.WriteUInt8($this.MatchingType)
		$w.WriteBytes($this.CertificateData)
		return $w.ToArray()
	}
}
class DnsRpRecord {
	[string]$MailBox      # Responsible person's mailbox encoded as a domain name (e.g. admin.example.com = admin@example.com)
	[string]$TxtDomain    # Domain name whose TXT records hold further contact information

	DnsRpRecord([string]$mbox, [string]$txt)
	{
		$this.MailBox   = $mbox
		$this.TxtDomain = $txt
	}

	static [DnsRpRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$mbox = $r.ReadName()
		$txt  = $r.ReadName()
		return [DnsRpRecord]::new($mbox, $txt)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteName($this.MailBox)
		$w.WriteName($this.TxtDomain)
		return $w.ToArray()
	}
}
class DnsIpsecKeyRecord {
	[byte]  $Precedence    # Like MX preference - lower is preferred
	[byte]  $GatewayType   # 0=none, 1=IPv4, 2=IPv6, 3=domain name
	[byte]  $Algorithm     # 0=none, 1=DSA, 2=RSA, 3=ECDSA
	[string]$Gateway       # Presentation form: '.', an IPv4/IPv6 address, or a domain name
	[byte[]]$PublicKey     # Raw public key (base64 in presentation)

	DnsIpsecKeyRecord([byte]$prec, [byte]$gwType, [byte]$alg, [string]$gw, [byte[]]$key)
	{
		$this.Precedence  = $prec
		$this.GatewayType = $gwType
		$this.Algorithm   = $alg
		$this.Gateway     = $gw
		$this.PublicKey   = $key
	}

	static [DnsIpsecKeyRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$startPos = $r.Position
		$prec   = $r.ReadUInt8()
		$gwType = $r.ReadUInt8()
		$alg    = $r.ReadUInt8()

		$gw = '.'
		switch ($gwType)
		{
			0 {$gw = '.'}
			1 {$gw = ([System.Net.IPAddress]::new($r.ReadBytes(4))).ToString()}
			2 {$gw = ([System.Net.IPAddress]::new($r.ReadBytes(16))).ToString()}
			3 {$gw = $r.ReadName()}
			default {throw "Invalid IPSECKEY gateway type: $gwType"}
		}

		$remaining = $len - ($r.Position - $startPos)
		[byte[]]$key = $r.ReadBytes([Math]::Max(0, $remaining))

		return [DnsIpsecKeyRecord]::new($prec, $gwType, $alg, $gw, $key)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt8($this.Precedence)
		$w.WriteUInt8($this.GatewayType)
		$w.WriteUInt8($this.Algorithm)
		switch ($this.GatewayType)
		{
			0 {}
			1 {$w.WriteBytes([System.Net.IPAddress]::Parse($this.Gateway).GetAddressBytes())}
			2 {$w.WriteBytes([System.Net.IPAddress]::Parse($this.Gateway).GetAddressBytes())}
			3 {$w.WriteName($this.Gateway)}
		}
		if ($this.PublicKey -and $this.PublicKey.Length -gt 0)
		{$w.WriteBytes($this.PublicKey)}
		return $w.ToArray()
	}

	[string]GetPublicKeyBase64()
	{return [Convert]::ToBase64String($this.PublicKey)}
}
class DnsOpenPgpKeyRecord {
	[byte[]]$PublicKey     # OpenPGP transferable public key (raw bytes; base64 in presentation)

	DnsOpenPgpKeyRecord([byte[]]$key)
	{$this.PublicKey = $key}

	static [DnsOpenPgpKeyRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		[byte[]]$key = $r.ReadBytes([Math]::Max(0, $len))
		return [DnsOpenPgpKeyRecord]::new($key)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		if ($this.PublicKey -and $this.PublicKey.Length -gt 0)
		{$w.WriteBytes($this.PublicKey)}
		return $w.ToArray()
	}

	[string]GetPublicKeyBase64()
	{return [Convert]::ToBase64String($this.PublicKey)}
}
class DnsUriRecord {
	[uint16]$Priority
	[uint16]$Weight
	[string]$Target

	DnsUriRecord([uint16]$priority, [uint16]$weight, [string]$target)
	{
		$this.Priority = $priority
		$this.Weight   = $weight
		$this.Target   = $target
	}

	static [DnsUriRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$pri = $r.ReadUInt16BE()
		$wgt = $r.ReadUInt16BE()

		# Target is a character-string (raw bytes, not length-prefixed in URI)
		# Remaining length after priority and weight is len - 4
		$tgtLen = $len - 4
		if ($tgtLen -gt 0) {
			$tgtBytes = $r.ReadBytes($tgtLen)
			$tgt = [DnsText]::Decode($tgtBytes)
		} else {
			$tgt = ''
		}

		return [DnsUriRecord]::new($pri, $wgt, $tgt)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt16BE($this.Priority)
		$w.WriteUInt16BE($this.Weight)
		$bytes = [DnsText]::Encode($this.Target)
		$w.WriteBytes($bytes)
		return $w.ToArray()
	}
}
class DnsDnskeyRecord {
	[uint16]$Flags
	[byte]  $Protocol
	[byte]  $Algorithm
	[byte[]]$PublicKey
	[uint16]$KeyTag

	DnsDnskeyRecord([uint16]$flags,[byte]$proto,[byte]$alg,[byte[]]$key)
	{
		$this.Flags     = $flags
		$this.Protocol  = $proto
		$this.Algorithm = $alg
		$this.PublicKey = $key
		$this.KeyTag = [DnsDnskeyRecord]::ComputeKeyTag($flags, $proto, $alg, $key)
	}

	static [DnsDnskeyRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$startPos = $r.Position
		$flgs = $r.ReadUInt16BE()
		$proto = $r.ReadUInt8()
		$alg   = $r.ReadUInt8()
		$remaining = $len - ($r.Position - $startPos)
		$key   = $r.ReadBytes($remaining)
		return [DnsDnskeyRecord]::new($flgs, $proto, $alg, $key)
	}

	static [uint16] ComputeKeyTag(
		[uint16]$flags,
		[byte]$proto,
		[byte]$alg,
		[byte[]]$key
	)
	{
		$sum = 0
		$rdata = New-Object -TypeName System.Collections.Generic.List[byte]

		$flagsBytes = [BitConverter]::GetBytes($flags)
		if ([BitConverter]::IsLittleEndian)
		{[Array]::Reverse($flagsBytes)}
		$rdata.AddRange($flagsBytes)

		$rdata.Add($proto)
		$rdata.Add($alg)
		$rdata.AddRange($key)

		$i = 0
		foreach ($b in $rdata)
		{
			if ($i % 2 -eq 0)
			{$sum += $b * 256}
			else
			{$sum += $b}
			$i++
		}

		# Proper carry fold: (sum & 0xFFFF) + (sum >> 16)
		$sum = ($sum -band 0xFFFF) + ($sum -shr 16)

		return [uint16]($sum -band 0xFFFF)
	}
}
class DnsDsRecord {
	[uint16]$KeyTag
	[byte]  $Algorithm
	[byte]  $DigestType
	[byte[]]$Digest

	DnsDsRecord([uint16]$tag,[byte]$alg,[byte]$dtype,[byte[]]$digest)
	{
		$this.KeyTag     = $tag
		$this.Algorithm  = $alg
		$this.DigestType = $dtype
		$this.Digest     = $digest
	}

	static [DnsDsRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		$startPos = $r.Position
		$tag  = $r.ReadUInt16BE()
		$alg  = $r.ReadUInt8()
		$dtype = $r.ReadUInt8()
		$remaining = $len - ($r.Position - $startPos)
		$dig  = $r.ReadBytes($remaining)
		return [DnsDsRecord]::new($tag,$alg,$dtype,$dig)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt16BE($this.KeyTag)
		$w.WriteUInt8($this.Algorithm)
		$w.WriteUInt8($this.DigestType)
		$w.WriteBytes($this.Digest)
		return $w.ToArray()
	}

	[string] GetDigestHex()
	{
		return ($this.Digest | ForEach-Object -Process {$_.ToString('x2')}) -join ''
	}
}
class DnsRrsigRecord {
	[uint16]$TypeCovered
	[byte]  $Algorithm
	[byte]  $Labels
	[uint32]$OriginalTtl
	[uint32]$Expiration
	[uint32]$Inception
	[uint16]$KeyTag
	[string]$SignerName
	[byte[]]$Signature

	DnsRrsigRecord(
		[uint16]$typeC,[byte]$alg,[byte]$labels,
		[uint32]$origTtl,[uint32]$exp,[uint32]$inc,
		[uint16]$keyTag,[string]$signer,[byte[]]$sig
	)
	{
		$this.TypeCovered = $typeC
		$this.Algorithm   = $alg
		$this.Labels      = $labels
		$this.OriginalTtl = $origTtl
		$this.Expiration  = $exp
		$this.Inception   = $inc
		$this.KeyTag      = $keyTag
		$this.SignerName  = $signer
		$this.Signature   = $sig
	}

	static [DnsRrsigRecord] Parse([DnsBinaryReader]$r, [int]$len)
	{
		# RDATA begins here
		$startPos = $r.Position

		$typeC  = $r.ReadUInt16BE()
		$alg    = $r.ReadUInt8()
		$lbls = $r.ReadUInt8()
		$orig   = $r.ReadUInt32BE()
		$exp    = $r.ReadUInt32BE()
		$inc    = $r.ReadUInt32BE()
		$tag    = $r.ReadUInt16BE()

		# SignerName may be compressed -> must use main reader
		$signer = $r.ReadName()

		# How many bytes have we consumed so far?
		$bytesConsumed = $r.Position - $startPos

		# Remaining bytes belong to the signature
		$remaining = $len - $bytesConsumed
		if ($remaining -lt 0)
		{throw "RRSIG parse overran RDLENGTH: consumed $bytesConsumed of $len"}

		# Typed statement-form assignment: an if-expression result is unrolled and an empty array becomes $null.
		[byte[]]$sig = $r.ReadBytes($remaining)

		return [DnsRrsigRecord]::new(
			$typeC,$alg,$lbls,$orig,$exp,$inc,$tag,$signer,$sig
		)
	}


	[byte[]]ToWireHeaderAndName()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt16BE($this.TypeCovered)
		$w.WriteUInt8($this.Algorithm)
		$w.WriteUInt8($this.Labels)
		$w.WriteUInt32BE($this.OriginalTtl)
		$w.WriteUInt32BE($this.Expiration)
		$w.WriteUInt32BE($this.Inception)
		$w.WriteUInt16BE($this.KeyTag)
		$w.WriteBytes( [byte[]](Get-DnssecCanonicalNameWire -name $this.SignerName) )
		return $w.ToArray()
	}
}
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
class DnsNsec3Record {
	[byte]  $HashAlgorithm
	[byte]  $Flags
	[uint16]$Iterations
	[byte[]]$Salt
	[byte[]]$OwnerHash
	[byte[]]$NextHash
	[int[]] $Types

	DnsNsec3Record(
		[byte]$alg,[byte]$flags,[uint16]$iter,
		[byte[]]$salt,[byte[]]$oHash,[byte[]]$nextHash,[int[]]$types
	)
	{
		$this.HashAlgorithm = $alg
		$this.Flags         = $flags
		$this.Iterations    = $iter
		$this.Salt          = $salt
		$this.OwnerHash     = $oHash
		$this.NextHash      = $nextHash
		$this.Types         = $types
	}

	static [byte[]] Base32HexDecode([string]$encoded)
	{
		# RFC 4648 Base32hex alphabet: 0-9, A-V (uppercase)
		$alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUV'
		$encoded = $encoded.ToUpper().Replace('=', '')

		if ($encoded.Length -eq 0) { return [byte[]]@() }

		$bits = ''
		foreach ($char in $encoded.ToCharArray())
		{
			$val = $alphabet.IndexOf($char)
			if ($val -eq -1) { throw "Invalid Base32hex character: $char" }
			$bits += [Convert]::ToString($val, 2).PadLeft(5, '0')
		}

		$bytes = [System.Collections.Generic.List[byte]]::new()
		for ($i = 0; $i -lt $bits.Length - 7; $i += 8)
		{
			$byteStr = $bits.Substring($i, 8)
			$bytes.Add([Convert]::ToByte($byteStr, 2))
		}

		return [byte[]]$bytes.ToArray()
	}

	static [DnsNsec3Record] Parse([DnsBinaryReader]$r, [int]$len, [string]$ownerName)
	{
		$startPos   = $r.Position
		$endPos     = $startPos + $len

		# Extract owner hash from base32hex-encoded first label of owner name
		$firstLabel = $ownerName.Split('.')[0].ToUpper()
		$oHash = [DnsNsec3Record]::Base32HexDecode($firstLabel)

		$alg     = $r.ReadUInt8()
		$flgs   = $r.ReadUInt8()
		$iter    = $r.ReadUInt16BE()
		$saltLen = $r.ReadUInt8()
		# Typed statement-form assignment: with `$x = if (...) {...} else {[byte[]]@()}` an EMPTY salt (the common NSEC3
		# case) was unrolled to $null, so Salt was $null instead of an empty array.
		[byte[]]$slt = $r.ReadBytes($saltLen)

		$hashLen  = $r.ReadUInt8()
		$nxtHash = $r.ReadBytes($hashLen)

		# RFC 5155 section 8.2: a record with unknown flags is ignored. It is kept as raw data with no typed object, so no proof can use it.
		if (($flgs -band 0xFE) -ne 0)
		{return $null}

		# SHA-1 hashes are 20 octets, owner and next alike.
		if ($alg -eq 1 -and $nxtHash.Length -ne 20)
		{throw "Invalid NSEC3 next hash length $($nxtHash.Length): SHA-1 needs 20 octets"}
		if ($alg -eq 1 -and $oHash.Length -ne 20)
		{throw "Invalid NSEC3 owner hash length $($oHash.Length): SHA-1 needs 20 octets"}

		$typs = New-Object -TypeName System.Collections.Generic.List[int]
		$lastBlock = -1
		while ($r.Position -lt $endPos)
		{
			$block = $r.ReadUInt8()
			$len   = $r.ReadUInt8()
			if ($len -lt 1 -or $len -gt 32)
			{throw "Invalid NSEC3 bitmap length: $len"}
			# RFC 4034 section 4.1.2: windows strictly increasing, no trailing zero octet.
			if ($block -le $lastBlock)
			{throw "Invalid NSEC3 bitmap: window $block does not follow window $lastBlock"}
			$lastBlock = $block
			$bits  = $r.ReadBytes($len)
			if ($bits[$bits.Length - 1] -eq 0)
			{throw 'Invalid NSEC3 bitmap: the last octet of a window is zero'}
			for ($b = 0; $b -lt $bits.Length; $b++)
			{
				for ($bit = 0; $bit -lt 8; $bit++)
				{
					if ($bits[$b] -band (1 -shl (7-$bit)))
					{$null = $typs.Add($block * 256 + $b*8 + $bit)}
				}
			}
		}

		return [DnsNsec3Record]::new(
			$alg,$flgs,$iter,$slt,
			$oHash,
			$nxtHash,
			$typs.ToArray()
		)
	}

	[byte[]]ToWire()
	{
		$w = [DnsBinaryWriter]::new()
		$w.WriteUInt8($this.HashAlgorithm)
		$w.WriteUInt8($this.Flags)
		$w.WriteUInt16BE($this.Iterations)

		if ($this.Salt -and $this.Salt.Length -gt 0)
		{
			$w.WriteUInt8([byte]$this.Salt.Length)
			$w.WriteBytes($this.Salt)
		}
		else
		{$w.WriteUInt8(0)}

		$w.WriteUInt8([byte]$this.NextHash.Length)
		$w.WriteBytes($this.NextHash)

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
class DnsResourceRecord {
	[string] $Name
	[uint16] $Type
	[uint16] $Class
	[uint32] $Ttl
	[byte[]] $RawRData
	[object] $RDataObject

	DnsResourceRecord(
		[string]$name,
		[uint16]$type,
		[uint16]$class,
		[uint32]$ttl,
		[byte[]]$raw,
		[object]$obj
	)
	{
		$this.Name        = $name
		$this.Type        = $type
		$this.Class       = $class
		$this.Ttl         = $ttl
		$this.RawRData    = $raw
		$this.RDataObject = $obj
	}

	static [DnsResourceRecord] Parse([DnsBinaryReader]$r)
	{
		$nameValue     = $r.ReadName()
		$typeValue     = $r.ReadUInt16BE()
		$classValue    = $r.ReadUInt16BE()
		$ttlValue      = $r.ReadUInt32BE()
		$rdlengthValue = $r.ReadUInt16BE()
		# Save the position
		$start = $r.Position
		$rdataEnd = $start + $rdlengthValue
		if ($rdataEnd -gt $r.End)
		{throw "DNS record type $typeValue RDLENGTH $rdlengthValue runs past the end of the packet"}

		# The typed parser cannot read beyond this record, and a known format must use all of it.
		$packetEnd = $r.End
		$r.End = $rdataEnd
		$objValue = $null
		try
		{
			$objValue = [DnsResourceRecord]::ParseRDataTyped($typeValue, $r, $rdlengthValue, $nameValue)
			if ($null -ne $objValue -and $r.Position -ne $rdataEnd)
			{throw "DNS record type $typeValue RDATA has $($rdataEnd - $r.Position) unused byte(s) of RDLENGTH $rdlengthValue"}
		}
		finally
		{$r.End = $packetEnd}
		$r.Position = $rdataEnd
		# Zero-length RDATA: Buffer[start..(start-1)] is a descending range and would return two bytes.
		[byte[]]$rdataValue = [byte[]]@()
		if ($rdlengthValue -gt 0)
		{$rdataValue = $r.Buffer[$start..($start + $rdlengthValue - 1)]}

		return [DnsResourceRecord]::new(
			$nameValue,
			$typeValue,
			$classValue,
			$ttlValue,
			$rdataValue,
			$objValue
		)
	}

	static [object] ParseRDataTyped([uint16]$type, [DnsBinaryReader]$r, [int]$len, [string]$ownerName)
	{
		switch ($type) {
			1
			{return [DnsARecord]::Parse($r, $len)}
			2
			{return [DnsNsRecord]::Parse($r, $len)}
			28
			{return [DnsAaaaRecord]::Parse($r, $len)}
			5
			{return [DnsCnameRecord]::Parse($r, $len)}
			6
			{return [DnsSoaRecord]::Parse($r, $len)}
			12
			{return [DnsPtrRecord]::Parse($r, $len)}
			15
			{return [DnsMxRecord]::Parse($r, $len)}
			16
			{return [DnsTxtRecord]::Parse($r, $len)}
			33
			{return [DnsSrvRecord]::Parse($r, $len)}
			35
			{return [DnsNaptrRecord]::Parse($r, $len)}
			39
			{return [DnsDnameRecord]::Parse($r, $len)}
			48
			{return [DnsDnskeyRecord]::Parse($r, $len)}
			43
			{return [DnsDsRecord]::Parse($r, $len)}
			44
			{return [DnsSshfpRecord]::Parse($r, $len)}
			46
			{return [DnsRrsigRecord]::Parse($r, $len)}
			47
			{return [DnsNsecRecord]::Parse($r, $len)}
			50
			{return [DnsNsec3Record]::Parse($r, $len, $ownerName)}
			52
			{return [DnsTlsaRecord]::Parse($r, $len)}
			17
			{return [DnsRpRecord]::Parse($r, $len)}
			45
			{return [DnsIpsecKeyRecord]::Parse($r, $len)}
			61
			{return [DnsOpenPgpKeyRecord]::Parse($r, $len)}
			256
			{return [DnsUriRecord]::Parse($r, $len)}
			257
			{return [DnsCaaRecord]::Parse($r, $len)}
			default
			{return $null}
		}
		return $null
	}

	[void] Write([DnsBinaryWriter]$w)
	{
		$w.WriteName($this.Name)
		$w.WriteUInt16BE($this.Type)
		$w.WriteUInt16BE($this.Class)
		$w.WriteUInt32BE($this.Ttl)
		$w.WriteUInt16BE([uint16]$this.RawRData.Length)
		$w.WriteBytes($this.RawRData)
	}

	# RDATA in DNSSEC canonical form (RFC 4034 section 6.2). RawRData is a slice of the received packet, so
	# for types that embed domain names it may contain compression pointers and mixed-case names, neither
	# of which is what was signed. Rebuild those from the parsed object (ToWire writes uncompressed,
	# lower-cased names). Types: NS(2) CNAME(5) SOA(6) PTR(12) MX(15) RP(17) SRV(33) NAPTR(35) DNAME(39).
	# Everything else (A, AAAA, TXT, DNSKEY, DS, NSEC, RRSIG, ...) is already canonical as received.
	# NSEC next names keep their case on purpose: RFC 6840 section 5.1 withdrew the lower-casing of names in NSEC RDATA.
	[byte[]] GetCanonicalRData()
	{
		if ($this.Type -in 2, 5, 6, 12, 15, 17, 33, 35, 39 -and $null -ne $this.RDataObject)
		{return $this.RDataObject.ToWire()}
		return $this.RawRData
	}

	[byte[]] ToCanonicalWire()
	{
		$rdata = $this.GetCanonicalRData()
		$w = [DnsBinaryWriter]::new()
		$w.WriteBytes( [byte[]](Get-DnssecCanonicalNameWire -name $this.Name) )
		$w.WriteUInt16BE($this.Type)
		$w.WriteUInt16BE($this.Class)
		$w.WriteUInt32BE($this.Ttl)
		$w.WriteUInt16BE([uint16]$rdata.Length)
		$w.WriteBytes($rdata)
		return $w.ToArray()
	}
}
class DnsOptRecord {
	[uint16]$UdpPayloadSize
	[byte]  $ExtendedRcode
	[byte]  $Version
	[uint16]$Flags
	[byte[]]$Options

	DnsOptRecord(
		[uint16]$udp,
		[byte]$rcode,
		[byte]$ver,
		[uint16]$flags,
		[byte[]]$opts
	)
	{
		$this.UdpPayloadSize = $udp
		$this.ExtendedRcode  = $rcode
		$this.Version        = $ver
		$this.Flags          = $flags
		$this.Options        = $opts
	}

	static [DnsOptRecord] Parse([DnsBinaryReader]$r)
	{
		$name = $r.ReadUInt8()
		if ($name -ne 0)
		{throw 'Invalid OPT NAME (must be root)'}

		$type = $r.ReadUInt16BE()
		if ($type -ne 41)
		{throw 'Invalid OPT TYPE'}

		$udp  = $r.ReadUInt16BE()
		$rcode = $r.ReadUInt8()
		$ver  = $r.ReadUInt8()
		$flgs    = $r.ReadUInt16BE()
		$rdlen = $r.ReadUInt16BE()
		if ($r.Position + $rdlen -gt $r.End)
		{throw "OPT record RDLENGTH $rdlen runs past the end of the packet"}
		[byte[]]$opts = $null
		if ($rdlen -gt 0) {
			$opts = $r.ReadBytes($rdlen)
		} else {
			$opts = [byte[]]@()
		}

		return [DnsOptRecord]::new(
			$udp, $rcode, $ver, $flgs, $opts
		)
	}

	[void]Write([DnsBinaryWriter]$w)
	{
		$w.WriteUInt8(0)
		$w.WriteUInt16BE(41)
		$w.WriteUInt16BE($this.UdpPayloadSize)
		$w.WriteUInt8($this.ExtendedRcode)
		$w.WriteUInt8($this.Version)
		$w.WriteUInt16BE($this.Flags)
		$w.WriteUInt16BE($this.Options.Length)
		$w.WriteBytes($this.Options)
	}
}
class DnsPacket {
	[DnsHeader] $Header
	[System.Collections.Generic.List[DnsQuestion]] $Questions
	[System.Collections.Generic.List[DnsResourceRecord]] $Answers
	[System.Collections.Generic.List[DnsResourceRecord]] $Authority
	[System.Collections.Generic.List[DnsResourceRecord]] $Additional
	[DnsOptRecord] $Opt

	DnsPacket()
	{
		$this.Questions  = [System.Collections.Generic.List[DnsQuestion]]::new()
		$this.Answers    = [System.Collections.Generic.List[DnsResourceRecord]]::new()
		$this.Authority  = [System.Collections.Generic.List[DnsResourceRecord]]::new()
		$this.Additional = [System.Collections.Generic.List[DnsResourceRecord]]::new()
		$this.Opt        = $null
	}

	static [DnsPacket] Parse([byte[]]$packetBytes)
	{
		$r = [DnsBinaryReader]::new($packetBytes)
		$pkt = [DnsPacket]::new()
		$pkt.Header = [DnsHeader]::Parse($r)

		for ($i = 0; $i -lt $pkt.Header.QdCount; $i++)
		{$null = $pkt.Questions.Add([DnsQuestion]::Parse($r))}

		for ($i = 0; $i -lt $pkt.Header.AnCount; $i++)
		{
			if ($r.Position -ge $r.Buffer.Length)
			{throw 'DNS header ANCOUNT exceeds packet length'}
			$null = $pkt.Answers.Add([DnsResourceRecord]::Parse($r))
		}

		for ($i = 0; $i -lt $pkt.Header.NsCount; $i++)
		{
			if ($r.Position -ge $r.Buffer.Length)
			{throw 'DNS header NSCOUNT exceeds packet length'}
			$null = $pkt.Authority.Add([DnsResourceRecord]::Parse($r))
		}

		for ($i = 0; $i -lt $pkt.Header.ArCount; $i++)
		{
			$saved = $r.Position

			# OPT records always have name = root (single 0x00 byte)
			# Check the first byte to determine if this might be an OPT record
			$firstByte = $r.ReadUInt8()
			$r.Position = $saved

			# If first byte is 0x00, peek at the type to confirm it's OPT
			if ($firstByte -eq 0)
			{
				$r.Position = $saved + 1  # Skip the 0x00 name
				$type = $r.ReadUInt16BE()
				$r.Position = $saved

				if ($type -eq 41)
				{
					if ($pkt.Opt)
					{throw 'Multiple OPT records not allowed'}
					$pkt.Opt = [DnsOptRecord]::Parse($r)
					continue
				}
			}

			# Not an OPT record, parse as regular resource record
			$null = $pkt.Additional.Add([DnsResourceRecord]::Parse($r))
		}

		return $pkt
	}

	[byte[]] ToArray()
	{
		$w = [DnsBinaryWriter]::new()

		$optCount = if ($this.Opt) {1} else {0}
		$this.Header.ArCount = $this.Additional.Count + $optCount

		$this.Header.Write($w)

		foreach ($q in $this.Questions)
		{$q.Write($w)}
		foreach ($rr in $this.Answers)
		{$rr.Write($w)}
		foreach ($rr in $this.Authority)
		{$rr.Write($w)}
		foreach ($rr in $this.Additional)
		{$rr.Write($w)}

		if ($this.Opt)
		{$this.Opt.Write($w)}

		return $w.ToArray()
	}
}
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

# ============================================================
# Module paths / identity
# ============================================================

$ModuleScriptRoot = $PSScriptRoot
# The name comes from this module file (DnsTools.psm1), not from the folder it sits in, so a clone in a folder with
# another name or a flat layout (no version folder) still resolves DnsTools.psd1 and the right variable/log names.
$ModuleName       = [System.IO.Path]::GetFileNameWithoutExtension($(if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }))
$PSD1Path         = Join-Path -Path $ModuleScriptRoot -ChildPath ('{0}.psd1' -f $ModuleName)

# ============================================================
# 1. Support functions
# ============================================================

# never traced: runs during module import, before Write-MyFunctionTrace is loaded.
function Get-Psd1Data
{
	[CmdletBinding()]
	[OutputType([Hashtable])]
	param(
		[Parameter(Mandatory)]
		[Microsoft.PowerShell.DesiredStateConfiguration.ArgumentToConfigurationDataTransformation()]
		[Hashtable] $PathToPsd1file
	)
	$PathToPsd1file
}

# never traced: runs during module import, before Write-MyFunctionTrace is loaded.
function Publish-MyEnvironment
{
	[CmdletBinding()]
	param(
		[String] $Option = $null
	)

	foreach ($Item in ($PSD1Data.PrivateData.ModuleVars[$Option].keys | Sort-Object))
	{
		$FilePath = Join-Path -Path $ModuleScriptRoot -ChildPath ('Functions{0}\{1}' -f $Option, $PSD1Data.PrivateData.ModuleVars[$Option][$Item]) -ErrorAction Stop
		If (Test-Path -Path $FilePath)
		{
			# Dot-source the DefineVariables file to load its variables
			. $FilePath
		}
	}

	if ($MyCustomXML = Get-ChildItem -Path (Join-Path $ModuleScriptRoot -ChildPath ('Functions{0}\Define-CustomXML.ps1' -f $Option)) -ErrorAction Ignore)
	{
		foreach ($Item in ($MyCustomXML.FullName | Sort-Object))
		{. $Item}
	}
}

# never traced: runs during module import, before Write-MyFunctionTrace is loaded.
function Publish-CustomXML
{
	foreach ($Item in ($MyCustomXML.GetEnumerator() | Sort-Object -Property key).Name)
	{
		$XMLItem = Join-Path -Path $ModuleScriptRoot -ChildPath ('Functions{0}\{1}' -f $Option, $MyCustomXML[$Item].file)
		if (Test-Path -Path $XMLItem)
		{
			switch ($MyCustomXML[$Item].Action) {
				'Update-FormatData'
				{
					switch ($MyCustomXML[$Item].Option) {
						'Prependpath'
						{Update-FormatData -PrependPath $XMLItem -ErrorAction Stop}
						'Appendpath'
						{Update-FormatData -AppendPath  $XMLItem -ErrorAction Stop}
					}
				}
				default
				{"Unknown item in `$MyCustomXML: [$Item] Option: [$($MyCustomXML[$Item].Option)]" | Write-Warning}
			}
		}
	}
}

# never traced: runs during module import, before Write-MyFunctionTrace is loaded.
Function Publish-Variable
{
	<#
			.SYNOPSIS
			Takes the definitions in $Variables and processes them into the variables defined.

			.DESCRIPTION
			As Above

			.EXAMPLE
			Publish-Variable is called from the file Define-Variables.ps1 which is executed as part
			of this psm1 file when the module is initialised.

			.EXAMPLE
			Publish-Variable -Variables $MyVars
	#>
	Param ([hashtable]$Variables)
	Try
	{
		ForEach ($VarSet in ($Variables.GetEnumerator() | Sort-Object -Property key).Name)
		{
			ForEach ($Item in ($Variables[$VarSet].GetEnumerator() | Sort-Object -Property key).Name)
			{
				$Params = @{
					Name   = $null
					Value  = $null
					Option = $null
					Scope  = $null
				}
				If (Test-Path -Path ('Variable:{0}:{1}' -f $Variables[$VarSet][$Item].Scope, $Item))
				{
					$Params = @{
						Name  = $Item
						Scope = $Variables[$VarSet][$Item].Scope
					}
					If ($Params.Scope -inotmatch $VOConstant)
					{Remove-Variable @Params -Force -WhatIf:$false}
				}
				$Params = @{
					Name   = $Item
					Value  = $Variables[$VarSet][$Item].Value
					Option = $Variables[$VarSet][$Item].Option
					Scope  = $Variables[$VarSet][$Item].Scope
				}
				# -WhatIf:$false on BOTH this and the Remove-Variable above (2026-09-27; same defect found live
				# in NamedPipe 0.15 and fixed across every live module the same day). New-Variable and
				# Remove-Variable honour ShouldProcess, so they inherit $WhatIfPreference - which is set for the
				# WHOLE SCOPE, including everything downstream, as soon as any caller runs a
				# SupportsShouldProcess script with -WhatIf. The module then IMPORTS BUT DOES NOT INITIALISE:
				# every variable skipped, Export-ModuleMember throwing on each missing one, and the failure
				# finally surfacing as a bogus "X is not recognized" - a half-loaded module masquerading as a
				# missing function.
				#
				# Creating a module's OWN internal variables at import time is not a user-visible state change
				# that -WhatIf should ever preview.
				#
				# EDIT THIS TAIL, NOT DnsTools.psm1 - that file is GENERATED by Helpers\GenPsm1File.ps1, and a
				# hand-edit there is silently lost on the next regeneration.
				New-Variable @Params -ErrorAction Stop -WhatIf:$false
				Export-ModuleMember -Variable $Item -ErrorAction Stop
				# VInfoOn does not exist yet while the first variables are created. Test first (strict-mode safe, normal scope
				# chain): a failed Get-Variable is recorded in $Error even with SilentlyContinue.
				$InfoOn = $false
				If (Test-Path -LiteralPath 'Variable:\VInfoOn') { $InfoOn = Get-Variable -Name VInfoOn -ValueOnly }
				If ($InfoOn -eq $true)
				{
					$Msg = 'Variable:[{0}] created Value: [{1}]' -f $Item, $Params.Value
					Write-Information -MessageData $Msg -InformationAction Continue
				}
			}
		}
	}
	Catch
	{
		# A variable that cannot be created must stop the import, not leave the module half-loaded.
		throw ('Module [{0}]: variable [{1}] could not be created or exported: {2}' -f $ModuleName, $Item, $_.Exception.Message)
	}
}

# ============================================================
# 2. MAIN MODULE INITIALIZATION
# ============================================================

try
{
	# Import never writes to the module folder: a standard user may not, and git leaves out empty folders. A missing folder has nothing to load.
	$PSD1Data = Get-Psd1Data -PathToPsd1file ('{0}' -f $PSD1Path)

	# Root-hints session state (populated on first use by Get-DnsRootServerAddress via Helpers\Get-RootHints.ps1;
	# initialised here so it is always defined under Set-StrictMode). Import itself makes no network request.
	$script:DnsRootHintsVerified        = $null
	$script:DnsRootHintsBaselineDiffers = $false
	$script:DnsRootHintsLoadAttempted   = $false

	Publish-MyEnvironment

	# Check if we should export all functions (for testing)
	$ExportAll = ($env:DNSTOOLS_EXPORT_ALL -eq '1')

	# Load common functions
	$VarDefFiles = @($PSD1Data.PrivateData.ModuleVars[''].Values)
	$Exclude = @('Define-CustomXML|\.zip$')
	$MyPath = (Join-Path -Path $ModuleScriptRoot -ChildPath ('Functions\*{0}' -f $StrExtPS1) -ErrorAction Stop)
	# Vendored shared-utility copies sit in their own 'vendored' subfolder
	# (changed 2026-09-13) for filesystem visibility - unioned in here so they go through the same
	# export-table logic below.
	$MyVendoredPath = (Join-Path -Path $ModuleScriptRoot -ChildPath ('Functions\vendored\*{0}' -f $StrExtPS1))
	$CommonFunctions = (@(Get-ChildItem -Path $MyPath -ErrorAction stop) + @(Get-ChildItem -Path $MyVendoredPath -ErrorAction SilentlyContinue) | Where-Object {$_.Name -inotmatch $Exclude -and $_.Name -notin $VarDefFiles} ) |
		Where-Object {$_.Name -inotmatch $Exclude}

	foreach ($Item in $CommonFunctions)
	{
		If ($FInfoOn)
		{
			$Msg = 'Processing Function:[{0}]' -f $Item.FullName
			Write-Information -MessageData $Msg -InformationAction Continue
		}
		. $Item.FullName
		if (-not (Get-Command $Item.BaseName -CommandType Function -ErrorAction SilentlyContinue))
		{Write-Host "Function [$($Item.BaseName)] was NOT created by file [$($Item.Name)]"}
		else
		{
			$funcName = $Item.BaseName
			# Export all if env var set, otherwise check export table
			$shouldExport = $ExportAll -or $true  # Default to export if not in table
			if (-not $ExportAll -and $script:FunctionExportTable -and $script:FunctionExportTable.ContainsKey($funcName))
			{$shouldExport = $script:FunctionExportTable[$funcName]}
			if ($shouldExport)
			{Export-ModuleMember -Function $funcName -ErrorAction Stop}
		}
	}

	# OS-specific functions 2=Windows 4=Linux 6=MacOS
	switch ([System.Environment]::OSVersion.Platform.value__) {
		2
		{
			Publish-MyEnvironment -Option 'Windows'
			$VarDefFiles = @($PSD1Data.PrivateData.ModuleVars['Windows'].Values)
			$Exclude = @('Define-CustomXML|{0}$' -f $StrExtZip)
			# Vendored Windows-only shared utilities (the admin-only path checks) sit in FunctionsWindows\vendored.
			$WinFunctions = (@(Get-ChildItem (Join-Path $ModuleScriptRoot -ChildPath 'FunctionsWindows\*.ps1')) + @(Get-ChildItem (Join-Path $ModuleScriptRoot -ChildPath 'FunctionsWindows\vendored\*.ps1') -ErrorAction SilentlyContinue)) |
				Where-Object {$_.Name -inotmatch $Exclude -and $_.Name -notin $VarDefFiles}

			foreach ($Item in $WinFunctions)
			{
				If ($FWInfoOn)
				{
					$Msg = 'Processing Function:[{0}]' -f $Item.FullName
					Write-Information -MessageData $Msg -InformationAction Continue
				}
				. $Item.FullName
				if (-not (Get-Command $Item.BaseName -CommandType Function -ErrorAction SilentlyContinue))
				{Write-Host "Function [$($Item.BaseName)] was NOT created by file [$($Item.Name)]"}
				else
				{
					$funcName = $Item.BaseName
					$shouldExport = $ExportAll -or $true
					if (-not $ExportAll -and $script:FunctionExportTable -and $script:FunctionExportTable.ContainsKey($funcName))
					{$shouldExport = $script:FunctionExportTable[$funcName]}
					if ($shouldExport)
					{Export-ModuleMember -Function $funcName -ErrorAction Stop}
				}
			}
		}
		4
		{
			Publish-MyEnvironment -Option 'Linux'
			$LinFunctions = Get-ChildItem (Join-Path $ModuleScriptRoot -ChildPath 'FunctionsLinux\*.ps1') -ErrorAction SilentlyContinue |
				Where-Object {$_.Name -inotmatch $Exclude}

			foreach ($Item in $LinFunctions)
			{
				If ($FLInfoOn)
				{
					$Msg = 'Processing Function:[{0}]' -f $Item.FullName
					Write-Information -MessageData $Msg -InformationAction Continue
				}
				. $Item.FullName
				if (-not (Get-Command $Item.BaseName -CommandType Function -ErrorAction SilentlyContinue))
				{Write-Host "Function [$($Item.BaseName)] was NOT created by file [$($Item.Name)]"}
				else
				{
					$funcName = $Item.BaseName
					$shouldExport = $ExportAll -or $true
					if (-not $ExportAll -and $script:FunctionExportTable -and $script:FunctionExportTable.ContainsKey($funcName))
					{$shouldExport = $script:FunctionExportTable[$funcName]}
					if ($shouldExport)
					{Export-ModuleMember -Function $funcName -ErrorAction Stop}
				}
			}
		}
		6
		{
			Publish-MyEnvironment -Option 'MacOS'
			$MacFunctions = Get-ChildItem (Join-Path $ModuleScriptRoot -ChildPath 'FunctionsMacOS\*.ps1') -ErrorAction SilentlyContinue |
				Where-Object {$_.Name -inotmatch $Exclude}

			foreach ($Item in $MacFunctions)
			{
				If ($FMInfoOn)
				{
					$Msg = 'Processing Function:[{0}]' -f $Item.FullName
					Write-Information -MessageData $Msg -InformationAction Continue
				}
				. $Item.FullName
				if (-not (Get-Command $Item.BaseName -CommandType Function -ErrorAction SilentlyContinue))
				{Write-Host "Function [$($Item.BaseName)] was NOT created by file [$($Item.Name)]"}
				else
				{
					$funcName = $Item.BaseName
					$shouldExport = $ExportAll -or $true
					if (-not $ExportAll -and $script:FunctionExportTable -and $script:FunctionExportTable.ContainsKey($funcName))
					{$shouldExport = $script:FunctionExportTable[$funcName]}
					if ($shouldExport)
					{Export-ModuleMember -Function $funcName -ErrorAction Stop}
				}
			}
		}
		default
		{throw 'Operating System Unknown'}
	}

}
catch
{
	Write-Warning "Module initialization failed: $($_.Exception.Message)"
	throw "Unable to initialise module: $ModuleName"
}
