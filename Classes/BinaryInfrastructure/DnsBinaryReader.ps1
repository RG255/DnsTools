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
