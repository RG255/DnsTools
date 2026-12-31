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
