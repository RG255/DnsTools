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