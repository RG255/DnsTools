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