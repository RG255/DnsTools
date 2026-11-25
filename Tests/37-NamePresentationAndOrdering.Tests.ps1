# Tests/37-NamePresentationAndOrdering.Tests.ps1
# DNS names read from the wire are rendered in master-file presentation format (RFC 4343: '\.' for a dot inside a label,
# '\\' for a backslash, '\DDD' for a byte outside 0x21-0x7E), so two different wire labels never render the same and a name
# round-trips through DnsBinaryWriter. The canonical WIRE form is unchanged. The canonical RDATA order is ordinal and
# does not depend on the current culture.

#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

using module dnstools

InModuleScope DnsTools {

	Describe 'Name presentation format (RFC 4343)' {

		BeforeAll {
			function script:New-WireName {
				# Labels given as byte arrays, so any byte value can be placed on the wire.
				param([byte[][]]$Labels)
				$l = New-Object -TypeName 'System.Collections.Generic.List[byte]'
				foreach ($lab in $Labels)
				{
					$l.Add([byte]$lab.Length)
					if ($lab.Length -gt 0) { $l.AddRange([byte[]]$lab) }
				}
				$l.Add(0)
				, ([byte[]]$l.ToArray())
			}

			function script:Read-WireName {
				param([byte[]]$Wire)
				$r = [DnsBinaryReader]::new($Wire)
				$r.ReadName()
			}
		}

		It 'plain names are unchanged and lower-cased' {
			$w = New-WireName -Labels @([Text.Encoding]::ASCII.GetBytes('WWW'), [Text.Encoding]::ASCII.GetBytes('Example'), [Text.Encoding]::ASCII.GetBytes('com'))
			Read-WireName $w | Should -Be 'www.example.com'
		}

		It 'a dot inside a label renders as \. and differs from two labels' {
			$one = New-WireName -Labels @([byte[]](0x61, 0x2E, 0x62), [Text.Encoding]::ASCII.GetBytes('example'))
			$two = New-WireName -Labels @([byte[]](0x61), [byte[]](0x62), [Text.Encoding]::ASCII.GetBytes('example'))
			Read-WireName $one | Should -Be 'a\.b.example'
			Read-WireName $two | Should -Be 'a.b.example'
		}

		It 'a backslash renders as \\' {
			$w = New-WireName -Labels @([byte[]](0x61, 0x5C, 0x62), [Text.Encoding]::ASCII.GetBytes('example'))
			Read-WireName $w | Should -Be 'a\\b.example'
		}

		It 'a space, a control byte and a high byte render as three-digit decimal escapes' {
			$w = New-WireName -Labels @([byte[]](0x61, 0x20, 0x62), [byte[]](0x01), [byte[]](0xC3, 0xA9), [byte[]](0x7F), [Text.Encoding]::ASCII.GetBytes('example'))
			Read-WireName $w | Should -Be 'a\032b.\001.\195\169.\127.example'
		}

		It 'every byte value 0-255 in one label round-trips through the writer to the same wire bytes (A-Z folded to a-z)' {
			$all = [byte[]](1..63 | ForEach-Object { $_ })
			$mid = [byte[]](64..126 | ForEach-Object { $_ })
			$high = [byte[]](127..189 | ForEach-Object { $_ })
			$top = [byte[]](190..255 | ForEach-Object { $_ })
			foreach ($lab in @($all, $mid, $high, $top, [byte[]](0)))
			{
				$wire = New-WireName -Labels @($lab)
				$text = Read-WireName $wire
				$w = [DnsBinaryWriter]::new()
				$w.WriteName($text)
				$expected = [byte[]]@($wire | ForEach-Object { if ($_ -ge 65 -and $_ -le 90) { [byte]($_ + 32) } else { $_ } })
				# the label length byte is not a letter, but fold only the label bytes: lengths 65-90 do not occur here
				(($w.ToArray() | ForEach-Object { $_.ToString('X2') }) -join '') | Should -Be (($expected | ForEach-Object { $_.ToString('X2') }) -join '')
			}
		}

		It 'the canonical wire form of an escaped name is the original wire bytes' {
			$wire = New-WireName -Labels @([byte[]](0x61, 0x2E, 0x5C, 0x20, 0xC3), [Text.Encoding]::ASCII.GetBytes('example'))
			$text = Read-WireName $wire
			$text | Should -Be 'a\.\\\032\195.example'
			(Get-DnssecCanonicalNameWire -name $text) | Should -Be $wire
			(Get-DnssecCanonicalNameWire -name ($text + '.')) | Should -Be $wire
		}

		It 'splits only at unescaped dots' {
			[DnsBinaryWriter]::SplitName('a\.b.example.') | Should -Be @('a\.b', 'example')
			[DnsBinaryWriter]::SplitName('a\\.b') | Should -Be @('a\\', 'b')
			@([DnsBinaryWriter]::SplitName('.')).Count | Should -Be 0
			@([DnsBinaryWriter]::SplitName('')).Count | Should -Be 0
		}

		It 'still enforces the 63-octet label and 255-octet name limits' {
			$long = New-Object -TypeName System.Collections.Generic.List[byte]
			$long.Add(64); $long.AddRange([byte[]](,0x61 * 64)); $long.Add(0)
			{ Read-WireName ([byte[]]$long.ToArray()) } | Should -Throw
			{ ([DnsBinaryWriter]::new()).WriteName(('a' * 64) + '.example') } | Should -Throw
			$names = 1..5 | ForEach-Object { 'a' * 63 }
			$wireLabels = @($names | ForEach-Object { [Text.Encoding]::ASCII.GetBytes($_) })
			{ Read-WireName (New-WireName -Labels $wireLabels) } | Should -Throw
		}

		It 'canonical order compares the unescaped label bytes, so an escaped dot sorts by its byte' {
			# 'a.b' as ONE label (bytes 61 2E 62) sorts before label 'a-' ... compared by bytes under the same parent.
			(Compare-DnsCanonicalName -A 'a\.b.example' -B 'a-.example') | Should -BeGreaterThan 0
			(Compare-DnsCanonicalName -A 'a\046b.example' -B 'a\.b.example') | Should -Be 0
			(Compare-DnsCanonicalName -A 'a.b.example' -B 'a\.b.example') | Should -Not -Be 0
		}

		It 'the NSEC3 hash is computed over the unescaped wire name' {
			$h1 = Get-DnssecNsec3Hash -name 'a\.b.example.' -Algorithm 1 -Iterations 0 -salt ([byte[]]@())
			$wire = [byte[]](3, 0x61, 0x2E, 0x62, 7) + [Text.Encoding]::ASCII.GetBytes('example') + [byte[]](0)
			$sha = [Security.Cryptography.SHA1]::Create()
			try { $expected = $sha.ComputeHash($wire) } finally { $sha.Dispose() }
			$h1 | Should -Be $expected
		}
	}

	Describe 'Canonical RDATA order is ordinal' {

		BeforeAll {
			function script:New-OrderRrset {
				$rrs = foreach ($hex in 'B0', 'a1', 'A0', '10', '9F', '0B')
				{
					[DnsResourceRecord]::new('a.example', 16, 1, 300, ([byte[]]@(0, [Convert]::ToByte($hex, 16))), $null)
				}
				, @($rrs)
			}
		}

		It 'orders fixed-width hex keys byte-wise' {
			$set = New-OrderRrset
			$sorted = @(Get-DnssecCanonicalRrsetData -Rrset $set)
			(($sorted | ForEach-Object { $_.RdataKey }) -join ',') | Should -Be '00-0B,00-10,00-9F,00-A0,00-A1,00-B0'
		}

		It 'gives the same order whatever the current culture' {
			$saved = [System.Threading.Thread]::CurrentThread.CurrentCulture
			try
			{
				$orders = foreach ($c in 'en-US', 'tr-TR', 'sv-SE', 'da-DK', 'et-EE')
				{
					[System.Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo($c)
					$set = New-OrderRrset
					(@(Get-DnssecCanonicalRrsetData -Rrset $set) | ForEach-Object { $_.RdataKey }) -join ','
				}
				@($orders | Select-Object -Unique).Count | Should -Be 1
			}
			finally
			{[System.Threading.Thread]::CurrentThread.CurrentCulture = $saved}
		}
	}
}
