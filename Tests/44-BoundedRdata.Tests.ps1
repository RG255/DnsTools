# Tests/44-BoundedRdata.Tests.ps1
# A record's parser stays inside RDLENGTH and uses all of it; a length that does not fit the packet is rejected.
# Packets are built here byte by byte. No network.

using module dnstools

InModuleScope DnsTools {

	Describe 'Bounded RDATA parsing' {

		BeforeAll {
			# Wire form of a name, uncompressed.
			function Get-NameByte {
				param([string]$Name)
				$out = @()
				foreach ($label in @($Name.Split('.') | Where-Object { $_ -ne '' }))
				{ $out += [byte]$label.Length; $out += [System.Text.Encoding]::ASCII.GetBytes($label) }
				[byte[]]($out + [byte]0)
			}

			function Get-U16 { param([int]$Value) [byte[]]@(($Value -shr 8), ($Value -band 0xFF)) }

			# A response with one question (example.com) and one answer whose owner is a pointer to the question name.
			# -Declared overrides the RDLENGTH written; -Trailing adds bytes after the record.
			function Get-Packet {
				param([int]$Type, [byte[]]$RData, [int]$Declared = -1, [byte[]]$Trailing = @(), [string]$Owner = 'example.com')
				if ($Declared -lt 0) { $Declared = $RData.Length }
				$p = [byte[]]@(0, 1, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0)
				$p += Get-NameByte $Owner
				$p += Get-U16 $Type
				$p += [byte[]]@(0, 1)
				$p += [byte[]]@(0xC0, 0x0C)
				$p += Get-U16 $Type
				$p += [byte[]]@(0, 1, 0, 0, 1, 0x2C)
				$p += Get-U16 $Declared
				$p += $RData
				$p += $Trailing
				[byte[]]$p
			}

			$script:ns = Get-NameByte 'ns1.example.com'
			$script:ptr = [byte[]]@(0xC0, 0x0C)
			$script:soa = [byte[]]($script:ns + $script:ptr + [byte[]](1..20))
			$script:rrsig = [byte[]](@(0, 1, 13, 2, 0, 0, 1, 0x2C, 0x7F, 0, 0, 0, 0, 0, 0, 1, 0x30, 0x39) + (Get-NameByte 'example.com') + (1..64))
			$script:bitmap = [byte[]]@(0, 1, 0x40)
		}

		Context 'valid records of every parsed type' {

			It 'parses <Name>' -ForEach @(
				@{ Name = 'A'; Type = 1; Data = { [byte[]]@(192, 0, 2, 1) } }
				@{ Name = 'AAAA'; Type = 28; Data = { [byte[]](1..16) } }
				@{ Name = 'NS'; Type = 2; Data = { $script:ns } }
				@{ Name = 'CNAME compressed'; Type = 5; Data = { $script:ptr } }
				@{ Name = 'PTR'; Type = 12; Data = { $script:ns } }
				@{ Name = 'DNAME'; Type = 39; Data = { $script:ns } }
				@{ Name = 'SOA'; Type = 6; Data = { $script:soa } }
				@{ Name = 'MX'; Type = 15; Data = { [byte[]](@(0, 10) + $script:ptr) } }
				@{ Name = 'TXT'; Type = 16; Data = { [byte[]]@(2, 104, 105, 0, 1, 120) } }
				@{ Name = 'empty TXT'; Type = 16; Data = { [byte[]]@() } }
				@{ Name = 'SRV'; Type = 33; Data = { [byte[]](@(0, 1, 0, 2, 0, 80) + $script:ns) } }
				@{ Name = 'NAPTR'; Type = 35; Data = { [byte[]](@(0, 1, 0, 2, 1, 85, 1, 115, 0) + $script:ns) } }
				@{ Name = 'RP'; Type = 17; Data = { [byte[]]($script:ns + $script:ptr) } }
				@{ Name = 'DNSKEY'; Type = 48; Data = { [byte[]](@(1, 1, 3, 13) + (1..64)) } }
				@{ Name = 'DS'; Type = 43; Data = { [byte[]](@(0, 1, 13, 2) + (1..32)) } }
				@{ Name = 'RRSIG'; Type = 46; Data = { $script:rrsig } }
				@{ Name = 'NSEC'; Type = 47; Data = { [byte[]]($script:ns + $script:bitmap) } }
				@{ Name = 'NSEC3'; Type = 50; Data = { [byte[]](@(1, 0, 0, 0, 0, 20) + (1..20) + $script:bitmap) } }
				@{ Name = 'SSHFP'; Type = 44; Data = { [byte[]]@(1, 1, 170) } }
				@{ Name = 'TLSA'; Type = 52; Data = { [byte[]]@(3, 1, 1, 170) } }
				@{ Name = 'IPSECKEY'; Type = 45; Data = { [byte[]]@(10, 1, 2, 192, 0, 2, 1, 5, 6) } }
				@{ Name = 'OPENPGPKEY'; Type = 61; Data = { [byte[]]@(1, 2, 3) } }
				@{ Name = 'URI'; Type = 256; Data = { [byte[]]@(0, 1, 0, 1, 120) } }
				@{ Name = 'CAA'; Type = 257; Data = { [byte[]]@(0, 5, 105, 115, 115, 117, 101, 120) } }
				@{ Name = 'unknown type'; Type = 65280; Data = { [byte[]]@(1, 2, 3, 4) } }
			) {
				$data = [byte[]]@(& $Data)
				# NSEC3 reads the owner hash from the first label, so it needs a base32hex owner.
				$owner = 'example.com'
				if ($Type -eq 50) { $owner = '0123456789abcdefghijklmnopqrstuv.com' }
				$packet = ConvertFrom-DnsPacket -packet (Get-Packet -Type $Type -RData $data -Owner $owner)
				@($packet.Answers).Count | Should -Be 1
				@($packet.Answers[0].RawRData).Count | Should -Be $data.Length
			}
		}

		Context 'RDLENGTH that does not fit the record' {

			It 'rejects <Name>' -ForEach @(
				@{ Name = 'MX with RDLENGTH 1'; Type = 15; Data = { [byte[]](@(0, 10) + $script:ptr) }; Declared = 1 }
				@{ Name = 'SOA with RDLENGTH 2'; Type = 6; Data = { $script:soa }; Declared = 2 }
				@{ Name = 'TXT string running past RDLENGTH'; Type = 16; Data = { [byte[]]@(5, 104, 105, 106, 107, 108) }; Declared = 3 }
				@{ Name = 'NS name running past RDLENGTH'; Type = 2; Data = { $script:ns }; Declared = 3 }
				@{ Name = 'NSEC bitmap running past RDLENGTH'; Type = 47; Data = { [byte[]]($script:ns + @(0, 4, 0x40, 0, 0, 0)) }; Declared = 20 }
				@{ Name = 'CAA tag running past RDLENGTH'; Type = 257; Data = { [byte[]]@(0, 5, 105, 115, 115, 117, 101) }; Declared = 3 }
				@{ Name = 'DNSKEY shorter than its fixed fields'; Type = 48; Data = { [byte[]]@(1, 1, 3, 13) }; Declared = 3 }
			) {
				$bytes = Get-Packet -Type $Type -RData ([byte[]](& $Data)) -Declared $Declared
				{ ConvertFrom-DnsPacket -packet $bytes } | Should -Throw
			}

			It 'rejects <Name> because part of the RDATA is unused' -ForEach @(
				@{ Name = 'an NS record with a spare byte'; Type = 2; Data = { [byte[]]($script:ns + 7) } }
				@{ Name = 'an MX record with a spare byte'; Type = 15; Data = { [byte[]](@(0, 10) + $script:ptr + 7) } }
				@{ Name = 'an SOA record with spare bytes'; Type = 6; Data = { [byte[]]($script:soa + 1 + 2) } }
			) {
				{ ConvertFrom-DnsPacket -packet (Get-Packet -Type $Type -RData ([byte[]](& $Data))) } | Should -Throw '*unused byte*'
			}

			It 'rejects an <Name> record of the wrong size' -ForEach @(
				@{ Name = 'A'; Type = 1; Length = 16 }
				@{ Name = 'AAAA'; Type = 28; Length = 4 }
			) {
				{ ConvertFrom-DnsPacket -packet (Get-Packet -Type $Type -RData ([byte[]](1..$Length))) } | Should -Throw '*length*'
			}

			It 'rejects RDLENGTH past the end of the packet for type <Type>, naming it' -ForEach @(
				@{ Type = 1 }, @{ Type = 2 }, @{ Type = 15 }, @{ Type = 16 }, @{ Type = 65280 }
			) {
				$bytes = Get-Packet -Type $Type -RData ([byte[]]@(1, 2, 3, 4)) -Declared 200
				{ ConvertFrom-DnsPacket -packet $bytes } | Should -Throw '*RDLENGTH 200 runs past the end of the packet*'
			}

			It 'does not let a record read into the bytes that follow it' {
				$bytes = Get-Packet -Type 16 -RData ([byte[]]@(6, 104)) -Trailing ([byte[]](1..20))
				{ ConvertFrom-DnsPacket -packet $bytes } | Should -Throw
			}

			It 'rejects an OPT record whose RDLENGTH runs past the packet' {
				$bytes = [byte[]](@(0, 1, 0x84, 0, 0, 0, 0, 0, 0, 0, 0, 1) + @(0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 9, 1, 2))
				{ ConvertFrom-DnsPacket -packet $bytes } | Should -Throw '*OPT record RDLENGTH*'
			}
		}

		Context 'names' {

			It 'rejects a compression pointer that points forward' {
				$r = [DnsBinaryReader]::new([byte[]]@(0xC0, 0x02, 1, 97, 0))
				{ $r.ReadName() } | Should -Throw '*earlier data*'
			}

			It 'follows a pointer out of a record to an earlier name' {
				$packet = ConvertFrom-DnsPacket -packet (Get-Packet -Type 5 -RData $script:ptr)
				$packet.Answers[0].RDataObject.Target | Should -Be 'example.com'
			}

			It 'keeps the case of an NSEC next name in canonical RDATA' {
				$next = [byte[]]@(3, 87, 87, 87, 0)
				$packet = ConvertFrom-DnsPacket -packet (Get-Packet -Type 47 -RData ([byte[]]($next + $script:bitmap)))
				$canonical = $packet.Answers[0].GetCanonicalRData()
				($canonical[0..4] -join ',') | Should -Be ($next -join ',')
			}
		}
	}
}
