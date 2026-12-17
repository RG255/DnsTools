# Tests/47-RfcVectors.Tests.ps1
# DNSSEC conformance against the published examples. Fixtures\rfc-vectors.json holds records copied from the RFC texts
# (4034 section 5.4, 4035 appendix B, 5155 appendices A and B, 5702, 6605, 8080). Offline.
#
# The signatures of RFC 4035 and RFC 5155 are RSA/SHA-1, which the module refuses, so their denial records are signed
# here with a generated key and only the proof logic is under test.

using module dnstools

InModuleScope DnsTools {

	Describe 'RFC published vectors' {

		BeforeAll {
			$script:vectors = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Fixtures\rfc-vectors.json') -Raw | ConvertFrom-Json
			$script:types = @{ A = 1; NS = 2; CNAME = 5; SOA = 6; HINFO = 13; MX = 15; TXT = 16; AAAA = 28; DS = 43; RRSIG = 46; NSEC = 47; DNSKEY = 48; NSEC3 = 50; NSEC3PARAM = 51 }

			function ConvertTo-BareName { param([string]$Name) $Name.TrimEnd('.') }

			function ConvertTo-EpochSecond {
				param([string]$Value)
				if ($Value.Length -ne 14) { return [uint32]$Value }
				$t = [DateTime]::ParseExact($Value, 'yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal')
				[uint32]([DateTimeOffset]$t).ToUnixTimeSeconds()
			}

			function ConvertFrom-HexText {
				param([string]$Hex)
				[byte[]]@(for ($i = 0; $i -lt $Hex.Length; $i += 2) { [Convert]::ToByte($Hex.Substring($i, 2), 16) })
			}

			function Get-Vector {
				param([string]$Rfc, [string]$Type)
				@($script:vectors.records | Where-Object { $_.rfc -eq $Rfc -and $_.type -eq $Type })
			}

			function ConvertTo-Dnskey {
				param($Record)
				$f = @($Record.fields)
				[DnsDnskeyRecord]::new([uint16]$f[0], [byte]$f[1], [byte]$f[2], [Convert]::FromBase64String((-join $f[3..($f.Count - 1)])))
			}

			function ConvertTo-Rrsig {
				param($Record)
				$f = @($Record.fields)
				# RFC 8080 prints its RRSIGs without the algorithm field; the example's keys are all of the one algorithm.
				if ($f[3] -match '^\d{10,}$') {
					$alg = @(Get-Vector $Record.rfc 'DNSKEY')[[array]::IndexOf(@(Get-Vector $Record.rfc 'RRSIG'), $Record)].fields[2]
					$f = @($f[0], $alg) + @($f[1..($f.Count - 1)])
				}
				[DnsRrsigRecord]::new([uint16]$script:types[$f[0]], [byte]$f[1], [byte]$f[2], [uint32]$f[3], (ConvertTo-EpochSecond $f[4]), (ConvertTo-EpochSecond $f[5]),
					[uint16]$f[6], (ConvertTo-BareName $f[7]), [Convert]::FromBase64String((-join $f[8..($f.Count - 1)])))
			}

			function ConvertTo-Rr {
				param($Record)
				$name = ConvertTo-BareName $Record.owner
				$f = @($Record.fields)
				$data = $null
				switch ($Record.type) {
					'A' { $data = [DnsARecord]@{ Address = $f[0] }; $raw = [System.Net.IPAddress]::Parse($f[0]).GetAddressBytes() }
					'MX' { $data = [DnsMxRecord]::new([uint16]$f[0], (ConvertTo-BareName $f[1])); $raw = $data.ToWire() }
					'SOA' {
						$data = [DnsSoaRecord]::new((ConvertTo-BareName $f[0]), (ConvertTo-BareName $f[1]), [uint32]$f[2], [uint32]$f[3], [uint32]$f[4], [uint32]$f[5], [uint32]$f[6])
						$raw = $data.ToWire()
					}
					'NSEC' {
						$bits = [int[]]@($f[1..($f.Count - 1)] | ForEach-Object { $script:types[$_] })
						$data = [DnsNsecRecord]::new((ConvertTo-BareName $f[0]), $bits); $raw = $data.ToWire()
					}
					'NSEC3' {
						$bits = [int[]]@(if ($f.Count -gt 5) { $f[5..($f.Count - 1)] | ForEach-Object { $script:types[$_] } })
						$data = [DnsNsec3Record]::new([byte]$f[0], [byte]$f[1], [uint16]$f[2], (ConvertFrom-HexText $f[3]),
							[DnsNsec3Record]::Base32HexDecode($name.Split('.')[0]), [DnsNsec3Record]::Base32HexDecode($f[4]), $bits)
						$raw = $data.ToWire()
					}
					'DS' {
						$digest = ConvertFrom-HexText (-join $f[3..($f.Count - 1)])
						$data = [DnsDsRecord]::new([uint16]$f[0], [byte]$f[1], [byte]$f[2], $digest); $raw = $digest
					}
					default { throw "no converter for $($Record.type)" }
				}
				[DnsResourceRecord]::new($name, $script:types[$Record.type], 1, 3600, [byte[]]$raw, $data)
			}

			# A generated zone key and a signer for the appendix examples.
			function Get-ZoneKey {
				$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
				$p = $ecdsa.ExportParameters($false)
				$pub = [byte[]]($p.Q.X + $p.Q.Y)
				[pscustomobject]@{ Signer = $ecdsa; Dnskey = [DnsDnskeyRecord]::new(256, 3, 13, $pub); Pub = $pub }
			}

			function Get-SigRr {
				param($Key, [object[]]$Rrset, [string]$Signer, [int]$Labels = -1)
				$rr = $Rrset[0]
				if ($Labels -lt 0) { $Labels = @($rr.Name.Split('.') | Where-Object { $_ -ne '' -and $_ -ne '*' }).Count }
				$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
				$stub = [DnsRrsigRecord]::new([uint16]$rr.Type, 13, [byte]$Labels, 3600, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, [byte[]]@())
				$sig = $Key.Signer.SignData((Get-DnssecSignedData -Rrsig $stub -Rrset $Rrset), [System.Security.Cryptography.HashAlgorithmName]::SHA256)
				$rrsig = [DnsRrsigRecord]::new([uint16]$rr.Type, 13, [byte]$Labels, 3600, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, $sig)
				[DnsResourceRecord]::new($rr.Name, 46, 1, 3600, [byte[]]@(), $rrsig)
			}

			function Get-Case {
				param([string]$Rfc, [string]$Section)
				$case = @($script:vectors.responses | Where-Object { $_.rfc -eq $Rfc -and $_.section -eq $Section })
				if ($case.Count -ne 1) { throw "no case $Rfc $Section" }
				$case[0]
			}

			# The example's authority records, each non-NS RRset signed as zone 'example'.
			function Get-SignedPacket {
				param($Case, [int[]]$ClearOptOut = @())
				$records = @($Case.authority | Where-Object { $_.type -ne 'NS' } | ForEach-Object { ConvertTo-Rr $_ })
				foreach ($r in $records) {
					if ($r.Type -eq 50 -and $ClearOptOut.Count -gt 0) { $r.RDataObject.Flags = 0; $r.RawRData = [byte[]]$r.RDataObject.ToWire() }
				}
				$all = @($records) + @($records | ForEach-Object { Get-SigRr $script:zone @($_) 'example' })
				$p = [DnsPacket]::new()
				$p.Header = [DnsHeader]::new(1, [uint16](0x8400 -bor $Case.rcode), 1, 0, [uint16]$all.Count, 0)
				foreach ($a in $all) { $null = $p.Authority.Add($a) }
				$p
			}

			function Get-DenialVerdict {
				param($Case, [int[]]$ClearOptOut = @())
				$packet = Get-SignedPacket $Case $ClearOptOut
				Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = 'Secure'; Reason = 'stub'; Dnskeys = $script:zoneKeys; DsRecords = @() } }
				Test-DnssecNegativeResponse -Response $packet -QueryName $Case.qname -QueryType $script:types[$Case.qtype] -RootServers '192.0.2.1'
			}
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
		}

		Context 'RFC 5702, 6605 and 8080 keys, DS digests and signatures' {

			It 'computes the published key tag of every example key (<_>)' -ForEach '5702', '6605', '8080' {
				$keys = Get-Vector $_ 'DNSKEY'
				$sigs = Get-Vector $_ 'RRSIG'
				$keys.Count | Should -Be $sigs.Count
				for ($i = 0; $i -lt $keys.Count; $i++) {
					(ConvertTo-Dnskey $keys[$i]).KeyTag | Should -Be ([int](ConvertTo-Rrsig $sigs[$i]).KeyTag)
				}
			}

			It 'computes the published DS digest of every example key (<_>)' -ForEach '6605', '8080' {
				$keys = Get-Vector $_ 'DNSKEY'
				$ds = Get-Vector $_ 'DS'
				$ds.Count | Should -Be $keys.Count
				for ($i = 0; $i -lt $keys.Count; $i++) {
					$f = @($ds[$i].fields)
					$hex = Get-DnssecKeyDigestHex -OwnerName (ConvertTo-BareName $keys[$i].owner) -Dnskey (ConvertTo-Dnskey $keys[$i]) -DigestType ([int]$f[2])
					($hex -replace '[-\s]', '') | Should -Be (-join $f[3..($f.Count - 1)])
				}
			}

			It 'refuses the 512-bit RSA/SHA-256 example key at the default minimum size' {
				$rr = ConvertTo-Rr (Get-Vector '5702' 'A')[0]
				$sig = ConvertTo-Rrsig (Get-Vector '5702' 'RRSIG')[0]
				$key = ConvertTo-Dnskey (Get-Vector '5702' 'DNSKEY')[0]
				{ Test-DnssecSignature -SignedData (Get-DnssecSignedData -Rrsig $sig -Rrset @($rr)) -Rrsig $sig -Dnskey $key } | Should -Throw '*too small*'
			}

			It 'verifies the RSA/SHA-256 and RSA/SHA-512 example signatures' {
				$keys = Get-Vector '5702' 'DNSKEY'
				$sigs = Get-Vector '5702' 'RRSIG'
				$sets = Get-Vector '5702' 'A'
				for ($i = 0; $i -lt 2; $i++) {
					$rr = ConvertTo-Rr $sets[$i]
					$sig = ConvertTo-Rrsig $sigs[$i]
					$data = Get-DnssecSignedData -Rrsig $sig -Rrset @($rr)
					Test-DnssecSignature -SignedData $data -Rrsig $sig -Dnskey (ConvertTo-Dnskey $keys[$i]) -AllowWeakRsaKey | Should -BeTrue
				}
			}

			It 'verifies the ECDSA P-256 and P-384 example signatures and rejects an altered address' {
				$keys = Get-Vector '6605' 'DNSKEY'
				$sigs = Get-Vector '6605' 'RRSIG'
				$sets = Get-Vector '6605' 'A'
				for ($i = 0; $i -lt 2; $i++) {
					$sig = ConvertTo-Rrsig $sigs[$i]
					$key = ConvertTo-Dnskey $keys[$i]
					Test-DnssecSignature -SignedData (Get-DnssecSignedData -Rrsig $sig -Rrset @(ConvertTo-Rr $sets[$i])) -Rrsig $sig -Dnskey $key | Should -BeTrue
					$altered = ConvertTo-Rr ([pscustomobject]@{ owner = $sets[$i].owner; type = 'A'; fields = @('192.0.2.2') })
					Test-DnssecSignature -SignedData (Get-DnssecSignedData -Rrsig $sig -Rrset @($altered)) -Rrsig $sig -Dnskey $key | Should -BeFalse
				}
			}

			# RFC 8080 prints Labels 3 for the two-label owner example.com; the signatures were made with these fields.
			It 'verifies the Ed25519 example signatures' {
				$keys = Get-Vector '8080' 'DNSKEY'
				$sigs = Get-Vector '8080' 'RRSIG'
				$sets = Get-Vector '8080' 'MX'
				for ($i = 0; $i -lt 2; $i++) {
					$sig = ConvertTo-Rrsig $sigs[$i]
					$sig.Algorithm | Should -Be 15
					$data = Get-DnssecSignedData -Rrsig $sig -Rrset @(ConvertTo-Rr $sets[$i])
					Test-DnssecSignature -SignedData $data -Rrsig $sig -Dnskey (ConvertTo-Dnskey $keys[$i]) | Should -BeTrue
				}
			}

			It 'treats the Ed448 examples as unsupported, never as verified' {
				$keys = Get-Vector '8080' 'DNSKEY'
				foreach ($i in 2, 3) {
					$sig = ConvertTo-Rrsig (Get-Vector '8080' 'RRSIG')[$i]
					$sig.Algorithm | Should -Be 16
					{ Test-DnssecSignature -SignedData ([byte[]](1..8)) -Rrsig $sig -Dnskey (ConvertTo-Dnskey $keys[$i]) } | Should -Throw '*Unsupported*'
				}
			}
		}

		Context 'RFC 4034 section 5.4 DS example' {

			It 'computes key tag 60485 and refuses the SHA-1 digest type' {
				$key = ConvertTo-Dnskey (Get-Vector '4034' 'DNSKEY')[0]
				$key.KeyTag | Should -Be 60485
				{ Get-DnssecKeyDigest -OwnerName 'dskey.example.com' -Dnskey $key -DigestType 1 } | Should -Throw '*SHA-1*'
			}
		}

		Context 'RFC 5155 appendix A NSEC3 hashes' {

			It 'computes every published owner-name hash' {
				$salt = [byte[]](0xaa, 0xbb, 0xcc, 0xdd)
				@($script:vectors.nsec3Hashes).Count | Should -BeGreaterOrEqual 16
				foreach ($entry in $script:vectors.nsec3Hashes) {
					$got = Get-DnssecNsec3Hash -name ($entry.name + '.') -Algorithm 1 -Iterations 12 -salt $salt
					[BitConverter]::ToString($got) | Should -Be ([BitConverter]::ToString([DnsNsec3Record]::Base32HexDecode($entry.hash))) -Because $entry.name
				}
			}
		}

		Context 'RFC 4035 appendix B and RFC 5155 appendix B denial proofs' {

			BeforeAll {
				$script:zone = Get-ZoneKey
				$script:zoneKeys = @([DnsResourceRecord]::new('example', 48, 1, 3600, $script:zone.Pub, $script:zone.Dnskey))
			}

			It 'accepts the name error of <rfc> <section> as <want>' -ForEach @(
				@{ rfc = '4035'; section = 'B.2'; want = 'Secure' }
				# Every NSEC3 of the 5155 zone is opt-out, so section 9.2 forbids treating the name error as authenticated.
				@{ rfc = '5155'; section = 'B.1'; want = 'Insecure' }
			) {
				(Get-DenialVerdict (Get-Case $rfc $section)).Status | Should -Be $want
			}

			It 'accepts the 5155 B.1 name error as Secure once the opt-out flags are cleared' {
				(Get-DenialVerdict (Get-Case '5155' 'B.1') -ClearOptOut 1).Status | Should -Be 'Secure'
			}

			It 'accepts the no-data answer of <rfc> <section>' -ForEach @(
				@{ rfc = '4035'; section = 'B.3' }
				@{ rfc = '5155'; section = 'B.2' }
				@{ rfc = '5155'; section = 'B.2.1' }
			) {
				(Get-DenialVerdict (Get-Case $rfc $section)).Status | Should -Be 'Secure'
			}

			# Not implemented: a NODATA answer synthesised from a wildcard. It must not be reported as authenticated.
			It 'leaves the wildcard no-data answer of <rfc> <section> Indeterminate' -ForEach @(
				@{ rfc = '4035'; section = 'B.7' }
				@{ rfc = '5155'; section = 'B.5' }
			) {
				(Get-DenialVerdict (Get-Case $rfc $section)).Status | Should -Be 'Indeterminate'
			}

			It 'rejects the child-side DS denial of <rfc> <section>' -ForEach @(
				@{ rfc = '4035'; section = 'B.8' }
				@{ rfc = '5155'; section = 'B.6' }
			) {
				(Get-DenialVerdict (Get-Case $rfc $section)).Status | Should -Be 'Bogus'
			}

			It 'proves the unsigned delegation of <rfc> <section>' -ForEach @(
				@{ rfc = '4035'; section = 'B.5'; child = 'b.example' }
				@{ rfc = '5155'; section = 'B.3'; child = 'c.example' }
			) {
				$packet = Get-SignedPacket (Get-Case $rfc $section)
				(Test-DnssecDsAbsence -Zone $child -ParentZone 'example' -ParentKeys $script:zoneKeys -Response $packet).Proven | Should -BeTrue
			}

			It 'proves the wildcard expansion of <rfc> <section>, and not without its denial record' -ForEach @(
				@{ rfc = '4035'; section = 'B.6' }
				@{ rfc = '5155'; section = 'B.4' }
			) {
				$case = Get-Case $rfc $section
				$packet = Get-SignedPacket $case
				$owner = ConvertTo-BareName $case.qname
				(Test-DnssecWildcardProof -Owner $owner -LabelCount 2 -Authority @($packet.Authority) -Keys $script:zoneKeys -Zone 'example').Proven | Should -BeTrue
				(Test-DnssecWildcardProof -Owner $owner -LabelCount 2 -Authority @() -Keys $script:zoneKeys -Zone 'example').Proven | Should -BeFalse
				$answer = ConvertTo-Rr $case.answer[0]
				$sig = Get-SigRr $script:zone @(ConvertTo-Rr ([pscustomobject]@{ owner = '*.w.example.'; type = 'MX'; fields = $case.answer[0].fields })) 'example'
				$expanded = [DnsResourceRecord]::new($owner, 46, 1, 3600, [byte[]]@(), $sig.RDataObject)
				(Test-DnssecRrsetSignature -Rrset @($answer) -Rrsigs @($expanded) -KeyRecords $script:zoneKeys -ZoneName 'example').Valid | Should -BeTrue
			}
		}

		Context 'key tag collision, revoked key and rollover' {

			BeforeAll {
				$script:set = @(ConvertTo-Rr ([pscustomobject]@{ owner = 'www.example.'; type = 'A'; fields = @('192.0.2.5') }))
				function Get-KeyRr { param($Dnskey) [DnsResourceRecord]::new('example', 48, 1, 3600, [byte[]]$Dnskey.PublicKey, $Dnskey) }
			}

			It 'tries every key that shares the tag and algorithm' {
				$good = Get-ZoneKey
				# Swapping two 16-bit words of the public key keeps the RFC 4034 appendix B checksum, so the tag collides.
				$twin = [byte[]]$good.Pub.Clone()
				$twin[0] = $good.Pub[2]; $twin[1] = $good.Pub[3]; $twin[2] = $good.Pub[0]; $twin[3] = $good.Pub[1]
				$other = [DnsDnskeyRecord]::new(256, 3, 13, $twin)
				$other.KeyTag | Should -Be $good.Dnskey.KeyTag
				$sig = Get-SigRr $good $script:set 'example'
				(Test-DnssecRrsetSignature -Rrset $script:set -Rrsigs @($sig) -KeyRecords @((Get-KeyRr $other), (Get-KeyRr $good.Dnskey)) -ZoneName 'example').Valid | Should -BeTrue
			}

			It 'does not accept a genuine signature of a revoked key' {
				$key = Get-ZoneKey
				$revoked = [pscustomobject]@{ Signer = $key.Signer; Pub = $key.Pub; Dnskey = [DnsDnskeyRecord]::new((256 -bor 0x80), 3, 13, $key.Pub) }
				$sig = Get-SigRr $revoked $script:set 'example'
				(Test-DnssecRrsetSignature -Rrset $script:set -Rrsigs @($sig) -KeyRecords @(Get-KeyRr $revoked.Dnskey) -ZoneName 'example').Valid | Should -BeFalse
			}

			It 'verifies during a rollover with old and new signatures, whichever key is still trusted' {
				$old = Get-ZoneKey
				$new = Get-ZoneKey
				$sigs = @((Get-SigRr $old $script:set 'example'), (Get-SigRr $new $script:set 'example'))
				foreach ($trusted in @($old, $new)) {
					(Test-DnssecRrsetSignature -Rrset $script:set -Rrsigs $sigs -KeyRecords @(Get-KeyRr $trusted.Dnskey) -ZoneName 'example').Valid | Should -BeTrue
				}
			}
		}
	}
}
