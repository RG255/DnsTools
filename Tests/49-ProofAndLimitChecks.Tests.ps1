# Tests/49-ProofAndLimitChecks.Tests.ps1
# Denial proofs that rest on a delegation or DNAME record, compression pointer chains, unsigned multi-owner answers,
# a DS set naming a strong and an undersized key, and RRSIG Labels. Offline: keys are generated here, lookups are mocked.

using module dnstools

InModuleScope DnsTools {

	Describe 'Proof and limit checks' {

		BeforeAll {
			function Get-EcKey {
				param([uint16]$Flags = 257)
				$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
				$p = $ecdsa.ExportParameters($false)
				$pub = [byte[]]($p.Q.X + $p.Q.Y)
				[pscustomobject]@{ Signer = $ecdsa; Algorithm = 13; Dnskey = [DnsDnskeyRecord]::new($Flags, 3, 13, $pub); Pub = $pub }
			}

			function Get-RsaKey {
				param([int]$Bits, [uint16]$Flags = 257)
				$rsa = [System.Security.Cryptography.RSA]::Create($Bits)
				if ($rsa.KeySize -ne $Bits) { $rsa = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList $Bits }
				$p = $rsa.ExportParameters($false)
				$pub = [byte[]](@([byte]$p.Exponent.Length) + $p.Exponent + $p.Modulus)
				[pscustomobject]@{ Signer = $rsa; Algorithm = 8; Dnskey = [DnsDnskeyRecord]::new($Flags, 3, 8, $pub); Pub = $pub }
			}

			function Get-KeyRr { param($Key, [string]$Owner) [DnsResourceRecord]::new($Owner, 48, 1, 3600, $Key.Pub, $Key.Dnskey) }

			function Get-SigRr {
				param($Key, [object[]]$Rrset, [string]$Signer, [int]$Labels = -1, [switch]$Unknown)
				$rr = $Rrset[0]
				if ($Labels -lt 0) { $Labels = @($rr.Name.Split('.') | Where-Object { $_ -ne '' -and $_ -ne '*' }).Count }
				$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
				$alg = $Key.Algorithm
				if ($Unknown) { $alg = 253 }
				$stub = [DnsRrsigRecord]::new([uint16]$rr.Type, $alg, [byte]$Labels, 3600, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, [byte[]]@())
				$sig = [byte[]](1..64)
				if (-not $Unknown) {
					$data = Get-DnssecSignedData -Rrsig $stub -Rrset $Rrset
					if ($alg -eq 13) { $sig = $Key.Signer.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256) }
					if ($alg -eq 8) { $sig = $Key.Signer.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) }
				}
				$rrsig = [DnsRrsigRecord]::new([uint16]$rr.Type, $alg, [byte]$Labels, 3600, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, $sig)
				[DnsResourceRecord]::new($rr.Name, 46, 1, 3600, [byte[]]@(), $rrsig)
			}

			function Get-Hash { param([string]$Name) Get-DnssecNsec3Hash -name ($Name + '.') -Algorithm 1 -Iterations 0 -salt ([byte[]]@()) }

			# An NSEC3 record; Match hashes a name into the owner, otherwise the span covers every other hash.
			function Get-Nsec3Rr {
				param([string]$Zone, [string]$Match, [int[]]$Types = @(), [byte]$Flags = 0, [string]$Label = 'span')
				$owner = [byte[]]::new(20)
				$next = [byte[]](@(255) * 20)
				if ($Match) {
					$owner = [byte[]](Get-Hash $Match)
					$next = [byte[]]$owner.Clone()
					$next[19] = [byte](($next[19] + 1) % 256)
					$Label = 'm' + $owner[0] + $owner[1]
				}
				$data = [DnsNsec3Record]::new(1, $Flags, 0, [byte[]]@(), $owner, $next, $Types)
				[DnsResourceRecord]::new("$Label.$Zone", 50, 1, 3600, [byte[]]$data.ToWire(), $data)
			}

			function Get-NsecRr {
				param([string]$Owner, [string]$Next, [int[]]$Types)
				$data = [DnsNsecRecord]::new($Next, $Types)
				[DnsResourceRecord]::new($Owner, 47, 1, 3600, [byte[]]$data.ToWire(), $data)
			}

			function Get-SoaRr {
				param([string]$Owner)
				$soa = [DnsSoaRecord]::new('ns.example', 'h.example', 1, 2, 3, 4, 5)
				[DnsResourceRecord]::new($Owner, 6, 1, 3600, [byte[]]$soa.ToWire(), $soa)
			}

			function Get-ARr {
				param([string]$Owner, [string]$Address = '192.0.2.1')
				[DnsResourceRecord]::new($Owner, 1, 1, 300, ([System.Net.IPAddress]::Parse($Address).GetAddressBytes()), [DnsARecord]@{ Address = $Address })
			}

			function Get-Packet {
				param([object[]]$Answers = @(), [object[]]$Authority = @(), [uint16]$Rcode = 0)
				$p = [DnsPacket]::new()
				$p.Header = [DnsHeader]::new(1, [uint16](0x8400 -bor $Rcode), 1, [uint16]$Answers.Count, [uint16]$Authority.Count, 0)
				foreach ($a in $Answers) { $null = $p.Answers.Add($a) }
				foreach ($a in $Authority) { $null = $p.Authority.Add($a) }
				$p
			}

			# Authority records plus their signatures by the zone key.
			function Get-Signed { param([object[]]$Records, $Key, [string]$Zone) @($Records) + @($Records | ForEach-Object { Get-SigRr $Key @($_) $Zone }) }
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
		}

		Context 'closest encloser that is a delegation or has a DNAME (RFC 5155 section 8.3)' {

			BeforeAll {
				$script:zk = Get-EcKey 256
				$script:zkRr = @(Get-KeyRr $script:zk 'com')
				function Get-Absence {
					param([int[]]$EncloserTypes, [string]$Encloser, [string]$Child)
					$records = @((Get-Nsec3Rr -Zone 'com' -Match $Encloser -Types $EncloserTypes), (Get-Nsec3Rr -Zone 'com' -Flags 1))
					$response = Get-Packet -Authority (Get-Signed $records $script:zk 'com')
					Test-DnssecDsAbsence -Zone $Child -ParentZone 'com' -ParentKeys $script:zkRr -Response $response
				}
			}

			It 'accepts an opt-out proof whose closest encloser is the zone apex' {
				(Get-Absence -Encloser 'com' -EncloserTypes 2, 6, 46 -Child 'unsigned.com').Proven | Should -BeTrue
			}

			It 'rejects an opt-out proof whose closest encloser is <Name>' -ForEach @(
				@{ Name = 'a delegation (NS, no SOA)'; Types = @(2, 43, 46) }
				@{ Name = 'a DNAME owner'; Types = @(39, 46) }
			) {
				(Get-Absence -Encloser 'signed.com' -EncloserTypes $Types -Child 'host.signed.com').Proven | Should -BeFalse
			}

			It 'does not let the standalone NXDOMAIN helper use a <Name> closest encloser' -ForEach @(
				@{ Name = 'delegation'; Types = @(2) }
				@{ Name = 'DNAME'; Types = @(39) }
			) {
				$records = @((Get-Nsec3Rr -Zone 'com' -Match 'signed.com' -Types $Types).RDataObject, (Get-Nsec3Rr -Zone 'com').RDataObject)
				(Test-DnssecNsec3Nxdomain -QueryName 'host.signed.com' -Nsec3Records $records -HashAlgorithm 1 -Iterations 0 -salt ([byte[]]@())).Nxdomain | Should -BeFalse
			}

			It 'does not let the standalone NODATA helper use a delegation record for another type than DS' {
				$records = @((Get-Nsec3Rr -Zone 'com' -Match 'signed.com' -Types 2).RDataObject)
				(Test-DnssecNsec3Nodata -QueryName 'signed.com' -QueryType 1 -Nsec3Records $records -HashAlgorithm 1 -Iterations 0 -salt ([byte[]]@())).Nodata | Should -BeFalse
			}

			It 'is Bogus for an NSEC3 name error whose closest encloser has a DNAME' {
				$records = @((Get-SoaRr 'com'), (Get-Nsec3Rr -Zone 'com' -Match 'sub.com' -Types 39, 46), (Get-Nsec3Rr -Zone 'com'))
				Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = 'Secure'; Reason = 'stub'; Dnskeys = $script:zkRr; DsRecords = @() } }
				$response = Get-Packet -Authority (Get-Signed $records $script:zk 'com') -Rcode 3
				(Test-DnssecNegativeResponse -Response $response -QueryName 'x.sub.com' -QueryType 1 -RootServers '192.0.2.1').Status | Should -Be 'Bogus'
			}

			It 'is Bogus for an NSEC name error covered by a DNAME owner above the name' {
				$records = @((Get-SoaRr 'com'), (Get-NsecRr 'com' 'z.com' @(2, 6, 39, 46, 47)))
				Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = 'Secure'; Reason = 'stub'; Dnskeys = $script:zkRr; DsRecords = @() } }
				$response = Get-Packet -Authority (Get-Signed $records $script:zk 'com') -Rcode 3
				(Test-DnssecNegativeResponse -Response $response -QueryName 'm.com' -QueryType 1 -RootServers '192.0.2.1').Status | Should -Be 'Bogus'
			}

			It 'does not prove a wildcard expansion with an NSEC from a <Name> above the name' -ForEach @(
				@{ Name = 'delegation'; Types = @(2, 46, 47) }
				@{ Name = 'DNAME owner'; Types = @(39, 46, 47) }
			) {
				$authority = Get-Signed @(Get-NsecRr 'sub.com' 'zz.com' $Types) $script:zk 'com'
				(Test-DnssecWildcardProof -Owner 'a.b.sub.com' -LabelCount 2 -Authority $authority -Keys $script:zkRr -Zone 'com').Proven | Should -BeFalse
			}
		}

		Context 'compression pointer chains' {

			BeforeAll {
				# 'a' and root at offset 0, then entries that each point at the previous one, with or without a label of their own.
				function Get-Chain {
					param([int]$Hops, [switch]$Labelled)
					$bytes = New-Object System.Collections.Generic.List[byte]
					$bytes.AddRange([byte[]](1, 97, 0))
					$previous = 0
					for ($i = 0; $i -lt $Hops; $i++) {
						$at = $bytes.Count
						if ($Labelled) { $bytes.AddRange([byte[]](1, 97)) }
						$bytes.AddRange([byte[]]((0xC0 -bor ($previous -shr 8)), ($previous -band 0xFF)))
						$previous = $at
					}
					$r = [DnsBinaryReader]::new($bytes.ToArray())
					$r.Position = $previous
					$r
				}
			}

			It 'reads the longest possible name compressed one label at a time (127 labels)' {
				(Get-Chain -Hops 126 -Labelled).ReadName().Split('.').Count | Should -Be 127
			}

			It 'allows 127 pointers and rejects the 128th' {
				(Get-Chain -Hops 127).ReadName() | Should -Be 'a'
				{ (Get-Chain -Hops 128).ReadName() } | Should -Throw '*compression pointer*'
			}
		}

		Context 'an answer without any RRSIG' {

			BeforeAll {
				function Get-CnameRr {
					param([string]$Owner, [string]$Target)
					$cn = [DnsCnameRecord]::new($Target)
					[DnsResourceRecord]::new($Owner, 5, 1, 300, $cn.ToWire(), $cn)
				}
			}

			BeforeEach {
				Mock Get-DnssecInsecureProof {
					if ($Name -like '*unsigned.test') { return [pscustomobject]@{ Status = 'Insecure'; Zone = 'unsigned.test'; Reason = 'stub' } }
					if ($Name -like '*unknown.test') { return [pscustomobject]@{ Status = 'Indeterminate'; Zone = 'unknown.test'; Reason = 'stub' } }
					[pscustomobject]@{ Status = 'Secure'; Zone = 'signed.test'; Reason = 'stub' }
				}
			}

			It 'is Bogus when a later owner is in a signed zone' {
				$answers = @((Get-CnameRr 'w.unsigned.test' 'www.signed.test'), (Get-ARr 'www.signed.test' '203.0.113.66'))
				(Test-DnssecResponseSignature -Answers $answers -RootServers '192.0.2.1').Status | Should -Be 'Bogus'
			}

			It 'stays Unsigned when every owner is provably unsigned' {
				$answers = @((Get-CnameRr 'w.unsigned.test' 'www.unsigned.test'), (Get-ARr 'www.unsigned.test'))
				(Test-DnssecResponseSignature -Answers $answers -RootServers '192.0.2.1').Status | Should -Be 'Unsigned'
			}

			It 'is Indeterminate, not Unsigned, when <Name>' -ForEach @(
				@{ Name = 'the zone is not proven unsigned'; Owners = @('www.unknown.test') }
				@{ Name = 'only some owners are proven unsigned'; Owners = @('a.unsigned.test', 'www.unknown.test') }
			) {
				$answers = @($Owners | ForEach-Object { Get-ARr $_ '203.0.113.66' })
				(Test-DnssecResponseSignature -Answers $answers -RootServers '192.0.2.1').Status | Should -Be 'Indeterminate'
			}

			It 'checks where a cut-short unsigned CNAME chain ends' {
				Mock Test-DnssecNegativeResponse { [pscustomobject]@{ Status = 'Bogus'; Kind = 'NODATA'; Details = @('stub') } }
				$answers = @(Get-CnameRr 'w.unsigned.test' 'www.signed.test')
				$r = Test-DnssecResponseSignature -Answers $answers -Response (Get-Packet -Answers $answers) -QueryName 'w.unsigned.test' -QueryType 1 -RootServers '192.0.2.1'
				$r.Status | Should -Be 'Bogus'
			}
		}

		Context 'a DS set naming a strong and an undersized key' {

			BeforeEach {
				function Get-DsRr {
					param($Key)
					$digest = Get-DnssecKeyDigest -OwnerName 'example.com' -Dnskey $Key.Dnskey -DigestType 2
					[DnsResourceRecord]::new('example.com', 43, 1, 3600, $digest, [DnsDsRecord]::new($Key.Dnskey.KeyTag, $Key.Algorithm, 2, $digest))
				}
				$script:rootKey = Get-EcKey
				$script:savedAnchors = $null
				if (Get-Variable -Name TrustAnchors -Scope Script -ErrorAction SilentlyContinue) { $script:savedAnchors = $script:TrustAnchors }
				$script:TrustAnchors = @{}
				$hex = Get-DnssecKeyDigestHex -OwnerName '.' -Dnskey $script:rootKey.Dnskey -DigestType 2
				Add-DnssecTrustAnchor -Zone '.' -keyTag $script:rootKey.Dnskey.KeyTag -Algorithm 13 -DigestType 2 -DigestHex $hex
				$rootRr = Get-KeyRr $script:rootKey ''
				$script:rootPacket = Get-Packet -Answers @($rootRr, (Get-SigRr $script:rootKey @($rootRr) ''))
				$script:weak = Get-RsaKey 768
				Mock Invoke-DnsUdpQuery { [byte[]]@(0) }
				Mock ConvertFrom-DnsPacket { $script:rootPacket }
				Mock Test-DnsZoneApex { $false }
				Mock Resolve-DnsIterative {
					if ($Type -eq 43) { [pscustomobject]@{ Status = 'Final'; Response = $script:dsPacket } }
					else { [pscustomobject]@{ Status = 'Final'; Response = $script:keyPacket } }
				}
				function Initialize-Reply {
					param([object[]]$DsKeys, [object[]]$KeyRrset, [object[]]$KeySigs)
					$ds = @($DsKeys | ForEach-Object { Get-DsRr $_ })
					$script:dsPacket = Get-Packet -Answers (@($ds) + @(Get-SigRr $script:rootKey $ds ''))
					$script:keyPacket = Get-Packet -Answers (@($KeyRrset) + @($KeySigs))
				}
			}

			AfterEach {
				$script:TrustAnchors = $script:savedAnchors
			}

			It 'is Bogus when the strong <Name> key is removed and only a junk signature is offered' -ForEach @(
				@{ Name = 'ECDSA'; Rsa = $false }
				@{ Name = 'RSA'; Rsa = $true }
			) {
				$strong = if ($Rsa) { Get-RsaKey 2048 } else { Get-EcKey }
				$weakRr = Get-KeyRr $script:weak 'example.com'
				Initialize-Reply -DsKeys $strong, $script:weak -KeyRrset $weakRr -KeySigs (Get-SigRr $script:weak @($weakRr) 'example.com' -Unknown)
				(Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1').Status | Should -Be 'Bogus'
			}

			It 'is Bogus when the strong signature is stripped and only the genuine weak one is left' {
				$strong = Get-EcKey
				$keys = @((Get-KeyRr $strong 'example.com'), (Get-KeyRr $script:weak 'example.com'))
				Initialize-Reply -DsKeys $strong, $script:weak -KeyRrset $keys -KeySigs (Get-SigRr $script:weak $keys 'example.com')
				(Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1').Status | Should -Be 'Bogus'
			}

			It 'stays Insecure when both DS records name undersized keys that are all present' {
				$other = Get-RsaKey 768
				$keys = @((Get-KeyRr $script:weak 'example.com'), (Get-KeyRr $other 'example.com'))
				Initialize-Reply -DsKeys $script:weak, $other -KeyRrset $keys -KeySigs (Get-SigRr $script:weak $keys 'example.com')
				(Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1').Status | Should -Be 'Insecure'
			}
		}

		Context 'RRSIG Labels (RFC 4035 section 5.3.1)' {

			It 'rejects <Name>' -ForEach @(
				@{ Name = 'more labels than the owner has'; Owner = 'example.com'; Labels = 3 }
				@{ Name = 'a count that includes the wildcard label'; Owner = '*.example.com'; Labels = 3 }
			) {
				$key = Get-EcKey 256
				$set = @(Get-ARr $Owner)
				$sig = Get-SigRr $key $set 'example.com' -Labels $Labels
				(Test-DnssecRrsetSignature -Rrset $set -Rrsigs @($sig) -KeyRecords @(Get-KeyRr $key 'example.com') -ZoneName 'example.com').Valid | Should -BeFalse
			}

			It 'accepts a queried wildcard owner and an expanded name' -ForEach @(
				@{ Owner = '*.example.com' }
				@{ Owner = 'a.b.example.com' }
			) {
				$key = Get-EcKey 256
				$set = @(Get-ARr $Owner)
				$sig = Get-SigRr $key $set 'example.com' -Labels 2
				(Test-DnssecRrsetSignature -Rrset $set -Rrsigs @($sig) -KeyRecords @(Get-KeyRr $key 'example.com') -ZoneName 'example.com').Valid | Should -BeTrue
			}
		}
	}
}
