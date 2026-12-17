# Tests/42-SignatureDowngrade.Tests.ps1
# A signature this module cannot verify makes data Insecure only when the zone's authenticated keys offer no usable
# algorithm and key size; otherwise it is Bogus (RFC 4035 section 5.2, RFC 6840 sections 5.2 and 5.11). Offline: keys are
# generated here and every lookup is mocked.

using module dnstools

InModuleScope DnsTools {

	Describe 'Unsupported signatures cannot downgrade a signed zone' {

		BeforeAll {
			function Get-EcKey {
				param([uint16]$Flags = 257)
				$curve = [System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256')
				$ecdsa = [System.Security.Cryptography.ECDsa]::Create($curve)
				$p = $ecdsa.ExportParameters($false)
				$pub = [byte[]]($p.Q.X + $p.Q.Y)
				[pscustomobject]@{ Signer = $ecdsa; Algorithm = 13; Dnskey = [DnsDnskeyRecord]::new($Flags, 3, 13, $pub); Pub = $pub }
			}

			function Get-RsaKey {
				param([int]$Bits, [uint16]$Flags = 256)
				$rsa = [System.Security.Cryptography.RSA]::Create($Bits)
				if ($rsa.KeySize -ne $Bits) { $rsa = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList $Bits }
				$p = $rsa.ExportParameters($false)
				$pub = [byte[]](@([byte]$p.Exponent.Length) + $p.Exponent + $p.Modulus)
				[pscustomobject]@{ Signer = $rsa; Algorithm = 8; Dnskey = [DnsDnskeyRecord]::new($Flags, 3, 8, $pub); Pub = $pub }
			}

			# A key of an algorithm number the module does not implement.
			function Get-UnknownKey {
				param([uint16]$Flags = 257)
				$pub = [byte[]](1..32)
				[pscustomobject]@{ Signer = $null; Algorithm = 253; Dnskey = [DnsDnskeyRecord]::new($Flags, 3, 253, $pub); Pub = $pub }
			}

			function Get-KeyRr {
				param($Key, [string]$Owner)
				[DnsResourceRecord]::new($Owner, 48, 1, 3600, $Key.Pub, $Key.Dnskey)
			}

			function Get-SigRr {
				param($Key, [object[]]$Rrset, [string]$Signer, [switch]$Garbage)
				$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
				$rr = $Rrset[0]
				$labels = @($rr.Name.TrimEnd('.').Split('.') | Where-Object { $_ -ne '' }).Count
				$sig = [byte[]](1..64)
				if (-not $Garbage -and $Key.Algorithm -ne 253) {
					$stub = [DnsRrsigRecord]::new([uint16]$rr.Type, $Key.Algorithm, [byte]$labels, 300, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, [byte[]]@())
					$data = Get-DnssecSignedData -Rrsig $stub -Rrset $Rrset
					if ($Key.Algorithm -eq 13) { $sig = $Key.Signer.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256) }
					if ($Key.Algorithm -eq 8) { $sig = $Key.Signer.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) }
				}
				$rrsig = [DnsRrsigRecord]::new([uint16]$rr.Type, $Key.Algorithm, [byte]$labels, 300, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, $sig)
				[DnsResourceRecord]::new($rr.Name, 46, 1, 300, [byte[]]@(), $rrsig)
			}

			function Get-ARr {
				param([string]$Owner = 'www.example.com', [string]$Address = '192.0.2.1', [uint16]$Class = 1)
				[DnsResourceRecord]::new($Owner, 1, $Class, 300, ([System.Net.IPAddress]::Parse($Address).GetAddressBytes()), [DnsARecord]@{ Address = $Address })
			}

			function Get-DsRr {
				param($Key, [string]$Owner, [int]$Algorithm = 0)
				if ($Algorithm -eq 0) { $Algorithm = $Key.Algorithm }
				$digest = Get-DnssecKeyDigest -OwnerName $Owner -Dnskey $Key.Dnskey -DigestType 2
				[DnsResourceRecord]::new($Owner, 43, 1, 3600, $digest, [DnsDsRecord]::new($Key.Dnskey.KeyTag, $Algorithm, 2, $digest))
			}

			function Get-AnswerPacket {
				param([object[]]$Answers)
				$p = [DnsPacket]::new()
				$p.Header = [DnsHeader]::new(1, 0x8400, 1, [uint16]$Answers.Count, 0, 0)
				foreach ($a in $Answers) { $null = $p.Answers.Add($a) }
				$p
			}

			function Get-Verdict {
				param([object[]]$Answers, [object[]]$ZoneKeys)
				$script:zoneKeys = @($ZoneKeys | ForEach-Object { Get-KeyRr $_ 'example.com' })
				Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = 'Secure'; Reason = 'stub'; Dnskeys = $script:zoneKeys; DsRecords = @() } }
				Test-DnssecResponseSignature -Answers $Answers -RootServers '192.0.2.1'
			}
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
		}

		Context 'answer RRsets' {

			It 'is Bogus when an altered record carries only an unknown-algorithm RRSIG and the zone has an algorithm 13 key' {
				$zsk = Get-EcKey 256
				$forged = Get-ARr -Address '203.0.113.66'
				$sig = Get-SigRr (Get-UnknownKey) @($forged) 'example.com'
				$r = Get-Verdict -Answers @($forged, $sig) -ZoneKeys $zsk
				$r.Status | Should -Be 'Bogus'
			}

			It 'stays Insecure when every key of the zone uses an unsupported algorithm' {
				$key = Get-UnknownKey 256
				$a = Get-ARr
				$r = Get-Verdict -Answers @($a, (Get-SigRr $key @($a) 'example.com')) -ZoneKeys $key
				$r.Status | Should -Be 'Insecure'
			}

			It 'stays Insecure when every RSA key of the zone is below the minimum size' {
				$key = Get-RsaKey 768
				$a = Get-ARr
				$r = Get-Verdict -Answers @($a, (Get-SigRr $key @($a) 'example.com')) -ZoneKeys $key
				$r.Status | Should -Be 'Insecure'
			}

			It 'is Bogus when a forged RRSIG names a too-small key of a zone that also has a usable key' {
				$weak = Get-RsaKey 768
				$strong = Get-EcKey 257
				$forged = Get-ARr -Address '203.0.113.66'
				$r = Get-Verdict -Answers @($forged, (Get-SigRr $weak @($forged) 'example.com' -Garbage)) -ZoneKeys @($weak, $strong)
				$r.Status | Should -Be 'Bogus'
			}

			It 'is Insecure, not Bogus, when a too-small key really signed the data of a zone that also has a usable key' {
				$weak = Get-RsaKey 768
				$strong = Get-EcKey 257
				$a = Get-ARr
				$r = Get-Verdict -Answers @($a, (Get-SigRr $weak @($a) 'example.com')) -ZoneKeys @($weak, $strong)
				$r.Status | Should -Be 'Insecure'
			}

			It 'is Secure when a usable signature verifies beside an unknown-algorithm one' {
				$zsk = Get-EcKey 256
				$a = Get-ARr
				$r = Get-Verdict -Answers @($a, (Get-SigRr (Get-UnknownKey) @($a) 'example.com'), (Get-SigRr $zsk @($a) 'example.com')) -ZoneKeys $zsk
				$r.Status | Should -Be 'Secure'
			}

			It 'does not count a revoked key as a usable algorithm' {
				$revoked = Get-EcKey (257 -bor 0x80)
				$other = Get-UnknownKey 256
				$a = Get-ARr
				$r = Get-Verdict -Answers @($a, (Get-SigRr $other @($a) 'example.com')) -ZoneKeys @($revoked, $other)
				$r.Status | Should -Be 'Insecure'
			}
		}

		Context 'RRset grouping includes the class' {

			It 'verifies the IN set on its own when a record of another class shares the name and type' {
				$zsk = Get-EcKey 256
				$a = Get-ARr
				$other = Get-ARr -Address '203.0.113.9' -Class 3
				Mock Get-DnssecInsecureProof { [pscustomobject]@{ Status = 'Secure'; Zone = 'example.com'; Reason = 'stub' } }
				$r = Get-Verdict -Answers @($a, $other, (Get-SigRr $zsk @($a) 'example.com')) -ZoneKeys $zsk
				@($r.Details -match ': VALID$').Count | Should -Be 1
				$r.Status | Should -Be 'Bogus'
			}
		}

		Context 'the chain walk (DS and DNSKEY signatures)' {

			BeforeEach {
				$script:rootKey = Get-EcKey
				$script:savedAnchors = $null
				if (Get-Variable -Name TrustAnchors -Scope Script -ErrorAction SilentlyContinue) { $script:savedAnchors = $script:TrustAnchors }
				$script:TrustAnchors = @{}
				$hex = Get-DnssecKeyDigestHex -OwnerName '.' -Dnskey $script:rootKey.Dnskey -DigestType 2
				Add-DnssecTrustAnchor -Zone '.' -keyTag $script:rootKey.Dnskey.KeyTag -Algorithm 13 -DigestType 2 -DigestHex $hex
				$rootRr = Get-KeyRr $script:rootKey ''
				$script:rootPacket = Get-AnswerPacket @($rootRr, (Get-SigRr $script:rootKey @($rootRr) ''))
				Mock Invoke-DnsUdpQuery { [byte[]]@(0) }
				Mock ConvertFrom-DnsPacket { $script:rootPacket }
				Mock Test-DnsZoneApex { $false }
				Mock Resolve-DnsIterative {
					if ($Type -eq 43) { [pscustomobject]@{ Status = 'Final'; Response = $script:dsPacket } }
					else { [pscustomobject]@{ Status = 'Final'; Response = $script:keyPacket } }
				}
			}

			AfterEach {
				$script:TrustAnchors = $script:savedAnchors
			}

			It 'is Bogus when the DS RRset carries only an unknown-algorithm RRSIG and the parent has a usable key' {
				$ksk = Get-EcKey
				$ds = Get-DsRr $ksk 'example.com'
				$script:dsPacket = Get-AnswerPacket @($ds, (Get-SigRr (Get-UnknownKey) @($ds) ''))
				(Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1').Status | Should -Be 'Bogus'
			}

			It 'is Bogus when the DNSKEY RRset carries only an unknown-algorithm RRSIG and the DS names a usable key' {
				$ksk = Get-EcKey
				$ds = Get-DsRr $ksk 'example.com'
				$script:dsPacket = Get-AnswerPacket @($ds, (Get-SigRr $script:rootKey @($ds) ''))
				$kskRr = Get-KeyRr $ksk 'example.com'
				$script:keyPacket = Get-AnswerPacket @($kskRr, (Get-SigRr (Get-UnknownKey) @($kskRr) 'example.com'))
				(Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1').Status | Should -Be 'Bogus'
			}

			It 'is Bogus when the usable key of a two-algorithm DS is stripped from the DNSKEY RRset' {
				$ksk = Get-EcKey
				$odd = Get-UnknownKey
				$ds1 = Get-DsRr $ksk 'example.com'
				$ds2 = Get-DsRr $odd 'example.com'
				$script:dsPacket = Get-AnswerPacket @($ds1, $ds2, (Get-SigRr $script:rootKey @($ds1, $ds2) ''))
				$oddRr = Get-KeyRr $odd 'example.com'
				$script:keyPacket = Get-AnswerPacket @($oddRr, (Get-SigRr $odd @($oddRr) 'example.com'))
				(Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1').Status | Should -Be 'Bogus'
			}

			It 'stays Insecure when the only DS-matched key is an RSA key below the minimum size' {
				$weak = Get-RsaKey 768 257
				$ds = Get-DsRr $weak 'example.com'
				$script:dsPacket = Get-AnswerPacket @($ds, (Get-SigRr $script:rootKey @($ds) ''))
				$weakRr = Get-KeyRr $weak 'example.com'
				$script:keyPacket = Get-AnswerPacket @($weakRr, (Get-SigRr $weak @($weakRr) 'example.com'))
				(Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1').Status | Should -Be 'Insecure'
			}

			It 'stays Indeterminate when the only anchored root key uses an unsupported algorithm' {
				$odd = Get-UnknownKey
				$script:TrustAnchors = @{}
				$hex = Get-DnssecKeyDigestHex -OwnerName '.' -Dnskey $odd.Dnskey -DigestType 2
				Add-DnssecTrustAnchor -Zone '.' -keyTag $odd.Dnskey.KeyTag -Algorithm 253 -DigestType 2 -DigestHex $hex
				$oddRr = Get-KeyRr $odd ''
				$script:rootPacket = Get-AnswerPacket @($oddRr, (Get-SigRr $odd @($oddRr) ''))
				(Get-DnssecTrustedKey -Zone '.' -RootServers '192.0.2.1').Status | Should -Be 'Indeterminate'
			}

			It 'is Bogus when the root has a usable anchored key but only an unknown-algorithm signature' {
				$rootRr = Get-KeyRr $script:rootKey ''
				$script:rootPacket = Get-AnswerPacket @($rootRr, (Get-SigRr (Get-UnknownKey) @($rootRr) ''))
				(Get-DnssecTrustedKey -Zone '.' -RootServers '192.0.2.1').Status | Should -Be 'Bogus'
			}
		}
	}
}
