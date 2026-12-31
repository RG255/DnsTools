# Tests/35-AmendedReviewFixes.Tests.ps1
# Amendment of 2026-11-24: SHA-1 and RSA size policy, offline import, NSEC3 ceiling, clock skew, TLS policy for DoT / DoH,
# DoH per-request timeout and error text, trust-anchor validFrom, name length limit, duplicate records, link detection by
# reparse tag and the shared admin-only path check. Everything runs in-process; nothing touches the network.

using module dnstools

InModuleScope DnsTools {

	Describe "Policy settings" {

		It "ships the documented defaults" {
			[int]$script:DnssecMinRsaBits | Should -Be 1024
			[int]$script:DnssecClockSkewSeconds | Should -Be 30
			[int]$script:DnssecMaxNsec3Iterations | Should -Be 2500
		}
	}

	Describe "SHA-1 is not accepted; minimum RSA key size" {

		BeforeAll {
			function script:Get-PolicyKey {
				param([int]$Bits = 2048, [int]$Algorithm = 8)
				$rsa = [System.Security.Cryptography.RSA]::Create($Bits)
				$p = $rsa.ExportParameters($false)
				$pub = [byte[]]@($p.Exponent.Length) + $p.Exponent + $p.Modulus
				[pscustomobject]@{ Rsa = $rsa; Pub = $pub; Dnskey = [DnsDnskeyRecord]::new(256, 3, $Algorithm, $pub) }
			}

			function script:Get-PolicyRrsig {
				param([int]$Algorithm, [byte[]]$Signature)
				$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
				[DnsRrsigRecord]::new(1, $Algorithm, 2, 300, ($now + 3600), ($now - 3600), 1, 'example.com', $Signature)
			}
		}

		It "reports no support for RSA/SHA-1 algorithms or DS digest type 1" {
			foreach ($a in 5, 7) { Test-DnssecAlgorithmSupported -Algorithm $a | Should -BeFalse }
			Test-DnssecAlgorithmSupported -DigestType 1 | Should -BeFalse
			foreach ($a in 8, 10, 13, 14, 15) { Test-DnssecAlgorithmSupported -Algorithm $a | Should -BeTrue }
			foreach ($d in 2, 4) { Test-DnssecAlgorithmSupported -DigestType $d | Should -BeTrue }
		}

		It "does not compute a SHA-1 DS digest" {
			$k = Get-PolicyKey -Bits 1024
			{ Get-DnssecKeyDigest -OwnerName 'example.com' -Dnskey $k.Dnskey -DigestType 1 } | Should -Throw '*SHA-1*'
		}

		It "counts the bits of an RSA modulus, ignoring leading zero bytes" {
			(Get-DnssecRsaKeyBit -PublicKey (Get-PolicyKey -Bits 1024).Pub) | Should -Be 1024
			(Get-DnssecRsaKeyBit -PublicKey (Get-PolicyKey -Bits 2048).Pub) | Should -Be 2048
			$k = Get-PolicyKey -Bits 1024
			$padded = [byte[]]@($k.Pub[0]) + $k.Pub[1..($k.Pub.Length - 1)]
			$exp = [int]$k.Pub[0]
			$withZero = [byte[]]($k.Pub[0..$exp] + [byte[]]@(0, 0) + $k.Pub[($exp + 1)..($k.Pub.Length - 1)])
			(Get-DnssecRsaKeyBit -PublicKey $withZero) | Should -Be 1024
			$null = $padded
		}

		It "returns 0 bits for a malformed RSA key" {
			(Get-DnssecRsaKeyBit -PublicKey $null) | Should -Be 0
			(Get-DnssecRsaKeyBit -PublicKey ([byte[]](1, 2))) | Should -Be 0
			(Get-DnssecRsaKeyBit -PublicKey ([byte[]](200, 1, 2))) | Should -Be 0
		}

		It "accepts a 1024-bit RSA/SHA-256 key by default" {
			$k = Get-PolicyKey -Bits 1024
			$data = [byte[]](1..40)
			$sig = $k.Rsa.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			Test-DnssecSignature -SignedData $data -Rrsig (Get-PolicyRrsig -Algorithm 8 -Signature $sig) -Dnskey $k.Dnskey | Should -BeTrue
		}

		It "refuses a 512-bit RSA key unless the minimum is lowered" {
			$k = Get-PolicyKey -Bits 512
			$data = [byte[]](1..40)
			$sig = $k.Rsa.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			$rrsig = Get-PolicyRrsig -Algorithm 8 -Signature $sig
			{ Test-DnssecSignature -SignedData $data -Rrsig $rrsig -Dnskey $k.Dnskey } | Should -Throw '*too small*'
			$saved = $script:DnssecMinRsaBits
			try
			{
				$script:DnssecMinRsaBits = 512
				Test-DnssecSignature -SignedData $data -Rrsig $rrsig -Dnskey $k.Dnskey | Should -BeTrue
			}
			finally { $script:DnssecMinRsaBits = $saved }
		}

		It "honours a raised minimum" {
			$k = Get-PolicyKey -Bits 1024
			$data = [byte[]](1..40)
			$sig = $k.Rsa.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			$saved = $script:DnssecMinRsaBits
			try
			{
				$script:DnssecMinRsaBits = 2048
				{ Test-DnssecSignature -SignedData $data -Rrsig (Get-PolicyRrsig -Algorithm 8 -Signature $sig) -Dnskey $k.Dnskey } | Should -Throw '*too small*'
			}
			finally { $script:DnssecMinRsaBits = $saved }
		}
	}

	Describe "Trust chain with SHA-1 material and small RSA keys" {

		BeforeAll {
			function script:New-ChainKey {
				param([int]$RsaBits = 0)
				if ($RsaBits -gt 0) {
					$rsa = [System.Security.Cryptography.RSA]::Create($RsaBits)
					$p = $rsa.ExportParameters($false)
					$pub = [byte[]]@($p.Exponent.Length) + $p.Exponent + $p.Modulus
					return [pscustomobject]@{ Rsa = $rsa; Ecdsa = $null; Dnskey = [DnsDnskeyRecord]::new(257, 3, 8, $pub); Pub = $pub }
				}
				$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
				$q = $ecdsa.ExportParameters($false)
				$pub = [byte[]]($q.Q.X + $q.Q.Y)
				[pscustomobject]@{ Rsa = $null; Ecdsa = $ecdsa; Dnskey = [DnsDnskeyRecord]::new(257, 3, 13, $pub); Pub = $pub }
			}

			function script:New-KeyRr {
				param($Key, [string]$Owner)
				[DnsResourceRecord]::new($Owner, 48, 1, 3600, $Key.Pub, $Key.Dnskey)
			}

			function script:New-SigRr {
				param($Key, [object[]]$Rrs, [string]$Signer)
				$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
				$first = $Rrs[0]
				$labels = @($first.Name.TrimEnd('.').Split('.') | Where-Object { $_ -ne '' }).Count
				$alg = [int]$Key.Dnskey.Algorithm
				$stub = [DnsRrsigRecord]::new([uint16]$first.Type, $alg, [byte]$labels, 300, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, [byte[]]@())
				$data = Get-DnssecSignedData -Rrsig $stub -Rrset $Rrs
				if ($Key.Rsa) { $sig = $Key.Rsa.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) }
				else { $sig = $Key.Ecdsa.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256) }
				[DnsResourceRecord]::new($first.Name, 46, 1, 300, [byte[]]@(), [DnsRrsigRecord]::new([uint16]$first.Type, $alg, [byte]$labels, 300, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, $sig))
			}

			function script:New-DsRr {
				param($Key, [string]$Owner, [byte]$DigestType = 2, [byte]$Algorithm = 0)
				$digest = Get-DnssecKeyDigest -OwnerName $Owner -Dnskey $Key.Dnskey -DigestType 2
				if ($DigestType -ne 2) { $digest = [byte[]](1..20) }
				if ($Algorithm -eq 0) { $Algorithm = $Key.Dnskey.Algorithm }
				$ds = [DnsDsRecord]::new($Key.Dnskey.KeyTag, $Algorithm, $DigestType, $digest)
				[DnsResourceRecord]::new($Owner, 43, 1, 3600, $digest, $ds)
			}

			function script:New-AnswerPacket {
				param([object[]]$Answers)
				$p = [DnsPacket]::new()
				$p.Header = [DnsHeader]::new(1, 0x8400, 1, [uint16]$Answers.Count, 0, 0)
				foreach ($a in $Answers) { $null = $p.Answers.Add($a) }
				$p
			}
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
			$script:rootKey = New-ChainKey
			$rootRr = New-KeyRr $script:rootKey ''
			$script:rootPacket = New-AnswerPacket @($rootRr, (New-SigRr $script:rootKey @($rootRr) ''))
			$script:savedAnchors = $null
			if (Get-Variable -Name TrustAnchors -Scope Script -ErrorAction SilentlyContinue) { $script:savedAnchors = $script:TrustAnchors }
			$script:TrustAnchors = @{}
			$hex = Get-DnssecKeyDigestHex -OwnerName '.' -Dnskey $script:rootKey.Dnskey -DigestType 2
			Add-DnssecTrustAnchor -Zone '.' -keyTag $script:rootKey.Dnskey.KeyTag -Algorithm 13 -DigestType 2 -DigestHex $hex
			Mock Invoke-DnsUdpQuery { [byte[]]@(0) }
			Mock ConvertFrom-DnsPacket { $script:rootPacket }
			Mock Test-DnsZoneApex { $false }
		}

		AfterEach {
			$script:TrustAnchors = $script:savedAnchors
		}

		It "treats a zone whose only DS is SHA-1 as Insecure, never Secure" {
			$ksk = New-ChainKey
			$ds = New-DsRr $ksk 'example.com' -DigestType 1
			$script:dsPacket = New-AnswerPacket @($ds, (New-SigRr $script:rootKey @($ds) ''))
			Mock Resolve-DnsIterative { [pscustomobject]@{ Status = 'Final'; Response = $script:dsPacket } }
			$r = Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1'
			$r.Status | Should -Be 'Insecure'
			$r.Reason | Should -Match 'SHA-1'
		}

		It "treats a DS that names an RSA/SHA-1 algorithm as Insecure, never Secure" {
			$ksk = New-ChainKey
			foreach ($alg in 5, 7) {
				$ds = New-DsRr $ksk 'example.com' -Algorithm $alg
				$script:dsPacket = New-AnswerPacket @($ds, (New-SigRr $script:rootKey @($ds) ''))
				Mock Resolve-DnsIterative { [pscustomobject]@{ Status = 'Final'; Response = $script:dsPacket } }
				(Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1' -Cache @{}).Status | Should -Be 'Insecure'
			}
		}

		It "lets the SHA-256 DS decide when a SHA-1 DS is published beside it" {
			$ksk = New-ChainKey
			$dsOld = New-DsRr $ksk 'example.com' -DigestType 1
			$dsNew = New-DsRr $ksk 'example.com'
			$kskRr = New-KeyRr $ksk 'example.com'
			$script:dsPacket = New-AnswerPacket @($dsOld, $dsNew, (New-SigRr $script:rootKey @($dsOld, $dsNew) ''))
			$script:keyPacket = New-AnswerPacket @($kskRr, (New-SigRr $ksk @($kskRr) 'example.com'))
			Mock Resolve-DnsIterative {
				if ($Type -eq 43) { [pscustomobject]@{ Status = 'Final'; Response = $script:dsPacket } }
				else { [pscustomobject]@{ Status = 'Final'; Response = $script:keyPacket } }
			}
			(Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1').Status | Should -Be 'Secure'
		}

		It "reports Insecure, not Secure, when the zone's RSA key is below the minimum size" {
			$ksk = New-ChainKey -RsaBits 512
			$ds = New-DsRr $ksk 'example.com'
			$kskRr = New-KeyRr $ksk 'example.com'
			$script:dsPacket = New-AnswerPacket @($ds, (New-SigRr $script:rootKey @($ds) ''))
			$script:keyPacket = New-AnswerPacket @($kskRr, (New-SigRr $ksk @($kskRr) 'example.com'))
			Mock Resolve-DnsIterative {
				if ($Type -eq 43) { [pscustomobject]@{ Status = 'Final'; Response = $script:dsPacket } }
				else { [pscustomobject]@{ Status = 'Final'; Response = $script:keyPacket } }
			}
			$r = Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1'
			$r.Status | Should -Be 'Insecure'
			$r.Reason | Should -Match 'minimum'
		}

		It "accepts the same 512-bit zone when the minimum is lowered, and a 1024-bit zone by default" {
			$saved = $script:DnssecMinRsaBits
			try
			{
				foreach ($case in @(@{ Bits = 1024; Min = 1024 }, @{ Bits = 512; Min = 512 })) {
					$script:DnssecMinRsaBits = $case.Min
					$ksk = New-ChainKey -RsaBits $case.Bits
					$ds = New-DsRr $ksk 'example.com'
					$kskRr = New-KeyRr $ksk 'example.com'
					$script:dsPacket = New-AnswerPacket @($ds, (New-SigRr $script:rootKey @($ds) ''))
					$script:keyPacket = New-AnswerPacket @($kskRr, (New-SigRr $ksk @($kskRr) 'example.com'))
					Mock Resolve-DnsIterative {
						if ($Type -eq 43) { [pscustomobject]@{ Status = 'Final'; Response = $script:dsPacket } }
						else { [pscustomobject]@{ Status = 'Final'; Response = $script:keyPacket } }
					}
					(Get-DnssecTrustedKey -Zone 'example.com' -RootServers '192.0.2.1' -Cache @{}).Status | Should -Be 'Secure'
				}
			}
			finally { $script:DnssecMinRsaBits = $saved }
		}
	}

	Describe "Test-DnssecDsForDnskey (older report path)" {

		It "does not throw for a SHA-1 or digest-type-0 DS and still matches the SHA-256 DS" {
			$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
			$q = $ecdsa.ExportParameters($false)
			$pub = [byte[]]($q.Q.X + $q.Q.Y)
			$dnskey = [DnsDnskeyRecord]::new(257, 3, 13, $pub)
			$keyRr = [DnsResourceRecord]::new('example.com', 48, 1, 3600, $pub, $dnskey)
			$good = Get-DnssecKeyDigest -OwnerName 'example.com' -Dnskey $dnskey -DigestType 2
			$mk = {
				param([byte]$DigestType, [byte[]]$Digest)
				$d = [DnsDsRecord]::new($dnskey.KeyTag, 13, $DigestType, $Digest)
				[DnsResourceRecord]::new('example.com', 43, 1, 3600, $Digest, $d)
			}
			$set = @((& $mk 1 ([byte[]](1..20))), (& $mk 0 ([byte[]](0))), (& $mk 2 $good))
			$r = @(Test-DnssecDsForDnskey -DsRrset $set -DnskeyRrset @($keyRr) -ChildZoneName 'example.com')
			$r.Count | Should -Be 3
			$r[0].Valid | Should -BeFalse
			$r[1].Valid | Should -BeFalse
			$r[2].Valid | Should -BeTrue
		}

		It "does not match a key that is not a zone key" {
			$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
			$q = $ecdsa.ExportParameters($false)
			$pub = [byte[]]($q.Q.X + $q.Q.Y)
			$dnskey = [DnsDnskeyRecord]::new(0, 3, 13, $pub)
			$keyRr = [DnsResourceRecord]::new('example.com', 48, 1, 3600, $pub, $dnskey)
			$digest = Get-DnssecKeyDigest -OwnerName 'example.com' -Dnskey $dnskey -DigestType 2
			$ds = [DnsDsRecord]::new($dnskey.KeyTag, 13, 2, $digest)
			$dsRr = [DnsResourceRecord]::new('example.com', 43, 1, 3600, $digest, $ds)
			(Test-DnssecDsForDnskey -DsRrset @($dsRr) -DnskeyRrset @($keyRr) -ChildZoneName 'example.com')[0].Valid | Should -BeFalse
		}
	}

	Describe "Clock skew on RRSIG validity" {

		BeforeAll {
			$script:sig = [DnsRrsigRecord]::new(1, 13, 2, 300, 200000, 100000, 1, 'example.com', [byte[]](1..64))
		}

		It "accepts a time inside the window" {
			Test-DnssecTimeWindow -Rrsig $script:sig -Now 150000 | Should -BeTrue
		}

		It "accepts up to 30 seconds before inception and rejects 31" {
			Test-DnssecTimeWindow -Rrsig $script:sig -Now (100000 - 30) | Should -BeTrue
			Test-DnssecTimeWindow -Rrsig $script:sig -Now (100000 - 31) | Should -BeFalse
		}

		It "accepts up to 30 seconds after expiration and rejects 31" {
			Test-DnssecTimeWindow -Rrsig $script:sig -Now (200000 + 30) | Should -BeTrue
			Test-DnssecTimeWindow -Rrsig $script:sig -Now (200000 + 31) | Should -BeFalse
		}

		It "follows the DnssecClockSkewSeconds setting" {
			$saved = $script:DnssecClockSkewSeconds
			try
			{
				$script:DnssecClockSkewSeconds = 0
				Test-DnssecTimeWindow -Rrsig $script:sig -Now (100000 - 1) | Should -BeFalse
				Test-DnssecTimeWindow -Rrsig $script:sig -Now 100000 | Should -BeTrue
				$script:DnssecClockSkewSeconds = 120
				Test-DnssecTimeWindow -Rrsig $script:sig -Now (200000 + 100) | Should -BeTrue
			}
			finally { $script:DnssecClockSkewSeconds = $saved }
		}

		It "still uses the real clock when no time is given" {
			$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
			$live = [DnsRrsigRecord]::new(1, 13, 2, 300, ($now + 3600), ($now - 3600), 1, 'example.com', [byte[]](1..64))
			Test-DnssecTimeWindow -Rrsig $live | Should -BeTrue
			$old = [DnsRrsigRecord]::new(1, 13, 2, 300, ($now - 3600), ($now - 7200), 1, 'example.com', [byte[]](1..64))
			Test-DnssecTimeWindow -Rrsig $old | Should -BeFalse
		}
	}

	Describe "One NSEC3 iteration ceiling" {

		It "accepts 0 and the limit, rejects one more and negative counts" {
			Test-DnssecNsec3IterationLimit -Iterations 0 | Should -BeTrue
			Test-DnssecNsec3IterationLimit -Iterations 2500 | Should -BeTrue
			Test-DnssecNsec3IterationLimit -Iterations 2501 | Should -BeFalse
			Test-DnssecNsec3IterationLimit -Iterations -1 | Should -BeFalse
		}

		It "follows the DnssecMaxNsec3Iterations setting" {
			$saved = $script:DnssecMaxNsec3Iterations
			try
			{
				$script:DnssecMaxNsec3Iterations = 100
				Test-DnssecNsec3IterationLimit -Iterations 101 | Should -BeFalse
				$script:DnssecMaxNsec3Iterations = 3000
				Test-DnssecNsec3IterationLimit -Iterations 3000 | Should -BeTrue
			}
			finally { $script:DnssecMaxNsec3Iterations = $saved }
		}

		It "makes the hash function itself refuse an iteration count over the limit" {
			{ Get-DnssecNsec3Hash -name 'example.com.' -Algorithm 1 -Iterations 2501 -salt ([byte[]]@()) } | Should -Throw '*iteration*'
			(Get-DnssecNsec3Hash -name 'example.com.' -Algorithm 1 -Iterations 2500 -salt ([byte[]]@(1, 2))).Length | Should -Be 20
		}

		It "makes the standalone NXDOMAIN and NODATA proofs refuse before doing any hashing" {
			Mock Find-DnssecNsec3ClosestEncloser { $null }
			$nx = Test-DnssecNsec3Nxdomain -QueryName 'a.example.com' -Nsec3Records @() -HashAlgorithm 1 -Iterations 2501 -salt ([byte[]]@())
			$nx.Nxdomain | Should -BeFalse
			$nx.Reason | Should -Match 'exceed'
			$nd = Test-DnssecNsec3Nodata -QueryName 'a.example.com' -QueryType 1 -Nsec3Records @() -HashAlgorithm 1 -Iterations 2501 -salt ([byte[]]@())
			$nd.Nodata | Should -BeFalse
			$nd.Reason | Should -Match 'exceed'
			Should -Invoke Find-DnssecNsec3ClosestEncloser -Times 0 -Exactly
		}

		It "is the only ceiling used by the three live paths (no private 2500 any more)" {
			$funcDir = Join-Path -Path $PSScriptRoot -ChildPath '..\Functions'
			foreach ($name in 'Test-DnssecDsAbsence', 'Test-DnssecNegativeResponse', 'Test-DnssecWildcardProof') {
				$file = [System.IO.Path]::GetFullPath((Join-Path -Path $funcDir -ChildPath ($name + '.ps1')))
				$ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
				$calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Test-DnssecNsec3IterationLimit' }, $true))
				$calls.Count | Should -BeGreaterThan 0 -Because "$name must call the shared limit"
				$literals = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ConstantExpressionAst] -and $n.Value -is [int] -and $n.Value -eq 2500 }, $true))
				$literals.Count | Should -Be 0 -Because "$name must not carry its own 2500"
			}
		}
	}

	Describe "Bounded key-tag collision loop" {

		BeforeAll {
			function script:New-CollidingKeyRr {
				param([int]$Tag)
				$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
				$q = $ecdsa.ExportParameters($false)
				$pub = [byte[]]($q.Q.X + $q.Q.Y)
				$k = [DnsDnskeyRecord]::new(257, 3, 13, $pub)
				$k.KeyTag = [uint16]$Tag
				[DnsResourceRecord]::new('example.com', 48, 1, 3600, $pub, $k)
			}
			function script:New-OwnedSig {
				param([int]$Tag)
				$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
				[DnsResourceRecord]::new('www.example.com', 46, 1, 300, [byte[]]@(), [DnsRrsigRecord]::new(1, 13, 3, 300, ($now + 3600), ($now - 3600), [uint16]$Tag, 'example.com', [byte[]](1..64)))
			}
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
			$script:checks = 0
			Mock Test-DnssecRrsig { $script:checks++; [pscustomobject]@{ Valid = $false; Reason = 'no' } }
			$script:rrset = @([DnsResourceRecord]::new('www.example.com', 1, 1, 300, ([byte[]](192, 0, 2, 1)), $null))
		}

		It "tries at most 8 of many same-tag keys for one signature" {
			$keys = @(1..20 | ForEach-Object { New-CollidingKeyRr -Tag 777 })
			$r = Test-DnssecRrsetSignature -Rrset $script:rrset -Rrsigs @(New-OwnedSig -Tag 777) -KeyRecords $keys -ZoneName 'example.com'
			$r.Valid | Should -BeFalse
			$script:checks | Should -Be 8
			$r.Reason | Should -Match 'only the first 8'
		}

		It "stops after 64 signature checks however many signatures there are" {
			$keys = @(1..8 | ForEach-Object { New-CollidingKeyRr -Tag 777 })
			$sigs = @(1..30 | ForEach-Object { New-OwnedSig -Tag 777 })
			$r = Test-DnssecRrsetSignature -Rrset $script:rrset -Rrsigs $sigs -KeyRecords $keys -ZoneName 'example.com'
			$r.Valid | Should -BeFalse
			$script:checks | Should -Be 64
			$r.Reason | Should -Match 'verification limit'
		}
	}

	Describe "Trust anchor validity window" {

		BeforeAll {
			$script:t0 = [DateTimeOffset]::new(2026, 11, 24, 12, 0, 0, [TimeSpan]::Zero)
		}

		It "uses an anchor with no bounds" {
			Test-DnssecTrustAnchorWindow -Now $script:t0 | Should -BeTrue
			Test-DnssecTrustAnchorWindow -ValidFrom '' -ValidUntil '' -Now $script:t0 | Should -BeTrue
		}

		It "uses an anchor that became valid in the past" {
			Test-DnssecTrustAnchorWindow -ValidFrom '2010-07-15T00:00:00+00:00' -Now $script:t0 | Should -BeTrue
		}

		It "uses an anchor that becomes valid exactly now" {
			Test-DnssecTrustAnchorWindow -ValidFrom '2026-11-24T12:00:00+00:00' -Now $script:t0 | Should -BeTrue
		}

		It "allows 30 seconds of skew on validFrom and no more" {
			Test-DnssecTrustAnchorWindow -ValidFrom '2026-11-24T12:00:30+00:00' -Now $script:t0 | Should -BeTrue
			Test-DnssecTrustAnchorWindow -ValidFrom '2026-11-24T12:00:31+00:00' -Now $script:t0 | Should -BeFalse
		}

		It "refuses an anchor that is not valid yet" {
			Test-DnssecTrustAnchorWindow -ValidFrom '2999-01-01T00:00:00+00:00' -Now $script:t0 | Should -BeFalse
		}

		It "refuses an expired anchor and keeps one that has not expired" {
			Test-DnssecTrustAnchorWindow -ValidUntil '2026-11-24T11:59:59+00:00' -Now $script:t0 | Should -BeFalse
			Test-DnssecTrustAnchorWindow -ValidUntil '2026-11-24T12:00:00+00:00' -Now $script:t0 | Should -BeTrue
			Test-DnssecTrustAnchorWindow -ValidUntil '2999-01-01T00:00:00+00:00' -Now $script:t0 | Should -BeTrue
		}

		It "refuses an anchor whose date cannot be read" {
			Test-DnssecTrustAnchorWindow -ValidFrom 'not a date' -Now $script:t0 | Should -BeFalse
		}

		It "Update-DnssecTrustAnchorFile skips an anchor that is not valid yet" {
			$xml = '<?xml version="1.0"?><TrustAnchor id="x" source="y"><Zone>.</Zone>' +
			'<KeyDigest id="a" validFrom="2010-07-15T00:00:00+00:00"><KeyTag>1</KeyTag><Algorithm>8</Algorithm><DigestType>2</DigestType><Digest>AABBCC</Digest></KeyDigest>' +
			'<KeyDigest id="b" validFrom="2999-01-01T00:00:00+00:00"><KeyTag>2</KeyTag><Algorithm>8</Algorithm><DigestType>2</DigestType><Digest>DDEEFF</Digest></KeyDigest></TrustAnchor>'
			Mock Invoke-WebRequest { [pscustomobject]@{ RawContentStream = [System.IO.MemoryStream]::new([System.Text.Encoding]::UTF8.GetBytes($xml)) } }
			Mock Import-DnssecTrustAnchorFile { }
			$out = Join-Path -Path $TestDrive -ChildPath 'anchors.json'
			$null = Update-DnssecTrustAnchorFile -OutputPath $out -Force -SkipSignatureCheck 6>$null
			$written = @(Get-Content -LiteralPath $out -Raw | ConvertFrom-Json)
			$written.Count | Should -Be 1
			$written[0].KeyTag | Should -Be 1
		}

		It "Import-DnssecTrustAnchorFile does not load an entry that is not valid yet" {
			$saved = $null
			if (Get-Variable -Name TrustAnchors -Scope Script -ErrorAction SilentlyContinue) { $saved = $script:TrustAnchors }
			try
			{
				$script:TrustAnchors = @{}
				$file = Join-Path -Path $TestDrive -ChildPath 'import.json'
				'[{"Zone":".","KeyTag":1,"Algorithm":8,"DigestType":2,"DigestHex":"AA"},{"Zone":".","KeyTag":2,"Algorithm":8,"DigestType":2,"DigestHex":"BB","validFrom":"2999-01-01T00:00:00+00:00"}]' | Set-Content -LiteralPath $file
				Import-DnssecTrustAnchorFile -Path $file
				@($script:TrustAnchors['.']).Count | Should -Be 1
				@($script:TrustAnchors['.'])[0].KeyTag | Should -Be 1
			}
			finally { $script:TrustAnchors = $saved }
		}
	}

	Describe "Name length limit in ReadName" {

		BeforeAll {
			function script:New-LabelByte {
				param([int]$Length, [char]$Char = 'a')
				[byte[]]@([byte]$Length) + [byte[]]@(1..$Length | ForEach-Object { [byte][char]$Char })
			}
		}

		It "accepts a name of exactly 255 octets" {
			# 63 + 63 + 63 + 61 label bytes: 4 length bytes + 250 label bytes + the root byte = 255
			$wire = [byte[]]((New-LabelByte 63 'a') + (New-LabelByte 63 'b') + (New-LabelByte 63 'c') + (New-LabelByte 61 'd') + [byte[]]@(0))
			$wire.Length | Should -Be 255
			$r = [DnsBinaryReader]::new($wire)
			$name = $r.ReadName()
			$name.Split('.').Count | Should -Be 4
			$r.Position | Should -Be 255
		}

		It "rejects a name of 256 octets" {
			$wire = [byte[]]((New-LabelByte 63 'a') + (New-LabelByte 63 'b') + (New-LabelByte 63 'c') + (New-LabelByte 62 'd') + [byte[]]@(0))
			$wire.Length | Should -Be 256
			$r = [DnsBinaryReader]::new($wire)
			{ $r.ReadName() } | Should -Throw '*255*'
		}

		It "counts the whole name when it is assembled through a compression pointer" {
			$first = [byte[]]((New-LabelByte 63 'a') + (New-LabelByte 63 'b') + (New-LabelByte 63 'c') + [byte[]]@(0))
			# second name: one label + pointer to offset 0; total wire length = label + 192 + 1
			$ok = [byte[]]($first + (New-LabelByte 61 'd') + [byte[]]@(0xC0, 0x00))
			$r = [DnsBinaryReader]::new($ok)
			$r.Position = $first.Length
			$null = $r.ReadName()
			$r.Position | Should -Be $ok.Length
			$tooLong = [byte[]]($first + (New-LabelByte 62 'd') + [byte[]]@(0xC0, 0x00))
			$r2 = [DnsBinaryReader]::new($tooLong)
			$r2.Position = $first.Length
			{ $r2.ReadName() } | Should -Throw '*255*'
		}

		It "still rejects a label of 64 octets and a compression loop" {
			$bad = [byte[]]((New-LabelByte 64 'a') + [byte[]]@(0))
			{ ([DnsBinaryReader]::new($bad)).ReadName() } | Should -Throw '*label length*'
			$loop = [byte[]](3, 97, 97, 97, 192, 0)
			{ ([DnsBinaryReader]::new($loop)).ReadName() } | Should -Throw '*loop*'
		}
	}

	Describe "Duplicate records in a signed RRset" {

		BeforeAll {
			$script:rrA = [DnsResourceRecord]::new('a.example', 1, 1, 300, ([byte[]](1, 2, 3, 4)), $null)
			$script:rrB = [DnsResourceRecord]::new('a.example', 1, 1, 300, ([byte[]](5, 6, 7, 8)), $null)
			$script:rrAdup = [DnsResourceRecord]::new('a.example', 1, 1, 999, ([byte[]](1, 2, 3, 4)), $null)
			$script:sigRec = [DnsRrsigRecord]::new(1, 13, 2, 300, 200000, 100000, 1, 'example', [byte[]](1..64))
		}

		It "keeps one copy of identical records in canonical order" {
			$sorted = @(Get-DnssecCanonicalRrsetData -Rrset @($script:rrB, $script:rrA, $script:rrAdup))
			$sorted.Count | Should -Be 2
			$sorted[0].RdataWire | Should -Be ([byte[]](1, 2, 3, 4))
			$sorted[1].RdataWire | Should -Be ([byte[]](5, 6, 7, 8))
		}

		It "builds the same signed data with and without a duplicate" {
			$plain = Get-DnssecSignedData -Rrsig $script:sigRec -Rrset @($script:rrA, $script:rrB)
			$dup = Get-DnssecSignedData -Rrsig $script:sigRec -Rrset @($script:rrA, $script:rrB, $script:rrAdup)
			$dup | Should -Be $plain
		}
	}

	Describe "TLS policy for DoT and DoH" {

		BeforeAll {
			function script:Invoke-Evaluate {
				param([string]$Errors, [string[]]$Statuses = @(), [bool]$FailOnUnknown = $false)
				$accept = $false
				$flags = [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags[]]@($Statuses | ForEach-Object { [System.Enum]::Parse([System.Security.Cryptography.X509Certificates.X509ChainStatusFlags], $_) })
				$e = [System.Enum]::Parse([System.Net.Security.SslPolicyErrors], $Errors)
				$status = [DnsToolsNative09.TlsCertificateCheck]::Evaluate($e, $flags, $FailOnUnknown, [ref]$accept)
				[pscustomobject]@{ Status = $status; Accept = $accept }
			}
			$null = New-DnsTlsCertificateCheck
		}

		It "uses TLS 1.2 (and 1.3 where it exists) and never an old protocol" {
			$set = Get-DnsTlsProtocolSet
			($set -band [System.Security.Authentication.SslProtocols]::Tls12) | Should -Not -Be 0
			foreach ($old in 'Ssl2', 'Ssl3', 'Tls', 'Tls11', 'Default') {
				if ([System.Enum]::GetNames([System.Security.Authentication.SslProtocols]) -contains $old) {
					$bit = [System.Enum]::Parse([System.Security.Authentication.SslProtocols], $old)
					if ([int]$bit -ne 0) { (($set -band $bit) -eq $bit) | Should -BeFalse -Because "$old must not be enabled" }
				}
			}
			$has13 = [System.Enum]::GetNames([System.Security.Authentication.SslProtocols]) -contains 'Tls13'
			$set.ToString().Contains('Tls13') | Should -Be $has13
		}

		It "accepts a clean handshake" {
			$r = Invoke-Evaluate -Errors 'None'
			$r.Status | Should -Be 'Good'
			$r.Accept | Should -BeTrue
		}

		It "refuses a revoked certificate whatever the policy" {
			foreach ($strict in $false, $true) {
				$r = Invoke-Evaluate -Errors 'RemoteCertificateChainErrors' -Statuses 'Revoked' -FailOnUnknown $strict
				$r.Status | Should -Be 'Revoked'
				$r.Accept | Should -BeFalse
			}
		}

		It "allows an unknown revocation status unless unknown must fail" {
			foreach ($flag in 'RevocationStatusUnknown', 'OfflineRevocation') {
				$lenient = Invoke-Evaluate -Errors 'RemoteCertificateChainErrors' -Statuses $flag
				$lenient.Status | Should -Be 'Unknown'
				$lenient.Accept | Should -BeTrue
				$strict = Invoke-Evaluate -Errors 'RemoteCertificateChainErrors' -Statuses $flag -FailOnUnknown $true
				$strict.Status | Should -Be 'Unknown'
				$strict.Accept | Should -BeFalse
			}
		}

		It "never lets an unknown revocation status excuse another chain problem" {
			$r = Invoke-Evaluate -Errors 'RemoteCertificateChainErrors' -Statuses 'RevocationStatusUnknown', 'UntrustedRoot'
			$r.Status | Should -Be 'Rejected'
			$r.Accept | Should -BeFalse
		}

		It "refuses a name mismatch and a chain error nothing explains" {
			(Invoke-Evaluate -Errors 'RemoteCertificateNameMismatch').Accept | Should -BeFalse
			(Invoke-Evaluate -Errors 'RemoteCertificateChainErrors').Accept | Should -BeFalse
			(Invoke-Evaluate -Errors 'RemoteCertificateNameMismatch, RemoteCertificateChainErrors' -Statuses 'RevocationStatusUnknown').Accept | Should -BeFalse
		}

		It "records subject, issuer and not-after of the server certificate" {
			$key = [System.Security.Cryptography.RSA]::Create(2048)
			$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=doh.example.test', $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			$cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
			$check = New-DnsTlsCertificateCheck
			$chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
			$check.ValidateSsl($null, $cert, $chain, [System.Net.Security.SslPolicyErrors]::None) | Should -BeTrue
			$check.Last.Subject | Should -Be 'CN=doh.example.test'
			$check.Last.Issuer | Should -Be 'CN=doh.example.test'
			$check.Last.NotAfter | Should -BeGreaterThan ([DateTime]::Now.AddDays(20))
			$check.Last.RevocationStatus | Should -Be 'Good'
		}

		It "keeps the rejection reason for the error message" {
			$key = [System.Security.Cryptography.RSA]::Create(2048)
			$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=bad.example.test', $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			$cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
			$check = New-DnsTlsCertificateCheck
			$check.ValidateSsl($null, $cert, [System.Security.Cryptography.X509Certificates.X509Chain]::new(), [System.Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) | Should -BeFalse
			$check.FailureReason | Should -Match 'not accepted'
			$check.Last.RevocationStatus | Should -Be 'Rejected'
		}

		It "Write-DnsTlsDetail shows the issuer and warns once when the revocation status is unknown" {
			$info = [pscustomobject]@{ Subject = 'CN=s'; Issuer = 'CN=Some Issuer'; NotAfter = [DateTime]::Now.AddDays(5); Protocol = 'Tls12'; RevocationStatus = 'Unknown'; RevocationNote = 'n' }
			$out = Write-DnsTlsDetail -TlsInfo $info -WarningVariable w -Verbose 4>&1 3>$null
			(@($out) -join ' ') | Should -Match 'Some Issuer'
			@($w).Count | Should -Be 1
			$good = [pscustomobject]@{ Subject = 'CN=s'; Issuer = 'CN=Some Issuer'; NotAfter = [DateTime]::Now.AddDays(5); Protocol = 'Tls12'; RevocationStatus = 'Good'; RevocationNote = $null }
			$null = Write-DnsTlsDetail -TlsInfo $good -WarningVariable w2 -WarningAction SilentlyContinue
			@($w2).Count | Should -Be 0
		}

		It "Format-DnsIterativeResult carries the Tls property on a failed transport too" {
			$tls = [pscustomobject]@{ Subject = 'CN=s'; Issuer = 'CN=Some Issuer'; NotAfter = [DateTime]::Now; Protocol = ''; RevocationStatus = 'Revoked'; RevocationNote = 'revoked' }
			$raw = [pscustomobject]@{ Status = 'BailOut'; Reason = 'Transport error: x' }
			$raw | Add-Member -NotePropertyName Tls -NotePropertyValue $tls
			$f = Format-DnsIterativeResult -Result $raw -QueryName 'example.com' -QueryType 'A(1)'
			$f.Tls.Issuer | Should -Be 'CN=Some Issuer'
			$f.Status | Should -Be 'BailOut'
		}

		It "DnsDotClient turns the helper's record into a result property" {
			$key = [System.Security.Cryptography.RSA]::Create(2048)
			$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=dot.example.test', $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			$cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
			$check = New-DnsTlsCertificateCheck
			$null = $check.ValidateSsl($null, $cert, [System.Security.Cryptography.X509Certificates.X509Chain]::new(), [System.Net.Security.SslPolicyErrors]::None)
			$client = [DnsDotClient]::new('127.0.0.1', 853)
			$client.RequireRevocationStatus | Should -BeFalse
			$info = $client.DescribeTls($check, $null)
			$info.Issuer | Should -Be 'CN=dot.example.test'
			$info.RevocationStatus | Should -Be 'Good'
		}
	}

	Describe "DoH client: per-request timeout, real error text, certificate details" {

		BeforeAll {
			Add-Type -AssemblyName System.Net.Http
			if (-not ('DohSlowHandler' -as [type]))
			{
				$refs = @('System.Net.Http')
				if ($PSVersionTable.PSEdition -eq 'Core')
				{$refs += 'System.Net.Primitives'}
				Add-Type -ReferencedAssemblies $refs -TypeDefinition @'
using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
public class DohSlowHandler : HttpMessageHandler
{
	public int DelayMs = 0;
	public bool Fail = false;
	protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
	{
		if (DelayMs > 0) { await Task.Delay(DelayMs, cancellationToken); }
		if (Fail) { throw new HttpRequestException("An error occurred while sending the request.", new System.IO.IOException("the real reason: connection reset by peer")); }
		byte[] body = await request.Content.ReadAsByteArrayAsync();
		body[2] = (byte)(body[2] | 0x80);
		var resp = new HttpResponseMessage(HttpStatusCode.OK);
		resp.Content = new ByteArrayContent(body);
		return resp;
	}
}
'@
			}
			$script:slow = New-Object -TypeName DohSlowHandler
			[DnsDohClient]::SharedCheck = $null
			[DnsDohClient]::SharedClient = New-Object -TypeName System.Net.Http.HttpClient -ArgumentList $script:slow
			# The strict pool is stubbed too: left empty it would make a real client.
			[DnsDohClient]::StrictCheck = $null
			[DnsDohClient]::StrictClient = [DnsDohClient]::SharedClient
			$script:slowClientTimeout = ([DnsDohClient]::SharedClient).Timeout
			$script:query = [DnsPacket]::new()
			$script:query.Header = [DnsHeader]::new(4321, 0x0100, 1, 0, 0, 0)
			$script:query.Questions.Add([DnsQuestion]::new('example.com', 1, 1))
		}

		AfterAll {
			[DnsDohClient]::SharedClient = $null
			[DnsDohClient]::SharedCheck = $null
			[DnsDohClient]::StrictClient = $null
			[DnsDohClient]::StrictCheck = $null
		}

		BeforeEach {
			$script:slow.DelayMs = 0
			$script:slow.Fail = $false
		}

		It "defaults to a 10 second per-request timeout" {
			([DnsDohClient]::new('https://doh.example/dns-query')).TimeoutSeconds | Should -Be 10
		}

		It "times out one request on its own limit and still lets a later request with a longer limit succeed on the same client" {
			$script:slow.DelayMs = 2500
			$short = [DnsDohClient]::new('https://doh.example/dns-query')
			$short.TimeoutSeconds = 1
			$sw = [System.Diagnostics.Stopwatch]::StartNew()
			{ $short.Query($script:query) } | Should -Throw '*timed out after 1 seconds*'
			$sw.Elapsed.TotalSeconds | Should -BeLessThan 2.4
			$long = [DnsDohClient]::new('https://doh.example/dns-query')
			$long.TimeoutSeconds = 10
			$long.Query($script:query).Header.ID | Should -Be 4321
		}

		It "shows the real error text instead of 'One or more errors occurred'" {
			$script:slow.Fail = $true
			$err = $null
			try { ([DnsDohClient]::new('https://doh.example/dns-query')).Query($script:query) } catch { $err = $_.Exception.Message }
			$err | Should -Match 'the real reason: connection reset by peer'
			$err | Should -Not -Match 'One or more errors'
		}

		It "reports the server certificate and flags an unknown revocation status; the strict switch refuses it" {
			$check = New-DnsTlsCertificateCheck
			$info = New-Object -TypeName DnsToolsNative09.TlsCertificateInfo
			$info.Subject = 'CN=doh.example'
			$info.Issuer = 'CN=Test Issuer'
			$info.NotAfter = [DateTime]::Now.AddDays(10)
			$info.RevocationStatus = 'Unknown'
			$info.RevocationNote = 'could not be determined'
			$field = $check.GetType().GetField('byHost', [System.Reflection.BindingFlags]'NonPublic,Instance')
			$field.GetValue($check)['doh.example'] = $info
			[DnsDohClient]::SharedCheck = $check
			[DnsDohClient]::StrictCheck = $check
			try
			{
				$lenient = [DnsDohClient]::new('https://doh.example/dns-query')
				$null = $lenient.Query($script:query)
				$lenient.TlsInfo.Issuer | Should -Be 'CN=Test Issuer'
				$lenient.TlsInfo.RevocationStatus | Should -Be 'Unknown'
				$strict = [DnsDohClient]::new('https://doh.example/dns-query')
				$strict.RequireRevocationStatus = $true
				{ $strict.Query($script:query) } | Should -Throw '*revocation status could not be determined*'
				$strict.TlsInfo.Issuer | Should -Be 'CN=Test Issuer'
			}
			finally
			{
				[DnsDohClient]::SharedCheck = $null
				[DnsDohClient]::StrictCheck = $null
			}
		}

		It "Resolve-DnsClientError digs the useful text out of an AggregateException" {
			$inner = [System.IO.IOException]::new('the useful part')
			$http = [System.Net.Http.HttpRequestException]::new('An error occurred while sending the request.', $inner)
			$agg = [System.AggregateException]::new($http)
			$text = Resolve-DnsClientError -Exception $agg
			$text | Should -Match 'An error occurred while sending the request'
			$text | Should -Match 'the useful part'
			$text | Should -Not -Match 'One or more errors'
		}
	}

	Describe "Root hints are loaded on first use, not at import" {

		BeforeAll {
			# Ten servers: a shorter list is refused as not usable.
			$script:rootText = ''
			$script:rootAddresses = @()
			foreach ($i in 1..10) {
				$script:rootText += ".                        3600000      NS    S$i.ROOT-SERVERS.NET.`nS$i.ROOT-SERVERS.NET.      3600000      A     192.0.2.$i`nS$i.ROOT-SERVERS.NET.      3600000      AAAA  2001:db8::$i`n"
				$script:rootAddresses += @("192.0.2.$i", "2001:db8::$i")
			}
		}

		BeforeEach {
			$script:savedRoots = $script:RootServerAddresses
			$script:savedAttempt = $script:DnsRootHintsLoadAttempted
			$script:savedVerified = $script:DnsRootHintsVerified
			$script:savedDiffers = $script:DnsRootHintsBaselineDiffers
			$script:RootServerAddresses = $null
			$script:DnsRootHintsLoadAttempted = $false
			Mock Invoke-RootHintsBaselineOffer { }
			# nothing may be written to the real per-user cache
			Mock New-Item { }
			Mock Export-Clixml { }
			Mock Write-Warning { }
		}

		AfterEach {
			$script:RootServerAddresses = $script:savedRoots
			$script:DnsRootHintsLoadAttempted = $script:savedAttempt
			$script:DnsRootHintsVerified = $script:savedVerified
			$script:DnsRootHintsBaselineDiffers = $script:savedDiffers
		}

		It "starts empty after import and loads on the first call, once" {
			Mock Invoke-WebRequest { [pscustomobject]@{ Content = $script:rootText } }
			@(Get-DnsRootServerAddress) | Should -Be $script:rootAddresses
			@(Get-DnsRootServerAddress) | Should -Be $script:rootAddresses
			Should -Invoke Invoke-WebRequest -Times 1 -Exactly
		}

		It "uses addresses the caller already set without any request" {
			Mock Invoke-WebRequest { throw 'no network in a unit test' }
			$script:RootServerAddresses = @('198.51.100.7')
			@(Get-DnsRootServerAddress) | Should -Be @('198.51.100.7')
			Should -Invoke Invoke-WebRequest -Times 0 -Exactly
		}

		It "falls back to the shipped baseline when the fetch fails, and does not retry in the same session" {
			Mock Invoke-WebRequest { throw 'offline' }
			# The baseline file is per machine (written by Pre-Deploy), so the test supplies its own instead of needing it.
			Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*Helpers*RootHints-Cache.xml' }
			Mock Import-Clixml { [pscustomobject]@{ RootServerAddresses = @('192.0.2.9'); RootServers = @() } } -ParameterFilter { $LiteralPath -like '*Helpers*RootHints-Cache.xml' }
			$first = @(Get-DnsRootServerAddress)
			$first.Count | Should -BeGreaterThan 0
			Should -Invoke Invoke-WebRequest -Times 1 -Exactly
			$script:RootServerAddresses = $null
			@(Get-DnsRootServerAddress).Count | Should -Be 0
			Should -Invoke Invoke-WebRequest -Times 1 -Exactly
		}

		It "makes no network request when the module is imported" {
			$psd1 = [System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath '..\DnsTools.psd1'))
			$exe = (Get-Process -Id $PID).Path
			$cmd = "`$ErrorActionPreference='Stop'; function Invoke-WebRequest { 'WEBREQUEST' }; function Invoke-RestMethod { 'WEBREQUEST' }; `$sw=[Diagnostics.Stopwatch]::StartNew(); `$m = Import-Module -Name '$psd1' -Force -PassThru -WarningAction SilentlyContinue; 'STATE attempted={0} roots={1} seconds={2}' -f (& `$m { `$script:DnsRootHintsLoadAttempted }), (& `$m { `$null -eq `$script:RootServerAddresses }), [int]`$sw.Elapsed.TotalSeconds"
			$out = & $exe -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String
			$out | Should -Match 'STATE attempted=False roots=True'
		}
	}

	Describe "Link detection by reparse tag (root-hints baseline script)" {

		BeforeAll {
			. ([System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath '..\Helpers\Update-RootHintsBaseline.ps1')))
		}

		It "treats no tag and the cloud-files tags as plain files, and everything else as a link" {
			Test-RootHintsLinkTag -Tag 0 | Should -BeFalse
			Test-RootHintsLinkTag -Tag (0x9000601AL) | Should -BeFalse
			Test-RootHintsLinkTag -Tag (0x9000001AL) | Should -BeFalse
			Test-RootHintsLinkTag -Tag (0x9000F01AL) | Should -BeFalse
			Test-RootHintsLinkTag -Tag (0xA000000CL) | Should -BeTrue
			Test-RootHintsLinkTag -Tag (0xA0000003L) | Should -BeTrue
			Test-RootHintsLinkTag -Tag (0x8000001BL) | Should -BeTrue
			Test-RootHintsLinkTag -Tag (0x90006019L) | Should -BeTrue
		}

		It "fails safe when the tag cannot be read" {
			Test-RootHintsLinkTag -Tag $null | Should -BeTrue
			Get-RootHintsReparseTag -LiteralPath (Join-Path -Path $TestDrive -ChildPath 'no-such-file') | Should -BeNullOrEmpty
		}

		It "reads tag 0 for a plain file and the junction tag for a junction" {
			$file = Join-Path -Path $TestDrive -ChildPath 'plain.txt'
			Set-Content -LiteralPath $file -Value 'x'
			Get-RootHintsReparseTag -LiteralPath $file | Should -Be 0
			$real = Join-Path -Path $TestDrive -ChildPath 'real-dir'
			$null = New-Item -ItemType Directory -Path $real
			$link = Join-Path -Path $TestDrive -ChildPath 'junction-dir'
			$null = New-Item -ItemType Junction -Path $link -Target $real
			Get-RootHintsReparseTag -LiteralPath $link | Should -Be (0xA0000003L)
			Test-RootHintsLink -Item (Get-Item -LiteralPath $link -Force) | Should -BeTrue
			Test-RootHintsLink -Item (Get-Item -LiteralPath $real -Force) | Should -BeFalse
			Test-RootHintsLink -Item (Get-Item -LiteralPath $file -Force) | Should -BeFalse
		}
	}

	Describe "Test-AdminOnlyPath is the shared check" {

		It "calls the vendored shared function and the six shared functions are in the module" {
			foreach ($name in 'Get-MyTrustedSid', 'Expand-MyFileRight', 'Get-MyAclPolicy', 'Get-MyAclFinding', 'Get-MyPathAclFinding', 'Test-MyAdminOnlyPath') {
				Get-Command -Name $name -CommandType Function | Should -Not -BeNullOrEmpty
			}
			Mock Test-MyAdminOnlyPath { $true }
			Test-AdminOnlyPath -Path 'C:\anything' | Should -BeTrue
			Should -Invoke Test-MyAdminOnlyPath -Times 1 -Exactly
		}

		It "refuses a file reached through a junction" {
			$real = Join-Path -Path $TestDrive -ChildPath 'admin-real'
			$null = New-Item -ItemType Directory -Path $real
			Set-Content -LiteralPath (Join-Path -Path $real -ChildPath 'f.ps1') -Value 'x'
			$link = Join-Path -Path $TestDrive -ChildPath 'admin-link'
			$null = New-Item -ItemType Junction -Path $link -Target $real
			Test-AdminOnlyPath -Path (Join-Path -Path $link -ChildPath 'f.ps1') | Should -BeFalse
		}
	}
}
