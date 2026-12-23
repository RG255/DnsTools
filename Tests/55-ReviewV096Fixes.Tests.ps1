# Tests/55-ReviewV096Fixes.Tests.ps1
# Fixes from the external review of 0.9.6 (v0.9.7). Offline: keys are generated here, lookups are mocked.

using module dnstools

InModuleScope DnsTools {

	Describe 'Review 0.9.6: denial records' {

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
			$script:zk = Get-EcKey 256
			$script:zkRr = @(Get-KeyRr $script:zk 'com')
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
			Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = 'Secure'; Reason = 'stub'; Dnskeys = $script:zkRr; DsRecords = @() } }
		}

		Context 'two different denial records at one owner (finding 1)' {

			It 'is a genuine NSEC3 closest-encloser proof without the forged twin (positive control)' {
				$records = @((Get-SoaRr 'com'), (Get-Nsec3Rr -Zone 'com' -Match 'sub.com' -Types 2, 6, 46), (Get-Nsec3Rr -Zone 'com'))
				$response = Get-Packet -Authority (Get-Signed $records $script:zk 'com') -Rcode 3
				$r0 = Test-DnssecNegativeResponse -Response $response -QueryName 'x.sub.com' -QueryType 1 -RootServers '192.0.2.1'
				$r0.Status | Should -Be 'Secure' -Because ($r0.Details -join ' ')
			}

			It 'is Bogus when an unsigned NSEC3 twin shares the owner of a genuine one' {
				$genuine = Get-Nsec3Rr -Zone 'com' -Match 'sub.com' -Types 6, 46
				$data = $genuine.RDataObject
				$forgedData = [DnsNsec3Record]::new(1, 0, 0, [byte[]]@(), $data.OwnerHash, [byte[]](@(255) * 20), @(6, 46))
				$forged = [DnsResourceRecord]::new($genuine.Name, 50, 1, 3600, [byte[]]$forgedData.ToWire(), $forgedData)
				$records = @((Get-SoaRr 'com'), $genuine, (Get-Nsec3Rr -Zone 'com'))
				$response = Get-Packet -Authority ((Get-Signed $records $script:zk 'com') + @($forged)) -Rcode 3
				$result = Test-DnssecNegativeResponse -Response $response -QueryName 'x.sub.com' -QueryType 1 -RootServers '192.0.2.1'
				$result.Status | Should -Be 'Bogus'
				($result.Details -join ' ') | Should -Match 'Conflicting'
			}

			It 'is Bogus when an unsigned NSEC twin shares the owner of the genuine wildcard-side NSEC' {
				$records = @((Get-SoaRr 'com'), (Get-NsecRr 'a.com' 'c.com' @(1, 46, 47)), (Get-NsecRr 'c.com' 'z.com' @(1, 46, 47)))
				$twin = Get-NsecRr 'c.com' 'b.com' @(1, 46, 47)
				$response = Get-Packet -Authority ((Get-Signed $records $script:zk 'com') + @($twin)) -Rcode 3
				$result = Test-DnssecNegativeResponse -Response $response -QueryName 'b0.com' -QueryType 1 -RootServers '192.0.2.1'
				$result.Status | Should -Be 'Bogus'
				($result.Details -join ' ') | Should -Match 'Conflicting'
			}

			It 'verifies each record on its own: another record at the same owner and type does not inherit a result' {
				$good = Get-NsecRr 'c.com' 'z.com' @(1, 46, 47)
				$forged = Get-NsecRr 'c.com' 'b.com' @(1, 46, 47)
				$sigs = @(Get-SigRr $script:zk @($good) 'com')
				(Test-DnssecDenialRecordSignature -Record $good -Rrsigs $sigs -Keys $script:zkRr -Zone 'com').Valid | Should -BeTrue
				(Test-DnssecDenialRecordSignature -Record $forged -Rrsigs $sigs -Keys $script:zkRr -Zone 'com').Valid | Should -BeFalse
			}

			It 'uses the per-proof cache: a record used for two parts of one proof is verified once' {
				Mock Test-DnssecDenialRecordSignature { [pscustomobject]@{ Valid = $true; Unsupported = $false; Reason = 'stub' } }
				$records = @((Get-SoaRr 'com'), (Get-NsecRr 'com' 'com' @(1, 2, 6, 46, 47)))
				$response = Get-Packet -Authority (Get-Signed $records $script:zk 'com') -Rcode 3
				$result = Test-DnssecNegativeResponse -Response $response -QueryName 'b0.com' -QueryType 1 -RootServers '192.0.2.1'
				$result.Status | Should -Be 'Secure' -Because ($result.Details -join ' ')
				Should -Invoke Test-DnssecDenialRecordSignature -Times 1 -Exactly
			}
		}

		Context 'wildcard signature reused as a denial proof (finding 2)' {

			BeforeAll {
				$script:wild = Get-NsecRr '*.example.com' 'z.example.com' @(1, 46, 47)
				$script:wildSig = Get-SigRr $script:zk @($script:wild) 'com'
				$script:ekRr = @(Get-KeyRr $script:zk 'com')
				# The same signed record, renamed to a concrete owner.
				$script:renamed = [DnsResourceRecord]::new('a.example.com', 47, 1, 3600, [byte[]]$script:wild.RDataObject.ToWire(), $script:wild.RDataObject)
				$script:renamedSig = [DnsResourceRecord]::new('a.example.com', 46, 1, 3600, [byte[]]@(), $script:wildSig.RDataObject)
			}

			It 'accepts the NSEC of the wildcard owner under its own name (positive control)' {
				(Test-DnssecDenialRecordSignature -Record $script:wild -Rrsigs @($script:wildSig) -Keys $script:zkRr -Zone 'com').Valid | Should -BeTrue
			}

			It 'refuses the same signed NSEC renamed to a concrete owner' {
				$r = Test-DnssecDenialRecordSignature -Record $script:renamed -Rrsigs @($script:renamedSig) -Keys $script:zkRr -Zone 'com'
				$r.Valid | Should -BeFalse
				$r.Reason | Should -Match 'fewer labels'
			}

			It 'would have verified the renamed record as an ordinary RRset (proves the test exercises the bug)' {
				(Test-DnssecRrsetSignature -Rrset @($script:renamed) -Rrsigs @($script:renamedSig) -KeyRecords $script:zkRr -ZoneName 'com').Valid | Should -BeTrue
			}

			It 'Test-DnssecWildcardProof does not accept the renamed NSEC as covering the next closer name' {
				$proof = Test-DnssecWildcardProof -Owner 'host.a.example.com' -LabelCount 2 -Authority @($script:renamed, $script:renamedSig) -Keys $script:zkRr -Zone 'com'
				$proof.Proven | Should -BeFalse
			}

			It 'Test-DnssecWildcardProof accepts a genuine NSEC at a concrete owner (positive control)' {
				$real = Get-NsecRr 'a.example.com' 'z.example.com' @(1, 46, 47)
				$proof = Test-DnssecWildcardProof -Owner 'host.b.example.com' -LabelCount 2 -Authority @($real, (Get-SigRr $script:zk @($real) 'com')) -Keys $script:zkRr -Zone 'com'
				$proof.Proven | Should -BeTrue
			}
		}
	}

	Describe 'Review 0.9.6: transport, trust anchors and records' {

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
			$script:zk = Get-EcKey 256
			$script:zkRr = @(Get-KeyRr $script:zk 'com')
			function Get-AnyNsec3Rr {
				param([string]$Owner, [byte[]]$Salt, [byte[]]$From, [byte[]]$To)
				$data = [DnsNsec3Record]::new(1, 0, 0, $Salt, $From, $To, [int[]]@())
				[DnsResourceRecord]::new($Owner, 50, 1, 3600, [byte[]]$data.ToWire(), $data)
			}
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
		}

		It 'DoH: the HTTP handler never follows redirects (finding 3)' {
			$saved = @([DnsDohClient]::SharedClient, [DnsDohClient]::SharedCheck)
			try {
				$global:DohRedirectSeen = $null
				[DnsDohClient]::SharedClient = $null
				[DnsDohClient]::SharedCheck = $null
				[DnsDohClient]::CheckFactory = { param($Handler) $global:DohRedirectSeen = $Handler.AllowAutoRedirect; throw 'stop here' }
				$query = [DnsPacket]::new()
				$query.Header = [DnsHeader]::new(1, 0x0100, 1, 0, 0, 0)
				$query.Questions.Add([DnsQuestion]::new('example.com', 1, 1))
				$client = [DnsDohClient]::new('https://127.0.0.1:1/dns-query')
				$client.TimeoutSeconds = 2
				try { $null = $client.Query($query) } catch { $null = $_ }
				$global:DohRedirectSeen | Should -BeFalse
			}
			finally {
				[DnsDohClient]::CheckFactory = $null
				[DnsDohClient]::SharedClient = $saved[0]
				[DnsDohClient]::SharedCheck = $saved[1]
				Remove-Variable -Name DohRedirectSeen -Scope Global -ErrorAction SilentlyContinue
			}
		}

		It 'CNAME across zones: the first hop authority section is kept for validation (finding 4)' {
			function Get-Reply {
				param([string]$QName, [uint16]$QType, [object[]]$Answers = @(), [object[]]$Authority = @())
				$pk = [DnsPacket]::new()
				$pk.Header = [DnsHeader]::new(1, 0x8400, 1, [uint16]$Answers.Count, [uint16]$Authority.Count, 0)
				$null = $pk.Questions.Add([DnsQuestion]::new($QName, $QType, 1))
				foreach ($a in $Answers) { $null = $pk.Answers.Add($a) }
				foreach ($a in $Authority) { $null = $pk.Authority.Add($a) }
				, $pk.ToArray()
			}
			Mock Invoke-DnsUdpQuery {
				$q = [DnsPacket]::Parse($query).Questions[0]
				if ($q.Name -eq 'www.example.com') {
					$cn = [DnsCnameRecord]::new('target.other.net')
					$nsecData = [DnsNsecRecord]::new('z.example.com', @(1, 46, 47))
					$nsec = [DnsResourceRecord]::new('*.example.com', 47, 1, 300, [byte[]]$nsecData.ToWire(), $nsecData)
					return [byte[]](Get-Reply -QName $q.Name -QType $q.Type -Answers @([DnsResourceRecord]::new('www.example.com', 5, 1, 300, $cn.ToWire(), $cn)) -Authority @($nsec))
				}
				$a = [DnsResourceRecord]::new('target.other.net', 1, 1, 300, [byte[]](192, 0, 2, 7), [DnsARecord]@{ Address = '192.0.2.7' })
				[byte[]](Get-Reply -QName $q.Name -QType $q.Type -Answers @($a))
			}
			$r = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers '192.0.2.1' -Raw
			$r.Status | Should -Be 'Final'
			@($r.Response.Answers).Count | Should -Be 2
			@($r.Response.CarriedAuthority | Where-Object { $_.Type -eq 47 }).Count | Should -Be 1
		}

		It 'wildcard proof ignores NSEC3 records of another zone with other hash parameters (finding 4)' {
			$zeros = [byte[]]::new(20)
			$ones = [byte[]](@(255) * 20)
			$cover = Get-AnyNsec3Rr -Owner 'c1.com' -Salt ([byte[]]@()) -From $zeros -To $ones
			$foreign = Get-AnyNsec3Rr -Owner 'c2.net' -Salt ([byte[]](1, 2)) -From $zeros -To $ones
			$authority = @($cover, $foreign) + @(Get-SigRr $script:zk @($cover) 'com')
			(Test-DnssecWildcardProof -Owner 'www.com' -LabelCount 1 -Authority $authority -Keys $script:zkRr -Zone 'com').Proven | Should -BeTrue
		}

		Context 'CNAME synthesised from a DNAME (finding 5)' {

			BeforeEach {
				Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = 'Secure'; Reason = 'stub'; Dnskeys = $script:zkRr; DsRecords = @() } }
				Mock Get-DnssecInsecureProof { [pscustomobject]@{ Status = 'Secure'; Zone = 'com'; Reason = 'stub' } }
			}

			It 'accepts the unsigned CNAME that is the substitution of a validated DNAME' {
				$dn = [DnsDnameRecord]::new('b.com')
				$dname = [DnsResourceRecord]::new('a.com', 39, 1, 300, [byte[]]$dn.ToWire(), $dn)
				$cn = [DnsCnameRecord]::new('www.b.com')
				$cname = [DnsResourceRecord]::new('www.a.com', 5, 1, 300, [byte[]]$cn.ToWire(), $cn)
				$answers = @($cname, $dname, (Get-SigRr $script:zk @($dname) 'com'))
				$result = Test-DnssecResponseSignature -Answers $answers -RootServers '192.0.2.1'
				$result.Status | Should -Be 'Secure'
				($result.Details -join ' ') | Should -Match 'DNAME'
			}

			It 'does not accept an unsigned CNAME that differs from the substitution' {
				$dn = [DnsDnameRecord]::new('b.com')
				$dname = [DnsResourceRecord]::new('a.com', 39, 1, 300, [byte[]]$dn.ToWire(), $dn)
				$cn = [DnsCnameRecord]::new('evil.example')
				$cname = [DnsResourceRecord]::new('www.a.com', 5, 1, 300, [byte[]]$cn.ToWire(), $cn)
				$answers = @($cname, $dname, (Get-SigRr $script:zk @($dname) 'com'))
				(Test-DnssecResponseSignature -Answers $answers -RootServers '192.0.2.1').Status | Should -Be 'Bogus'
			}
		}

		Context 'signature-check budget (finding 7)' {

			It 'stops checking when the shared budget is used up' {
				$rr = Get-ARr 'a.com'
				$sig = Get-SigRr $script:zk @($rr) 'com'
				$r = Test-DnssecRrsetSignature -Rrset @($rr) -Rrsigs @($sig) -KeyRecords $script:zkRr -ZoneName 'com' -Budget @{ Attempts = 0 }
				$r.Valid | Should -BeFalse
				$r.Reason | Should -Match 'budget'
			}

			It 'spends one attempt per signature check' {
				$rr = Get-ARr 'a.com'
				$sig = Get-SigRr $script:zk @($rr) 'com'
				$budget = @{ Attempts = 5 }
				(Test-DnssecRrsetSignature -Rrset @($rr) -Rrsigs @($sig) -KeyRecords $script:zkRr -ZoneName 'com' -Budget $budget).Valid | Should -BeTrue
				$budget.Attempts | Should -Be 4
			}
		}

		Context 'trust anchors (finding 6)' {

			BeforeAll { $script:savedAnchors = if (Get-Variable -Name TrustAnchors -Scope Script -ErrorAction SilentlyContinue) { $script:TrustAnchors } else { $null } }
			AfterAll { $script:TrustAnchors = $script:savedAnchors }
			BeforeEach { $script:TrustAnchors = @{} }

			It 'refuses an anchor for a zone other than the root' {
				{ Add-DnssecTrustAnchor -Zone 'example.com' -keyTag 1 -Algorithm 8 -DigestType 2 -DigestHex 'AA' } | Should -Throw '*root*'
			}

			It 'merges the shipped anchors with an anchor added first, and keeps it on reload' {
				Add-DnssecTrustAnchor -Zone '.' -keyTag 4242 -Algorithm 13 -DigestType 2 -DigestHex 'AA'
				Initialize-DnssecTrustAnchorFile
				Initialize-DnssecTrustAnchorFile
				$tags = @(Get-DnssecTrustAnchorStore | ForEach-Object { $_.KeyTag })
				$tags | Should -Contain 4242
				$tags | Should -Contain 20326
				@($tags | Where-Object { $_ -eq 4242 }).Count | Should -Be 1
			}
		}

		Context 'record and packet details' {

			It 'NSEC next name keeps escaped dots and non-ASCII octets (S1)' {
				$rec = [DnsNsecRecord]::new('a\.b\233.com', @(1))
				$wire = [byte[]]$rec.ToWire()
				$back = [DnsNsecRecord]::Parse([DnsBinaryReader]::new($wire), $wire.Length)
				$back.NextDomainName | Should -Be 'a\.b\233.com'
			}

			It 'NAPTR text fields round-trip octets above 127 (S7)' {
				$wire = [byte[]](@(0, 1, 0, 2, 1, 0x53, 2, 0xE9, 0x41, 3, 0xFF, 0x80, 0x7E) + @(0))
				$rec = [DnsNaptrRecord]::Parse([DnsBinaryReader]::new($wire), $wire.Length)
				([BitConverter]::ToString([byte[]]$rec.ToWire())) | Should -Be ([BitConverter]::ToString($wire))
			}

			It 'queries advertise 1232 and iterative ones clear Recursion Desired (S3, S4)' {
				$stub = [DnsPacket]::Parse([byte[]](New-DnsQueryPacket -name 'example.com' -type 1 -DoBit))
				$iter = [DnsPacket]::Parse([byte[]](New-DnsQueryPacket -name 'example.com' -type 1 -DoBit -NoRecursion))
				$stub.Opt.UdpPayloadSize | Should -Be 1232
				($stub.Header.Flags -band 0x0100) | Should -Be 0x0100
				($iter.Header.Flags -band 0x0100) | Should -Be 0
			}

			It 'Format-DnssecResult labels by status: only Bogus is BOGUS (finding 9)' {
				Format-DnssecResult -result ([pscustomobject]@{ Valid = $false; Reason = 'x'; Status = 'Insecure' }) | Should -Match 'NOT SIGNED'
				Format-DnssecResult -result ([pscustomobject]@{ Valid = $false; Reason = 'x'; Status = 'Bogus' }) | Should -Match 'BOGUS'
				Format-DnssecResult -result ([pscustomobject]@{ Valid = $false; Reason = 'x'; Status = 'Indeterminate' }) | Should -Match 'INDETERMINATE'
				Format-DnssecResult -result ([pscustomobject]@{ Valid = $false; Reason = 'x' }) | Should -Match 'NOT VALIDATED'
				Format-DnssecResult -result ([pscustomobject]@{ Valid = $true; Reason = 'x'; Status = 'Secure' }) | Should -Match 'VALID'
			}
		}
	}
}