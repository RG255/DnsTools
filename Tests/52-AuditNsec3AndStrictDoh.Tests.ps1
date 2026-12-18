# Tests/52-AuditNsec3AndStrictDoh.Tests.ps1
# External audit findings D-01 (NSEC3 records from different hash-parameter sets must not be combined), D-02 (strict DoH must fail
# closed when the certificate callback cannot be attached) and D-03 (NSEC3 wire validation, span helper length check). Offline.

using module dnstools

InModuleScope DnsTools {

	Describe 'Audit D-01: one NSEC3 parameter set per proof' {

		BeforeAll {
			function Get-EcKey {
				$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
				$p = $ecdsa.ExportParameters($false)
				$pub = [byte[]]($p.Q.X + $p.Q.Y)
				[pscustomobject]@{ Signer = $ecdsa; Algorithm = 13; Dnskey = [DnsDnskeyRecord]::new(256, 3, 13, $pub); Pub = $pub }
			}

			function Get-KeyRr { param($Key, [string]$Owner) [DnsResourceRecord]::new($Owner, 48, 1, 3600, $Key.Pub, $Key.Dnskey) }

			function Get-SigRr {
				param($Key, [object[]]$Rrset, [string]$Signer)
				$rr = $Rrset[0]
				$labels = @($rr.Name.Split('.') | Where-Object { $_ -ne '' -and $_ -ne '*' }).Count
				$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
				$stub = [DnsRrsigRecord]::new([uint16]$rr.Type, 13, [byte]$labels, 3600, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, [byte[]]@())
				$data = Get-DnssecSignedData -Rrsig $stub -Rrset $Rrset
				$sig = $Key.Signer.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
				$rrsig = [DnsRrsigRecord]::new([uint16]$rr.Type, 13, [byte]$labels, 3600, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, $sig)
				[DnsResourceRecord]::new($rr.Name, 46, 1, 3600, [byte[]]@(), $rrsig)
			}

			function Get-Hash { param([string]$Name) [byte[]](Get-DnssecNsec3Hash -name ($Name + '.') -Algorithm 1 -Iterations 0 -salt ([byte[]]@())) }

			function Get-Nsec3Rr {
				param([string]$Zone, [string]$Label, [byte[]]$Owner, [byte[]]$Next, [byte[]]$Salt = [byte[]]@(), [int[]]$Types = @())
				$data = [DnsNsec3Record]::new(1, 0, 0, $Salt, $Owner, $Next, $Types)
				[DnsResourceRecord]::new("$Label.$Zone", 50, 1, 3600, [byte[]]$data.ToWire(), $data)
			}

			function Get-Packet {
				param([object[]]$Authority = @())
				$p = [DnsPacket]::new()
				$p.Header = [DnsHeader]::new(1, [uint16]0x8400, 1, 0, [uint16]$Authority.Count, 0)
				foreach ($a in $Authority) { $null = $p.Authority.Add($a) }
				$p
			}

			function Get-Signed { param([object[]]$Records, $Key, [string]$Zone) @($Records) + @($Records | ForEach-Object { Get-SigRr $Key @($_) $Zone }) }

			$script:zk = Get-EcKey
			$script:zkRr = @(Get-KeyRr $script:zk 'com')
			$script:zeros = [byte[]](@(0) * 20)
			$script:ones = [byte[]](@(255) * 20)
			# A span that covers nothing: owner 00..00, next 00..01.
			$script:empty = [byte[]](@(0) * 19 + @(1))
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
		}

		Context 'DS absence' {

			It 'accepts a matching NSEC3 from a single parameter set (control)' {
				$match = Get-Nsec3Rr -Zone 'com' -Label 'm1' -Owner (Get-Hash 'child.com') -Next $script:ones -Types 2, 46
				$other = Get-Nsec3Rr -Zone 'com' -Label 'o1' -Owner $script:zeros -Next $script:empty
				$response = Get-Packet -Authority (Get-Signed @($other, $match) $script:zk 'com')
				(Test-DnssecDsAbsence -Zone 'child.com' -ParentZone 'com' -ParentKeys $script:zkRr -Response $response).Proven | Should -BeTrue
			}

			It 'rejects a matching NSEC3 that belongs to another salt than the first record' {
				$first = Get-Nsec3Rr -Zone 'com' -Label 'o1' -Owner $script:zeros -Next $script:empty
				$foreign = Get-Nsec3Rr -Zone 'com' -Label 'm2' -Owner (Get-Hash 'child.com') -Next $script:ones -Salt ([byte[]](1, 2)) -Types 2, 46
				$response = Get-Packet -Authority (Get-Signed @($first, $foreign) $script:zk 'com')
				$result = Test-DnssecDsAbsence -Zone 'child.com' -ParentZone 'com' -ParentKeys $script:zkRr -Response $response
				$result.Proven | Should -BeFalse
				$result.Reason | Should -Match 'different hash parameters'
			}
		}

		Context 'wildcard proof' {

			It 'accepts a covering NSEC3 from a single parameter set (control)' {
				$cover = Get-Nsec3Rr -Zone 'com' -Label 'c1' -Owner $script:zeros -Next $script:ones
				$authority = Get-Signed @($cover) $script:zk 'com'
				(Test-DnssecWildcardProof -Owner 'www.com' -LabelCount 1 -Authority $authority -Keys $script:zkRr -Zone 'com').Proven | Should -BeTrue
			}

			It 'rejects a covering NSEC3 that belongs to another salt than the first record' {
				$first = Get-Nsec3Rr -Zone 'com' -Label 'o1' -Owner $script:zeros -Next $script:empty
				$foreign = Get-Nsec3Rr -Zone 'com' -Label 'c2' -Owner $script:zeros -Next $script:ones -Salt ([byte[]](1, 2))
				$authority = Get-Signed @($first, $foreign) $script:zk 'com'
				$result = Test-DnssecWildcardProof -Owner 'www.com' -LabelCount 1 -Authority $authority -Keys $script:zkRr -Zone 'com'
				$result.Proven | Should -BeFalse
				$result.Reason | Should -Match 'different hash parameters'
			}
		}
	}

	Describe 'Audit D-02: strict DoH fails closed without a certificate callback' {

		BeforeAll {
			$script:saved = @([DnsDohClient]::SharedClient, [DnsDohClient]::SharedCheck, [DnsDohClient]::StrictClient, [DnsDohClient]::StrictCheck)
			$script:query = [DnsPacket]::new()
			$script:query.Header = [DnsHeader]::new(1, 0x0100, 1, 0, 0, 0)
			$script:query.Questions.Add([DnsQuestion]::new('example.com', 1, 1))
			$script:helper = (Get-Command -Name New-DnsTlsCertificateCheck -CommandType Function).ScriptBlock
			# On Windows PowerShell 5.1 a class method does not see a function removed (or mocked) in the module scope, so the
			# strict test can only force the failure on PowerShell 7.
		}

		AfterAll {
			[DnsDohClient]::SharedClient = $script:saved[0]
			[DnsDohClient]::SharedCheck = $script:saved[1]
			[DnsDohClient]::StrictClient = $script:saved[2]
			[DnsDohClient]::StrictCheck = $script:saved[3]
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
			# A Pester mock is not seen by class methods on Windows PowerShell 5.1, so take the helper away instead: the call then fails
			# with CommandNotFound, which is the same "cannot attach the callback" path.
			Remove-Item -Path Function:\New-DnsTlsCertificateCheck
			[DnsDohClient]::SharedClient = $null
			[DnsDohClient]::SharedCheck = $null
			[DnsDohClient]::StrictClient = $null
			[DnsDohClient]::StrictCheck = $null
		}

		AfterEach {
			Set-Item -Path Function:\New-DnsTlsCertificateCheck -Value $script:helper
		}

		It 'fails the query and caches no client in strict mode' -Skip:(-not ($global:PSVersionTable.PSEdition -eq 'Core')) {
			$client = [DnsDohClient]::new('https://127.0.0.1:1/dns-query')
			$client.RequireRevocationStatus = $true
			$caught = $null
			try { $null = $client.Query($script:query) }
			catch { $caught = $_.Exception.Message }
			$caught | Should -Match 'unsupported platform'
			$caught | Should -Match 'RequireRevocationStatus'
			[DnsDohClient]::StrictClient | Should -BeNullOrEmpty
			[DnsDohClient]::StrictCheck | Should -BeNullOrEmpty
			[DnsDohClient]::SharedClient | Should -BeNullOrEmpty
		}

		It 'keeps going without a revocation check in lenient mode' {
			$client = [DnsDohClient]::new('https://127.0.0.1:1/dns-query')
			$client.TimeoutSeconds = 3
			$caught = $null
			try { $null = $client.Query($script:query) }
			catch { $caught = $_.Exception.Message }
			$caught | Should -Not -BeNullOrEmpty
			$caught | Should -Not -Match 'unsupported platform'
			[DnsDohClient]::SharedClient | Should -Not -BeNullOrEmpty
		}
	}

	Describe 'Audit D-03: NSEC3 wire validation and span lengths' {

		BeforeAll {
			# Owner label of 32 base32hex characters = a 20-octet hash.
			$script:label = ('A' * 32) + '.example'

			function ConvertTo-Rdata {
				param([byte]$Alg = 1, [byte]$Flags = 0, [byte[]]$Next = [byte[]](@(7) * 20), [byte[]]$Bitmap = [byte[]](0, 1, 0x20))
				[byte[]](@($Alg, $Flags, 0, 0, 0, [byte]$Next.Length) + $Next + $Bitmap)
			}

			function Read-Nsec3 {
				param([byte[]]$Rdata, [string]$Owner = $script:label)
				[DnsNsec3Record]::Parse([DnsBinaryReader]::new($Rdata), $Rdata.Length, $Owner)
			}
		}

		It 'parses a well-formed record (control)' {
			$rec = Read-Nsec3 (ConvertTo-Rdata)
			$rec.NextHash.Length | Should -Be 20
			$rec.Types | Should -Be @(2)
		}

		It 'parses two increasing windows (control)' {
			$rec = Read-Nsec3 (ConvertTo-Rdata -Bitmap ([byte[]](0, 1, 0x20, 1, 1, 0x40)))
			$rec.Types | Should -Be @(2, 257)
		}

		It 'rejects <Name>' -ForEach @(
			@{ Name = 'reserved flag bits'; Rdata = { ConvertTo-Rdata -Flags 2 }; Owner = $null; Match = '*flags*' }
			@{ Name = 'a 19-octet next hash'; Rdata = { ConvertTo-Rdata -Next ([byte[]](@(7) * 19)) }; Owner = $null; Match = '*next hash length*' }
			@{ Name = 'a 21-octet next hash'; Rdata = { ConvertTo-Rdata -Next ([byte[]](@(7) * 21)) }; Owner = $null; Match = '*next hash length*' }
			@{ Name = 'an owner hash of another length'; Rdata = { ConvertTo-Rdata }; Owner = ('A' * 30) + '.example'; Match = '*owner hash length*' }
			@{ Name = 'a duplicate window'; Rdata = { ConvertTo-Rdata -Bitmap ([byte[]](0, 1, 0x20, 0, 1, 0x40)) }; Owner = $null; Match = '*window*' }
			@{ Name = 'a decreasing window'; Rdata = { ConvertTo-Rdata -Bitmap ([byte[]](1, 1, 0x20, 0, 1, 0x40)) }; Owner = $null; Match = '*window*' }
			@{ Name = 'a zero final bitmap octet'; Rdata = { ConvertTo-Rdata -Bitmap ([byte[]](0, 2, 0x20, 0)) }; Owner = $null; Match = '*zero*' }
		) {
			$data = & $Rdata
			$ownerName = $script:label
			if ($Owner) { $ownerName = $Owner }
			{ Read-Nsec3 $data $ownerName } | Should -Throw $Match
		}

		It 'does not let a span cover a hash of another length' {
			$ok = [DnsResourceRecord]::new('a.example', 50, 1, 3600, [byte[]]@(), [DnsNsec3Record]::new(1, 0, 0, [byte[]]@(), [byte[]](@(0) * 20), [byte[]](@(255) * 20), [int[]]@()))
			Test-DnssecNsec3Span -Record $ok -Hash ([byte[]](@(5) * 20)) | Should -BeTrue
			Test-DnssecNsec3Span -Record $ok -Hash ([byte[]](@(5) * 19)) | Should -BeFalse
			$skewed = [DnsResourceRecord]::new('a.example', 50, 1, 3600, [byte[]]@(), [DnsNsec3Record]::new(1, 0, 0, [byte[]]@(), [byte[]](@(0) * 20), [byte[]](@(255) * 19), [int[]]@()))
			Test-DnssecNsec3Span -Record $skewed -Hash ([byte[]](@(5) * 20)) | Should -BeFalse
		}
	}
}
