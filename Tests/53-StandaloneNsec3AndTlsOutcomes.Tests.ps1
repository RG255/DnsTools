# Tests/53-StandaloneNsec3AndTlsOutcomes.Tests.ps1
# Second external audit: R-01 (standalone NSEC3 NODATA / NXDOMAIN helpers refuse records whose parameters differ from the arguments),
# R-02 (truncated NSEC3 wire data is rejected, never over-read), R-03 (revocation outcomes of the certificate check, no network).

using module dnstools

InModuleScope DnsTools {

	Describe 'R-01: standalone NSEC3 helpers do not mix parameter sets' {

		BeforeAll {
			function Get-Hash { param([string]$Name) [byte[]](Get-DnssecNsec3Hash -name ($Name + '.') -Algorithm 1 -Iterations 0 -salt ([byte[]]@())) }
			$script:zeros = [byte[]](@(0) * 20)
			$script:ones = [byte[]](@(255) * 20)
			$script:noSalt = [byte[]]@()
		}

		It 'proves NODATA from records that all carry the named parameters (control)' {
			$match = [DnsNsec3Record]::new(1, 0, 0, $script:noSalt, (Get-Hash 'host.com'), $script:ones, [int[]]@(28))
			(Test-DnssecNsec3Nodata -QueryName 'host.com' -QueryType 1 -Nsec3Records @($match) -HashAlgorithm 1 -Iterations 0 -salt $script:noSalt).Nodata | Should -BeTrue
		}

		It 'refuses NODATA when a record has <Name>' -ForEach @(
			@{ Name = 'another salt'; Alg = 1; Iter = 0; Salt = [byte[]](1, 2) }
			@{ Name = 'another iteration count'; Alg = 1; Iter = 5; Salt = [byte[]]@() }
			@{ Name = 'another algorithm'; Alg = 2; Iter = 0; Salt = [byte[]]@() }
		) {
			$match = [DnsNsec3Record]::new(1, 0, 0, [byte[]]@(), (Get-Hash 'host.com'), $script:ones, [int[]]@(28))
			$foreign = [DnsNsec3Record]::new([byte]$Alg, 0, [uint16]$Iter, $Salt, $script:zeros, $script:ones, [int[]]@())
			$result = Test-DnssecNsec3Nodata -QueryName 'host.com' -QueryType 1 -Nsec3Records @($match, $foreign) -HashAlgorithm 1 -Iterations 0 -salt $script:noSalt
			$result.Nodata | Should -BeFalse
			$result.Reason | Should -Match 'different hash parameters'
		}

		It 'proves NXDOMAIN from records that all carry the named parameters (control)' {
			$ce = [DnsNsec3Record]::new(1, 0, 0, $script:noSalt, (Get-Hash 'com'), (Get-Hash 'com'), [int[]](2, 6))
			$cover = [DnsNsec3Record]::new(1, 0, 0, $script:noSalt, $script:zeros, $script:ones, [int[]]@())
			(Test-DnssecNsec3Nxdomain -QueryName 'host.com' -Nsec3Records @($ce, $cover) -HashAlgorithm 1 -Iterations 0 -salt $script:noSalt).Nxdomain | Should -BeTrue
		}

		It 'refuses NXDOMAIN when the covering record belongs to another salt' {
			$ce = [DnsNsec3Record]::new(1, 0, 0, $script:noSalt, (Get-Hash 'com'), (Get-Hash 'com'), [int[]](2, 6))
			$foreign = [DnsNsec3Record]::new(1, 0, 0, [byte[]](1, 2), $script:zeros, $script:ones, [int[]]@())
			$result = Test-DnssecNsec3Nxdomain -QueryName 'host.com' -Nsec3Records @($ce, $foreign) -HashAlgorithm 1 -Iterations 0 -salt $script:noSalt
			$result.Nxdomain | Should -BeFalse
			$result.Reason | Should -Match 'different hash parameters'
		}
	}

	Describe 'R-02: malformed NSEC3 RDATA' {

		BeforeAll {
			$script:label = ('A' * 32) + '.example'
			function Read-Raw { param([byte[]]$Rdata) [DnsNsec3Record]::Parse([DnsBinaryReader]::new($Rdata), $Rdata.Length, $script:label) }
			$script:goodHash = [byte[]](1..20)
		}

		It 'rejects <Name>' -ForEach @(
			@{ Name = 'a salt length larger than the remaining data'; Data = { [byte[]](1, 0, 0, 0, 200, 1, 2) } }
			@{ Name = 'a missing hash-length octet'; Data = { [byte[]](1, 0, 0, 0, 0) } }
			@{ Name = 'a truncated next hash'; Data = { [byte[]](1, 0, 0, 0, 0, 20, 1, 2, 3, 4, 5) } }
			@{ Name = 'a truncated bitmap header (window number only)'; Data = { [byte[]](@(1, 0, 0, 0, 0, 20) + (1..20) + @(0)) } }
			@{ Name = 'truncated bitmap data'; Data = { [byte[]](@(1, 0, 0, 0, 0, 20) + (1..20) + @(0, 5, 0x20)) } }
			@{ Name = 'truncated fixed fields'; Data = { [byte[]](1, 0, 0) } }
		) {
			$bytes = & $Data
			{ Read-Raw $bytes } | Should -Throw
		}

		It 'parses an unsupported hash algorithm (the validators refuse it, the parser does not)' {
			$bytes = [byte[]](@(2, 0, 0, 0, 0, 20) + (1..20) + @(0, 1, 0x20))
			(Read-Raw $bytes).HashAlgorithm | Should -Be 2
		}

		It 'does not let DS-absence use an unsupported hash algorithm' {
			$rec = [DnsNsec3Record]::new(2, 0, 0, [byte[]]@(), [byte[]](1..20), [byte[]](21..40), [int[]](2))
			$rr = [DnsResourceRecord]::new("$($script:label)", 50, 1, 3600, [byte[]]$rec.ToWire(), $rec)
			$p = [DnsPacket]::new()
			$p.Header = [DnsHeader]::new(1, [uint16]0x8400, 1, 0, 1, 0)
			$null = $p.Authority.Add($rr)
			Mock Write-MyCatchAudit { }
			$r = Test-DnssecDsAbsence -Zone 'child.example' -ParentZone 'example' -ParentKeys @() -Response $p
			$r.Proven | Should -BeFalse
			$r.Reason | Should -Match 'not supported'
		}
	}

	Describe 'R-03: revocation outcomes of the certificate check (no network)' {

		BeforeAll {
			$null = New-DnsTlsCertificateCheck
			$script:T = [type]'DnsToolsNative09.TlsCertificateCheck'
			$script:Flags = [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]
			$script:chainErr = [System.Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors
			$script:none = [System.Net.Security.SslPolicyErrors]::None

			function Get-Flag { param([string]$Name) [System.Enum]::Parse($script:Flags, $Name) }

			function Invoke-Evaluate {
				param($Errors, [object[]]$Statuses, [bool]$FailOnUnknown = $false)
				$list = [System.Array]::CreateInstance($script:Flags, @($Statuses).Count)
				for ($i = 0; $i -lt @($Statuses).Count; $i++) { $list.SetValue($Statuses[$i], $i) }
				$arguments = [object[]]@($Errors, $list, $FailOnUnknown, $false)
				$text = $script:T.GetMethod('Evaluate').Invoke($null, $arguments)
				[pscustomobject]@{ Status = $text; Accept = [bool]$arguments[3] }
			}
		}

		It 'is Good and accepted for a clean chain' {
			$r = Invoke-Evaluate $script:none @()
			$r.Status | Should -Be 'Good'
			$r.Accept | Should -BeTrue
		}

		It 'is Revoked and refused for a revoked certificate, whatever the failure setting' -ForEach @(
			@{ Strict = $false }
			@{ Strict = $true }
		) {
			$r = Invoke-Evaluate $script:chainErr @(Get-Flag 'Revoked') $Strict
			$r.Status | Should -Be 'Revoked'
			$r.Accept | Should -BeFalse
		}

		It 'is Unknown and accepted when the status cannot be determined and the setting is lenient' -ForEach @(
			@{ Flag = 'RevocationStatusUnknown' }
			@{ Flag = 'OfflineRevocation' }
		) {
			$r = Invoke-Evaluate $script:chainErr @(Get-Flag $Flag) $false
			$r.Status | Should -Be 'Unknown'
			$r.Accept | Should -BeTrue
		}

		It 'is Unknown and refused when the status cannot be determined and the setting is strict' {
			$r = Invoke-Evaluate $script:chainErr @(Get-Flag 'RevocationStatusUnknown') $true
			$r.Status | Should -Be 'Unknown'
			$r.Accept | Should -BeFalse
		}

		It 'is Rejected when an unrelated chain problem comes with an unknown status' {
			$r = Invoke-Evaluate $script:chainErr @(Get-Flag 'RevocationStatusUnknown, UntrustedRoot') $false
			$r.Status | Should -Be 'Rejected'
			$r.Accept | Should -BeFalse
		}

		It 'is Rejected for a name mismatch even with a clean chain' {
			$r = Invoke-Evaluate ([System.Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) @()
			$r.Status | Should -Be 'Rejected'
			$r.Accept | Should -BeFalse
		}

		It 'refuses a DoH server whose certificate is not trusted, in lenient and strict mode (real handshake against a loopback listener)' -ForEach @(
			@{ Strict = $false }
			@{ Strict = $true }
		) {
			$rsa = [System.Security.Cryptography.RSA]::Create(2048)
			$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=localhost', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			$self = $req.CreateSelfSigned([datetimeoffset]::UtcNow.AddDays(-1), [datetimeoffset]::UtcNow.AddDays(30))
			# Re-import with a persisted key so SslStream can use it as a server certificate.
			$serverCert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $self.Export('Pfx', 'x'), 'x'
			$listener = New-Object -TypeName System.Net.Sockets.TcpListener -ArgumentList ([System.Net.IPAddress]::Loopback), 0
			$listener.Start()
			$port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
			$saved = @([DnsDohClient]::SharedClient, [DnsDohClient]::SharedCheck, [DnsDohClient]::StrictClient, [DnsDohClient]::StrictCheck)
			$ps = [powershell]::Create()
			try {
				[DnsDohClient]::SharedClient = $null; [DnsDohClient]::SharedCheck = $null; [DnsDohClient]::StrictClient = $null; [DnsDohClient]::StrictCheck = $null
				$null = $ps.AddScript({
						param($l, $c)
						try {
							$tcp = $l.AcceptTcpClient()
							$ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList $tcp.GetStream(), $false
							try { $ssl.AuthenticateAsServer($c) } catch { $null = $_ }
							$tcp.Close()
						} catch { $null = $_ }
					}).AddArgument($listener).AddArgument($serverCert)
				$handle = $ps.BeginInvoke()
				$client = [DnsDohClient]::new("https://localhost:$port/dns-query")
				$client.RequireRevocationStatus = $Strict
				$client.TimeoutSeconds = 8
				$query = [DnsPacket]::new()
				$query.Header = [DnsHeader]::new(1, 0x0100, 1, 0, 0, 0)
				$query.Questions.Add([DnsQuestion]::new('example.com', 1, 1))
				$answer = $null
				$caught = $null
				try { $answer = $client.Query($query) }
				catch { $caught = $_.Exception.Message }
				$answer | Should -BeNullOrEmpty
				$caught | Should -Match 'DoH query failed'
				$client.TlsInfo.RevocationStatus | Should -Be 'Rejected'
			}
			finally {
				$listener.Stop()
				$ps.Dispose()
				[DnsDohClient]::SharedClient = $saved[0]; [DnsDohClient]::SharedCheck = $saved[1]; [DnsDohClient]::StrictClient = $saved[2]; [DnsDohClient]::StrictCheck = $saved[3]
			}
		}

		It 'records Good for a handshake through the real callback with a clean chain and Rejected for an unexplained chain error' {
			$check = New-DnsTlsCertificateCheck
			$rsa = [System.Security.Cryptography.RSA]::Create(2048)
			$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=doh.example', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			$cert = $req.CreateSelfSigned([datetimeoffset]::UtcNow.AddDays(-1), [datetimeoffset]::UtcNow.AddDays(30))
			# SslStream (DoT) path: no own chain is built, so the platform's verdict (no errors) is Good.
			$check.ValidateSsl($null, $cert, $null, $script:none) | Should -BeTrue
			$check.Last.RevocationStatus | Should -Be 'Good'
			$check.Last.Subject | Should -Be 'CN=doh.example'
			# A chain error with no status to explain it is not understood, so it is refused.
			$check.ValidateSsl($null, $cert, $null, $script:chainErr) | Should -BeFalse
			$check.Last.RevocationStatus | Should -Be 'Rejected'
		}
	}
}
