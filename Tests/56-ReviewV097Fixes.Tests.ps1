# Tests/56-ReviewV097Fixes.Tests.ps1
# Fixes from the external review of 0.9.7 (v0.9.8). Offline: keys are generated here, lookups are mocked, sockets are on loopback.

using module dnstools

InModuleScope DnsTools {

	Describe 'Review 0.9.7: final verdict of Test-DnssecValidation' {

		BeforeAll {
			function Get-FinalResponse { param([object[]]$Answers = @()) [pscustomobject]@{ Status = 'Final'; Response = [pscustomobject]@{ Answers = @($Answers); Authority = @() } } }
			function Get-DsObject { [DnsResourceRecord]::new('com.', 43, 1, 3600, [byte[]](1..8), [DnsDsRecord]::new([uint16]1, [byte]13, [byte]2, [byte[]](1..32))) }
			function Get-KeyObject { [DnsResourceRecord]::new('com.', 48, 1, 3600, [byte[]](1..64), [DnsDnskeyRecord]::new(257, 3, 13, [byte[]](1..64))) }
			function Get-SigObject {
				[DnsResourceRecord]::new('com.', 46, 1, 3600, [byte[]]@(), [DnsRrsigRecord]::new([uint16]48, 13, [byte]1, 3600, 2000000000, 1000000000, [uint16]1, 'com.', [byte[]](1..64)))
			}
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
			Mock Write-Host { }
			Mock Initialize-DnssecTrustAnchorFile { }
			Mock Get-DnssecTrustAnchorStore { @([pscustomobject]@{ Zone = '.'; KeyTag = 1; Algorithm = 8; DigestType = 2 }) }
			Mock Test-DnsZoneApex { $true }
			Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = 'Secure'; Reason = 'stub'; Dnskeys = @(); DsRecords = @() } }
		}

		It 'is INCONCLUSIVE, not NOT SIGNED, when the DS lookup failed even though the target looks unsigned' {
			Mock Resolve-DnsIterative { [pscustomobject]@{ Status = 'Error'; Reason = 'all servers failed'; Response = $null } }
			Mock Resolve-Dnssec { [pscustomobject]@{ Valid = $false; Status = 'Insecure'; Reason = 'unsigned' } }
			$r = Test-DnssecValidation -Name 'com' -RootServers '192.0.2.1'
			$r.Verdict | Should -Be 'Inconclusive'
			$r.Passed | Should -BeFalse
			$r.ZonesValidated['com.'].Status | Should -Be 'ERROR'
			($r.Issues -join ' ') | Should -Match 'DS lookup'
			($r.Report | Where-Object { $_.Section -eq 'VERDICT' }).Message | Should -Match 'INCONCLUSIVE'
		}

		It 'is NOT SIGNED when the parent proves the DS absent and the target is Insecure' {
			Mock Resolve-DnsIterative { Get-FinalResponse }
			Mock Test-DnssecDsAbsence { [pscustomobject]@{ Proven = $true; Reason = 'proven' } }
			Mock Resolve-Dnssec { [pscustomobject]@{ Valid = $false; Status = 'Insecure'; Reason = 'unsigned zone' } }
			$r = Test-DnssecValidation -Name 'com' -RootServers '192.0.2.1'
			$r.Verdict | Should -Be 'NotSigned'
			$r.ZonesValidated['com.'].Status | Should -Be 'UNSIGNED'
			($r.Issues -join ' ') | Should -Match 'not signed'
			($r.Issues -join ' ') | Should -Not -Match 'validation failed'
		}

		It 'is INCONCLUSIVE when the DS absence is not proven, even if the target looks unsigned' {
			Mock Resolve-DnsIterative { Get-FinalResponse }
			Mock Test-DnssecDsAbsence { [pscustomobject]@{ Proven = $false; Reason = 'no denial record' } }
			Mock Resolve-Dnssec { [pscustomobject]@{ Valid = $false; Status = 'Insecure'; Reason = 'unsigned zone' } }
			$r = Test-DnssecValidation -Name 'com' -RootServers '192.0.2.1'
			$r.Verdict | Should -Be 'Inconclusive'
			$r.ZonesValidated['com.'].Status | Should -Be 'ERROR'
		}

		It 'is BOGUS when the target validation reports Bogus' {
			Mock Resolve-DnsIterative { Get-FinalResponse }
			Mock Test-DnssecDsAbsence { [pscustomobject]@{ Proven = $true; Reason = 'proven' } }
			Mock Resolve-Dnssec { [pscustomobject]@{ Valid = $false; Status = 'Bogus'; Reason = 'bad signature' } }
			$r = Test-DnssecValidation -Name 'com' -RootServers '192.0.2.1'
			$r.Verdict | Should -Be 'Bogus'
			($r.Issues -join ' ') | Should -Match 'validation failed'
		}

		It 'is BOGUS when a zone in the chain is bogus' {
			Mock Resolve-DnsIterative { Get-FinalResponse -Answers @(Get-DsObject) }
			Mock Test-DnssecRrsetSignature { [pscustomobject]@{ Valid = $false; Reason = 'bad' } }
			Mock Resolve-Dnssec { [pscustomobject]@{ Valid = $true; Status = 'Secure'; Reason = 'ok' } }
			$r = Test-DnssecValidation -Name 'com' -RootServers '192.0.2.1'
			$r.ZonesValidated['com.'].Status | Should -Be 'BOGUS'
			$r.Verdict | Should -Be 'Bogus'
			$r.Passed | Should -BeFalse
		}

		It 'is Secure and Passed when every zone and the target validate' {
			Mock Resolve-DnsIterative {
				if ($type -eq 43) { return (Get-FinalResponse -Answers @((Get-DsObject), (Get-SigObject))) }
				Get-FinalResponse -Answers @((Get-KeyObject), (Get-SigObject))
			}
			Mock Test-DnssecRrsetSignature { [pscustomobject]@{ Valid = $true; Reason = 'ok' } }
			Mock Test-DnssecDsForDnskey { @([pscustomobject]@{ Valid = $true; DsRecord = [pscustomobject]@{ KeyTag = 1 } }) }
			Mock Get-DnssecDsMatchedKey { @(Get-KeyObject) }
			Mock Test-DnssecTimeWindow { $true }
			Mock Get-DnssecSigningKey { Get-KeyObject }
			Mock Test-DnssecRrsigLabel { $true }
			Mock Get-DnssecSignedData { [byte[]](1..4) }
			Mock Test-DnssecSignature { $true }
			Mock Resolve-Dnssec { [pscustomobject]@{ Valid = $true; Status = 'Secure'; Reason = 'ok'; Answer = $null } }
			$r = Test-DnssecValidation -Name 'com' -RootServers '192.0.2.1'
			$r.ZonesValidated['com.'].Status | Should -Be 'SECURE' -Because ($r.Issues -join ' ')
			$r.Verdict | Should -Be 'Secure'
			$r.Passed | Should -BeTrue
		}
	}

	Describe 'Review 0.9.7: carried wildcard denial records and the shared budget' {

		BeforeAll {
			function Get-EcKey {
				$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
				$p = $ecdsa.ExportParameters($false)
				$pub = [byte[]]($p.Q.X + $p.Q.Y)
				[pscustomobject]@{ Signer = $ecdsa; Algorithm = 13; Dnskey = [DnsDnskeyRecord]::new(257, 3, 13, $pub); Pub = $pub }
			}

			function Get-KeyRr { param($Key, [string]$Owner) [DnsResourceRecord]::new($Owner, 48, 1, 3600, $Key.Pub, $Key.Dnskey) }

			function Get-SigRr {
				param($Key, [object[]]$Rrset, [string]$Signer, [int]$Labels = -1)
				$rr = $Rrset[0]
				if ($Labels -lt 0) { $Labels = @($rr.Name.Split('.') | Where-Object { $_ -ne '' -and $_ -ne '*' }).Count }
				$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
				$stub = [DnsRrsigRecord]::new([uint16]$rr.Type, $Key.Algorithm, [byte]$Labels, 3600, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, [byte[]]@())
				$data = Get-DnssecSignedData -Rrsig $stub -Rrset $Rrset
				$sig = $Key.Signer.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
				$rrsig = [DnsRrsigRecord]::new([uint16]$rr.Type, $Key.Algorithm, [byte]$Labels, 3600, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, $sig)
				[DnsResourceRecord]::new($rr.Name, 46, 1, 3600, [byte[]]@(), $rrsig)
			}

			function Get-NsecRr {
				param([string]$Owner, [string]$Next, [int[]]$Types)
				$data = [DnsNsecRecord]::new($Next, $Types)
				[DnsResourceRecord]::new($Owner, 47, 1, 3600, [byte[]]$data.ToWire(), $data)
			}

			function Get-ARr {
				param([string]$Owner, [string]$Address = '192.0.2.1')
				[DnsResourceRecord]::new($Owner, 1, 1, 300, ([System.Net.IPAddress]::Parse($Address).GetAddressBytes()), [DnsARecord]@{ Address = $Address })
			}

			function Get-Packet {
				param([object[]]$Answers = @(), [object[]]$Authority = @())
				$p = [DnsPacket]::new()
				$p.Header = [DnsHeader]::new(1, [uint16]0x8400, 1, [uint16]$Answers.Count, [uint16]$Authority.Count, 0)
				foreach ($a in $Answers) { $null = $p.Answers.Add($a) }
				foreach ($a in $Authority) { $null = $p.Authority.Add($a) }
				$p
			}

			$script:zk = Get-EcKey
			$script:zkRr = @(Get-KeyRr $script:zk 'com')
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
			Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = 'Secure'; Reason = 'stub'; Dnskeys = $script:zkRr; DsRecords = @() } }
		}

		It 'hands the carried authority records to the wildcard proof (signed wildcard alias through Resolve-Dnssec)' {
			$a = Get-ARr 'a.b.com'
			$sig = Get-SigRr $script:zk @($a) 'com' -Labels 2
			$carried = Get-NsecRr 'b.com' 'z.com' @(1, 46, 47)
			$packet = Get-Packet -Answers @($a, $sig) -Authority @()
			Add-Member -InputObject $packet -MemberType NoteProperty -Name CarriedAuthority -Value @($carried)
			Mock Resolve-DnsIterative { [pscustomobject]@{ Status = 'Final'; Response = $packet } }
			Mock Test-DnssecWildcardProof { [pscustomobject]@{ Proven = $true; Reason = 'stub' } }
			$r = Resolve-Dnssec -name 'a.b.com' -type 1 -RootServers '192.0.2.1'
			$r.Valid | Should -BeTrue -Because $r.Reason
			Should -Invoke Test-DnssecWildcardProof -Times 1 -Exactly -ParameterFilter { @($Authority).Count -eq 1 -and $Authority[0].Name -eq 'b.com' }
		}

		It 'rejects the same wildcard answer when no authority records arrive at all' {
			$a = Get-ARr 'a.b.com'
			$sig = Get-SigRr $script:zk @($a) 'com' -Labels 2
			$packet = Get-Packet -Answers @($a, $sig) -Authority @()
			Mock Resolve-DnsIterative { [pscustomobject]@{ Status = 'Final'; Response = $packet } }
			Mock Test-DnssecWildcardProof { [pscustomobject]@{ Proven = $true; Reason = 'stub' } }
			$r = Resolve-Dnssec -name 'a.b.com' -type 1 -RootServers '192.0.2.1'
			$r.Valid | Should -BeFalse
			Should -Invoke Test-DnssecWildcardProof -Times 0 -Exactly
		}

		It 'passes the shared budget from the response check to the wildcard proof' {
			$a = Get-ARr 'a.b.com'
			$sig = Get-SigRr $script:zk @($a) 'com' -Labels 2
			$packet = Get-Packet -Answers @($a, $sig) -Authority @((Get-NsecRr 'b.com' 'z.com' @(1, 46, 47)))
			Mock Test-DnssecWildcardProof { [pscustomobject]@{ Proven = $true; Reason = 'stub' } }
			$null = Test-DnssecResponseSignature -Answers @($packet.Answers) -Authority @($packet.Authority) -Response $packet -QueryName 'a.b.com' -QueryType 1 -RootServers '192.0.2.1'
			Should -Invoke Test-DnssecWildcardProof -Times 1 -Exactly -ParameterFilter { $Budget -is [hashtable] -and $Budget.Attempts -lt 256 }
		}

		It 'a used-up budget stops the wildcard proof from accepting any denial record' {
			$nsec = Get-NsecRr 'b.com' 'z.com' @(1, 46, 47)
			$sigs = @(Get-SigRr $script:zk @($nsec) 'com')
			$budget = @{ Attempts = 0 }
			$w = Test-DnssecWildcardProof -Owner 'a.b.com' -LabelCount 2 -Authority (@($nsec) + $sigs) -Keys $script:zkRr -Zone 'com' -Budget $budget
			$w.Proven | Should -BeFalse
			$budget.Attempts | Should -Be 0
		}

		It 'a denial record check spends from the budget it is given' {
			$nsec = Get-NsecRr 'b.com' 'z.com' @(1, 46, 47)
			$sigs = @(Get-SigRr $script:zk @($nsec) 'com')
			$budget = @{ Attempts = 5 }
			(Test-DnssecDenialRecordSignature -Record $nsec -Rrsigs $sigs -Keys $script:zkRr -Zone 'com' -Budget $budget).Valid | Should -BeTrue
			$budget.Attempts | Should -BeLessThan 5
		}

		It 'a used-up budget makes the DS absence proof fail' {
			$nsec = Get-NsecRr 'sub.com' 'z.com' @(2, 46, 47)
			$packet = Get-Packet -Authority @($nsec, (Get-SigRr $script:zk @($nsec) 'com'))
			$budget = @{ Attempts = 0 }
			$d = Test-DnssecDsAbsence -Zone 'sub.com.' -ParentZone 'com.' -ParentKeys $script:zkRr -Response $packet -Budget $budget
			$d.Proven | Should -BeFalse
		}
	}

	Describe 'Review 0.9.7: transport deadlines' {

		It 'TCP fallback of Invoke-DnsUdpQuery stops at the deadline when the server accepts and then stalls' {
			$tcpListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
			$tcpListener.Start()
			$port = ([System.Net.IPEndPoint]$tcpListener.LocalEndpoint).Port
			$udpServer = $null
			try {
				try { $udpServer = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $port)) }
				catch { Set-ItResult -Skipped -Because "the UDP port $port next to the TCP listener is taken"; return }

				$q = [DnsPacket]::new()
				$q.Header = [DnsHeader]::new(4321, 0x0100, 1, 0, 0, 0)
				$null = $q.Questions.Add([DnsQuestion]::new('example.com', 1, 1))
				$queryBytes = [byte[]]$q.ToArray()

				$ps = [powershell]::Create()
				$null = $ps.AddScript({
						param($udp, $tcpL)
						$ep = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
						$udp.Client.ReceiveTimeout = 5000
						$d = $udp.Receive([ref]$ep)
						$d[2] = [byte]($d[2] -bor 0x82)
						$null = $udp.Send($d, $d.Length, $ep)
						$c = $tcpL.AcceptTcpClient()
						Start-Sleep -Seconds 4
						$c.Close()
					}).AddArgument($udpServer).AddArgument($tcpListener)
				$async = $ps.BeginInvoke()

				$clock = [Diagnostics.Stopwatch]::StartNew()
				$err = $null
				try { $null = Invoke-DnsUdpQuery -server '127.0.0.1' -query $queryBytes -port $port -TimeoutMs 800 }
				catch { $err = $_.Exception.Message }
				$clock.Stop()

				$err | Should -Match 'did not arrive|timed out|Unable to read|did not properly respond'
				$clock.ElapsedMilliseconds | Should -BeLessThan 3000
				$null = $ps.EndInvoke($async)
				$ps.Dispose()
			}
			finally {
				if ($null -ne $udpServer) { $udpServer.Close() }
				$tcpListener.Stop()
			}
		}

		It 'DoT query stops at the overall deadline when the server accepts but never answers the TLS handshake' {
			$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
			$listener.Start()
			$port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
			try {
				$ps = [powershell]::Create()
				$null = $ps.AddScript({
						param($l)
						$c = $l.AcceptTcpClient()
						Start-Sleep -Seconds 4
						$c.Close()
					}).AddArgument($listener)
				$async = $ps.BeginInvoke()

				$q = [DnsPacket]::new()
				$q.Header = [DnsHeader]::new(1234, 0x0100, 1, 0, 0, 0)
				$null = $q.Questions.Add([DnsQuestion]::new('example.com', 1, 1))
				$client = [DnsDotClient]::new('127.0.0.1', $port)
				$client.TimeoutMs = 800

				$clock = [Diagnostics.Stopwatch]::StartNew()
				$err = $null
				try { $null = $client.Query($q) }
				catch { $err = $_.Exception.Message }
				$clock.Stop()

				$err | Should -Match 'DoT query failed'
				$clock.ElapsedMilliseconds | Should -BeLessThan 3000
				$null = $ps.EndInvoke($async)
				$ps.Dispose()
			}
			finally {
				$listener.Stop()
			}
		}
	}
}
