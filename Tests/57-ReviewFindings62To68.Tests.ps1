# Tests/57-ReviewFindings62To68.Tests.ps1
# Findings 62 to 68 of the outside review of 0.9 and the smaller points (v0.9.8). Offline: transport is mocked, sockets are on loopback.

using module dnstools

InModuleScope DnsTools {

	Context 'Review findings 62 to 68' {

		BeforeAll {
			function script:Get-RawRr {
				param([string]$Owner, [int]$Type, [byte[]]$Raw = [byte[]]@(1, 2, 3))
				[DnsResourceRecord]::new($Owner, [uint16]$Type, 1, 300, $Raw, $null)
			}

			function script:Get-AnswerPacket {
				param([object[]]$Answers = @(), [object[]]$Authority = @(), [uint16]$Rcode = 0, $Opt = $null, [string]$Qname = 'example.com', [uint16]$Qtype = 1)
				$p = [DnsPacket]::new()
				$p.Header = [DnsHeader]::new(1, [uint16](0x8400 -bor $Rcode), 1, [uint16]$Answers.Count, [uint16]$Authority.Count, 0)
				$null = $p.Questions.Add([DnsQuestion]::new($Qname, $Qtype, 1))
				foreach ($a in $Answers) { $null = $p.Answers.Add($a) }
				foreach ($a in $Authority) { $null = $p.Authority.Add($a) }
				$p.Opt = $Opt
				, [byte[]]$p.ToArray()
			}

			function script:Get-ARecordRr {
				param([string]$Owner = 'example.com', [string]$Address = '192.0.2.1')
				[DnsResourceRecord]::new($Owner, 1, 1, 300, ([System.Net.IPAddress]::Parse($Address).GetAddressBytes()), [DnsARecord]@{ Address = $Address })
			}
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
			Mock Write-Warning { }
		}

		Context 'Finding 62: types with no display code, and a formatter fault' {

			It 'shows the length and the bytes as hex for type <Name> (<Code>)' -ForEach @(
				@{ Name = 'CDS'; Code = 59 }, @{ Name = 'CDNSKEY'; Code = 60 }, @{ Name = 'NSEC3PARAM'; Code = 51 }, @{ Name = 'SMIMEA'; Code = 53 }
				@{ Name = 'SVCB'; Code = 64 }, @{ Name = 'HTTPS'; Code = 65 }, @{ Name = 'HINFO'; Code = 13 }, @{ Name = 'LOC'; Code = 29 }
				@{ Name = 'AFSDB'; Code = 18 }, @{ Name = 'WKS'; Code = 11 }, @{ Name = 'SPF'; Code = 99 }, @{ Name = 'TKEY'; Code = 249 }
				@{ Name = 'TSIG'; Code = 250 }, @{ Name = 'unknown'; Code = 65280 }
			) {
				$f = Format-DnsRecord -Record (Get-RawRr 'example.com' $Code) -Section 'Answer'
				$f.RDataLength | Should -Be 3
				$f.RData | Should -Be '010203'
			}

			It 'resolves a HTTPS and a CDS answer instead of bailing out with a server-set cycle' -ForEach @(
				@{ Type = 65 }, @{ Type = 59 }, @{ Type = 65280 }
			) {
				$bytes = Get-AnswerPacket -Answers @(Get-RawRr 'example.com' $Type) -Qtype $Type
				Mock Invoke-DnsUdpQuery { $bytes }
				$r = Resolve-DnsIterative -Name 'example.com' -Type $Type -RootServers '192.0.2.1'
				$r.Status | Should -Be 'Success' -Because ($r | Out-String)
				@($r.Answers).Count | Should -Be 1
				$r.Answers[0].RData | Should -Be '010203'
			}

			It 'resolves an ANY answer with typed and untyped records together' {
				$bytes = Get-AnswerPacket -Answers @((Get-ARecordRr), (Get-RawRr 'example.com' 65), (Get-RawRr 'example.com' 99)) -Qtype 255
				Mock Invoke-DnsUdpQuery { $bytes }
				$r = Resolve-DnsIterative -Name 'example.com' -Type 255 -RootServers '192.0.2.1'
				$r.Status | Should -Be 'Success' -Because ($r | Out-String)
				@($r.Answers).Count | Should -Be 3
			}

			It 'reports a formatter fault as such, without asking another server' {
				$bytes = Get-AnswerPacket -Answers @((Get-ARecordRr))
				Mock Invoke-DnsUdpQuery { $bytes }
				Mock Format-DnsIterativeResult { throw 'boom' }
				$r = Resolve-DnsIterative -Name 'example.com' -Type A -RootServers '192.0.2.1'
				$r.Status | Should -Be 'BailOut'
				$r.Reason | Should -Match 'could not be formatted: boom'
				Should -Invoke Invoke-DnsUdpQuery -Times 1 -Exactly
			}

			It 'no longer carries the unused Format-DnsResponse and Test-DnssecChain' {
				Get-Command -Name Format-DnsResponse -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
				Get-Command -Name Test-DnssecChain -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
			}
		}

		Context 'Finding 63: names from replies' {

			It 'accepts <Name> as a typed name' -ForEach @(
				@{ Name = '_dmarc.example.com' }, @{ Name = 'a_b.example.com' }, @{ Name = '0/25.2.0.192.in-addr.arpa' }, @{ Name = 'a-b.example.com' }
			) {
				(Test-DnsNameSyntax -Name $Name).IsValid | Should -BeTrue
			}

			It 'still refuses <Name> as a typed name' -ForEach @(
				@{ Name = 'a b.example.com' }, @{ Name = 'a..example.com' }, @{ Name = '-a.example.com' }, @{ Name = 'a-.example.com' }, @{ Name = 'a*b.example.com' }
			) {
				$c = Test-DnsNameSyntax -Name $Name
				$c.IsValid | Should -BeFalse
				$c.Reason | Should -Not -BeNullOrEmpty
				$c.Message | Should -Be $c.Reason
			}

			It 'checks only the limits of DNS for a name from a reply' {
				(Test-DnsNameSyntax -Name 'a b.example' -FromReply).IsValid | Should -BeTrue
				(Test-DnsNameSyntax -Name 'a\.b.example' -FromReply).IsValid | Should -BeTrue
				(Test-DnsNameSyntax -Name (('a' * 64) + '.example') -FromReply).IsValid | Should -BeFalse
				(Test-DnsNameSyntax -Name ((('a' * 60 + '.') * 5) + 'example') -FromReply).IsValid | Should -BeFalse
				(Test-DnsNameSyntax -Name 'a..example' -FromReply).IsValid | Should -BeFalse
			}

			It 'refuses a typed name but passes the same name marked as from a reply, and both results carry Reason and Message' {
				Mock Invoke-DnsUdpQuery { throw 'stopped by the test' }
				$typed = Resolve-DnsIterative -Name 'x y.example' -Type A -RootServers '192.0.2.1'
				$typed.Status | Should -Be 'InvalidArgument'
				$typed.Reason | Should -Not -BeNullOrEmpty
				$typed.Message | Should -Be $typed.Reason
				$reply = Resolve-DnsIterative -Name 'x y.example' -Type A -RootServers '192.0.2.1' -FromReply
				$reply.Status | Should -Be 'BailOut'
				$reply.Reason | Should -Not -BeNullOrEmpty
				$reply.Message | Should -Be $reply.Reason
			}

			It 'every kind of early result has both Reason and Message' {
				foreach ($r in @(
						(Resolve-DnsIterative -Name 'example.com'),
						(Resolve-DnsIterative -IPAddr 'nope'),
						(Resolve-DnsIterative -Name 'example.com' -Type A -DoT 'a.example' -DoH 'https://b.example/dns-query'),
						(Resolve-DnsIterative -Name 'example.com' -Type A -DoH 'http://b.example/')
					)) {
					$r.PSObject.Properties['Reason'] | Should -Not -BeNullOrEmpty
					$r.PSObject.Properties['Message'] | Should -Not -BeNullOrEmpty
				}
			}

			It 'Test-DnsZoneApex asks for the SOA of a zone name from a reply as such, and keeps a settled answer in the cache' {
				$zone = '0/25.2.0.192.in-addr.arpa'
				Mock Resolve-DnsIterative {
					[pscustomobject]@{ Status = 'Final'; Response = [pscustomobject]@{ Answers = @([pscustomobject]@{ Type = 6; Name = '0/25.2.0.192.in-addr.arpa.' }) } }
				}
				$cache = @{}
				Test-DnsZoneApex -Name $zone -RootServers '192.0.2.1' -Cache $cache | Should -BeTrue
				Test-DnsZoneApex -Name $zone -RootServers '192.0.2.1' -Cache $cache | Should -BeTrue
				Should -Invoke Resolve-DnsIterative -Times 1 -Exactly -ParameterFilter { $FromReply }
			}

			It 'Test-DnsZoneApex does not keep a failed lookup as "not an apex"' {
				Mock Resolve-DnsIterative { [pscustomobject]@{ Status = 'BailOut'; Reason = 'down' } }
				$cache = @{}
				Test-DnsZoneApex -Name 'example.com' -RootServers '192.0.2.1' -Cache $cache | Should -BeFalse
				$cache.Count | Should -Be 0
				Test-DnsZoneApex -Name 'example.com' -RootServers '192.0.2.1' -Cache $cache | Should -BeFalse
				Should -Invoke Resolve-DnsIterative -Times 2 -Exactly
			}
		}

		Context 'Finding 64: an NSEC that points below a name does not deny it' {

			BeforeAll {
				function script:Get-EcKey {
					$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
					$p = $ecdsa.ExportParameters($false)
					$pub = [byte[]]($p.Q.X + $p.Q.Y)
					[pscustomobject]@{ Signer = $ecdsa; Algorithm = 13; Dnskey = [DnsDnskeyRecord]::new(257, 3, 13, $pub); Pub = $pub }
				}
				function script:Get-KeyRr { param($Key, [string]$Owner) [DnsResourceRecord]::new($Owner, 48, 1, 3600, $Key.Pub, $Key.Dnskey) }
				function script:Get-SigRr {
					param($Key, [object[]]$Rrset, [string]$Signer)
					$rr = $Rrset[0]
					$labels = @($rr.Name.Split('.') | Where-Object { $_ -ne '' -and $_ -ne '*' }).Count
					$now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
					$stub = [DnsRrsigRecord]::new([uint16]$rr.Type, $Key.Algorithm, [byte]$labels, 3600, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, [byte[]]@())
					$data = Get-DnssecSignedData -Rrsig $stub -Rrset $Rrset
					$sig = $Key.Signer.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
					$rrsig = [DnsRrsigRecord]::new([uint16]$rr.Type, $Key.Algorithm, [byte]$labels, 3600, ($now + 3600), ($now - 3600), $Key.Dnskey.KeyTag, $Signer, $sig)
					[DnsResourceRecord]::new($rr.Name, 46, 1, 3600, [byte[]]@(), $rrsig)
				}
				function script:Get-NsecRr {
					param([string]$Owner, [string]$Next, [int[]]$Types)
					$data = [DnsNsecRecord]::new($Next, $Types)
					[DnsResourceRecord]::new($Owner, 47, 1, 3600, [byte[]]$data.ToWire(), $data)
				}
				function script:Get-SoaRr {
					param([string]$Owner)
					$soa = [DnsSoaRecord]::new('ns.example', 'h.example', 1, 2, 3, 4, 5)
					[DnsResourceRecord]::new($Owner, 6, 1, 3600, [byte[]]$soa.ToWire(), $soa)
				}
				function script:Get-Signed { param([object[]]$Records, $Key, [string]$Zone) @($Records) + @($Records | ForEach-Object { Get-SigRr $Key @($_) $Zone }) }
				function script:Get-NegPacket {
					param([object[]]$Authority, [uint16]$Rcode = 3)
					$p = [DnsPacket]::new()
					$p.Header = [DnsHeader]::new(1, [uint16](0x8400 -bor $Rcode), 0, 0, [uint16]$Authority.Count, 0)
					foreach ($a in $Authority) { $null = $p.Authority.Add($a) }
					$p
				}
				$script:zk = Get-EcKey
				$script:zkRr = @(Get-KeyRr $script:zk 'example')
			}

			BeforeEach {
				Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = 'Secure'; Reason = 'stub'; Dnskeys = $script:zkRr; DsRecords = @() } }
			}

			It 'span: the NSEC apple.example -> a.b.example does not cover b.example (it exists), but a real gap is covered' {
				$nsec = Get-NsecRr 'apple.example' 'a.b.example' @(1, 46, 47)
				Test-DnssecNsecSpan -Record $nsec -Name 'b.example' | Should -BeFalse
				$gap = Get-NsecRr 'apple.example' 'c.example' @(1, 46, 47)
				Test-DnssecNsecSpan -Record $gap -Name 'b.example' | Should -BeTrue
			}

			It 'NXDOMAIN for b.example is Secure with a real covering NSEC (control) and Bogus when the NSEC points below it' {
				$apex = Get-NsecRr 'example' 'apple.example' @(2, 6, 46, 47)
				$good = @((Get-SoaRr 'example'), $apex, (Get-NsecRr 'apple.example' 'c.example' @(1, 46, 47)))
				$r0 = Test-DnssecNegativeResponse -Response (Get-NegPacket (Get-Signed $good $script:zk 'example')) -QueryName 'b.example' -QueryType 1 -RootServers '192.0.2.1'
				$r0.Status | Should -Be 'Secure' -Because ($r0.Details -join ' ')
				$bad = @((Get-SoaRr 'example'), $apex, (Get-NsecRr 'apple.example' 'a.b.example' @(1, 46, 47)))
				$r1 = Test-DnssecNegativeResponse -Response (Get-NegPacket (Get-Signed $bad $script:zk 'example')) -QueryName 'b.example' -QueryType 1 -RootServers '192.0.2.1'
				$r1.Status | Should -Be 'Bogus'
			}

			It 'a wildcard answer for b.example is not proven by that NSEC either' {
				$nsec = Get-NsecRr 'apple.example' 'a.b.example' @(1, 46, 47)
				$w = Test-DnssecWildcardProof -Owner 'b.example' -LabelCount 1 -Authority (Get-Signed @($nsec) $script:zk 'example') -Keys $script:zkRr -Zone 'example'
				$w.Proven | Should -BeFalse
				$ok = Get-NsecRr 'apple.example' 'c.example' @(1, 46, 47)
				(Test-DnssecWildcardProof -Owner 'b.example' -LabelCount 1 -Authority (Get-Signed @($ok) $script:zk 'example') -Keys $script:zkRr -Zone 'example').Proven | Should -BeTrue
			}

			It 'the same NSEC still proves that no DS exists at b.example' {
				$nsec = Get-NsecRr 'b.example' 'a.b.example' @(2, 46, 47)
				$packet = Get-NegPacket -Authority (Get-Signed @($nsec) $script:zk 'example') -Rcode 0
				$d = Test-DnssecDsAbsence -Zone 'b.example' -ParentZone 'example' -ParentKeys $script:zkRr -Response $packet
				$d.Proven | Should -BeTrue -Because $d.Reason
			}

			It 'an NSEC3 record with unknown flags is kept as raw data and no proof can use it' {
				$hash = [byte[]](@(7) * 20)
				$rdata = [byte[]](@(1, 2, 0, 0, 0, 20) + $hash + @(0, 1, 0x40))
				$owner = ('0' * 32) + '.example'
				[DnsNsec3Record]::Parse([DnsBinaryReader]::new($rdata), $rdata.Length, $owner) | Should -BeNullOrEmpty
				$rr = [DnsResourceRecord]::new($owner, 50, 1, 3600, $rdata, $null)
				$packet = Get-NegPacket -Authority @((Get-SoaRr 'example'), $rr) -Rcode 3
				$parsed = [DnsPacket]::Parse([byte[]]$packet.ToArray())
				@($parsed.Authority).Count | Should -Be 2
				$parsed.Authority[1].RDataObject | Should -BeNullOrEmpty
				$signedSoa = Get-Signed @((Get-SoaRr 'example')) $script:zk 'example'
				$resp = Get-NegPacket -Authority (@($signedSoa) + @($rr)) -Rcode 3
				$r = Test-DnssecNegativeResponse -Response $resp -QueryName 'x.example' -QueryType 1 -RootServers '192.0.2.1'
				$r.Status | Should -Be 'Bogus'
				($r.Details -join ' ') | Should -Match 'ignored'
			}
		}

		Context 'Finding 65: TCP and DoT sockets of the right family' {

			It 'uses the family of an IP address' {
				(New-DnsTcpClient -Server '192.0.2.1').Client.Client.AddressFamily | Should -Be 'InterNetwork'
				(New-DnsTcpClient -Server '::1').Client.Client.AddressFamily | Should -Be 'InterNetworkV6'
			}

			It 'does not force IPv4 for a host name in PowerShell 7' {
				if ($PSVersionTable.PSVersion.Major -lt 7) { Set-ItResult -Skipped -Because 'PowerShell 7 only'; return }
				(New-DnsTcpClient -Server 'dns.example').Client.Client.AddressFamily | Should -Be 'InterNetworkV6'
			}

			It 'connects to an IPv6 loopback listener' {
				$listener = $null
				try { $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::IPv6Loopback, 0); $listener.Start() }
				catch { Set-ItResult -Skipped -Because 'no IPv6 loopback on this machine'; return }
				try {
					$port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
					$t = New-DnsTcpClient -Server '::1'
					try {
						$pending = $t.Client.BeginConnect($t.Address, $port, $null, $null)
						$pending.AsyncWaitHandle.WaitOne(3000) | Should -BeTrue
						$t.Client.EndConnect($pending)
						$t.Client.Connected | Should -BeTrue
					}
					finally { $t.Client.Close() }
				}
				finally { $listener.Stop() }
			}
		}

		Context 'Finding 66: an unusable root list is a failed download' {

			BeforeEach {
				$script:savedRoots = $script:RootServerAddresses
				$script:savedAttempt = $script:DnsRootHintsLoadAttempted
				$script:savedVerified = $script:DnsRootHintsVerified
				$script:savedDiffers = $script:DnsRootHintsBaselineDiffers
				$script:RootServerAddresses = $null
				$script:DnsRootHintsLoadAttempted = $false
				Mock Invoke-RootHintsBaselineOffer { }
				Mock New-Item { }
				Mock Export-Clixml { }
				Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*Helpers*RootHints-Cache.xml' }
				Mock Import-Clixml { [pscustomobject]@{ RootServerAddresses = @('192.0.2.9'); RootServers = @() } } -ParameterFilter { $LiteralPath -like '*Helpers*RootHints-Cache.xml' }
			}

			AfterEach {
				$script:RootServerAddresses = $script:savedRoots
				$script:DnsRootHintsLoadAttempted = $script:savedAttempt
				$script:DnsRootHintsVerified = $script:savedVerified
				$script:DnsRootHintsBaselineDiffers = $script:savedDiffers
			}

			It 'uses the shipped list, writes no cache and sets no "differs" flag for a list that is too short' {
				Mock Invoke-WebRequest { [pscustomobject]@{ Content = ".   3600000 NS A.ROOT-SERVERS.NET.`nA.ROOT-SERVERS.NET. 3600000 A 192.0.2.1`n" } }
				@(Get-DnsRootServerAddress) | Should -Be @('192.0.2.9')
				Should -Invoke Export-Clixml -Times 0 -Exactly
				$script:DnsRootHintsBaselineDiffers | Should -BeFalse
			}

			It 'does the same for a list with an invalid address' {
				$text = ''
				foreach ($i in 1..10) {
					$a = "192.0.2.$i"
					if ($i -eq 3) { $a = '999.1.1.1' }
					$text += ".   3600000 NS S$i.ROOT-SERVERS.NET.`nS$i.ROOT-SERVERS.NET. 3600000 A $a`nS$i.ROOT-SERVERS.NET. 3600000 AAAA 2001:db8::$i`n"
				}
				Mock Invoke-WebRequest { [pscustomobject]@{ Content = $text } }
				@(Get-DnsRootServerAddress) | Should -Be @('192.0.2.9')
				Should -Invoke Export-Clixml -Times 0 -Exactly
			}

			It 'waits at most 10 seconds for the download' {
				Mock Invoke-WebRequest { throw 'offline' }
				$null = @(Get-DnsRootServerAddress)
				Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { $TimeoutSec -eq 10 }
			}
		}

		Context 'Finding 67: short IPv4 addresses' {

			It 'builds the name from the parsed address' {
				ConvertTo-ReverseDnsName -IPAddress '10.1' | Should -Be '1.0.0.10.in-addr.arpa'
				ConvertTo-ReverseDnsName -IPAddress '10.0.0.1' | Should -Be '1.0.0.10.in-addr.arpa'
				ConvertTo-ReverseDnsName -IPAddress '1.1.1.1' | Should -Be '1.1.1.1.in-addr.arpa'
			}

			It 'says so with -Verbose and shows the name that was really asked' {
				Mock Invoke-DnsUdpQuery { throw 'stopped by the test' }
				$v = & { Resolve-DnsIterative -IPAddr '10.1' -RootServers '192.0.2.1' -Verbose } 4>&1
				(@($v | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] }) | ForEach-Object { $_.Message }) -join ' ' | Should -Match 'read as the address 10\.0\.0\.1'
				$r = @($v | Where-Object { $_ -isnot [System.Management.Automation.VerboseRecord] })[-1]
				$r.QueryName | Should -Be '1.0.0.10.in-addr.arpa'
			}
		}

		Context 'Finding 68: EDNS' {

			It 'shows EDNS and the Extended DNS Error of a normal answer, with control characters escaped' {
				$edeText = [byte[]]@(0x68, 0x69, 0x01)
				$ede = [byte[]](@(0x00, 0x0F, 0x00, 0x05, 0x00, 0x12) + $edeText)
				$opt = [DnsOptRecord]::new(1232, 0, 0, 0x8000, $ede)
				$bytes = Get-AnswerPacket -Answers @((Get-ARecordRr)) -Opt $opt
				Mock Invoke-DnsUdpQuery { $bytes }
				$r = Resolve-DnsIterative -Name 'example.com' -Type A -RootServers '192.0.2.1'
				$r.Status | Should -Be 'Success'
				$r.PSObject.Properties['EDNS'] | Should -Not -BeNullOrEmpty
				$r.EDNS.UdpPayloadSize | Should -Be 1232
				$r.EDNS.ExtendedErrors[0].InfoCode | Should -Be 18
				$r.EDNS.ExtendedErrors[0].ExtraText | Should -Be 'hi\001'
			}

			It 'shows an Extended DNS Error that has a code but no text (finding 319)' {
				$opt = [DnsOptRecord]::new(1232, 0, 0, 0x8000, [byte[]]@(0x00, 0x0F, 0x00, 0x02, 0x00, 0x16))
				$bytes = Get-AnswerPacket -Answers @((Get-ARecordRr)) -Opt $opt
				Mock Invoke-DnsUdpQuery { $bytes }
				$r = Resolve-DnsIterative -Name 'example.com' -Type A -RootServers '192.0.2.1'
				$r.Status | Should -Be 'Success'
				$r.EDNS.ExtendedErrors[0].InfoCode | Should -Be 22
				$r.EDNS.ExtendedErrors[0].ExtraText | Should -Be ''
			}

			It 'shows no EDNS property when the reply has no OPT record' {
				$bytes = Get-AnswerPacket -Answers @((Get-ARecordRr))
				Mock Invoke-DnsUdpQuery { $bytes }
				$r = Resolve-DnsIterative -Name 'example.com' -Type A -RootServers '192.0.2.1'
				$r.PSObject.Properties['EDNS'] | Should -BeNullOrEmpty
			}

			It 'combines the extended code with the header code for the response code shown' {
				$opt = [DnsOptRecord]::new(1232, 1, 0, 0, [byte[]]@())
				$resp = [DnsPacket]::Parse([byte[]](Get-AnswerPacket -Answers @((Get-ARecordRr)) -Opt $opt))
				$f = Format-DnsIterativeResult -Result ([pscustomobject]@{ Status = 'Final'; Response = $resp; Reason = 'Answer found from 192.0.2.1' }) -QueryName 'example.com' -QueryType 'A(1)'
				$f.RCode | Should -Be 'BADVERS(16)'
			}

			It 'treats an extended error as a server fault and tries the next server' {
				$bad = Get-AnswerPacket -Opt ([DnsOptRecord]::new(1232, 1, 0, 0, [byte[]]@()))
				$good = Get-AnswerPacket -Answers @((Get-ARecordRr))
				$script:udpCalls = 0
				Mock Invoke-DnsUdpQuery {
					$script:udpCalls++
					if ($script:udpCalls -eq 1) { return $bad }
					return $good
				}
				$r = Resolve-DnsIterative -Name 'example.com' -Type A -RootServers '192.0.2.1', '192.0.2.2'
				$r.Status | Should -Be 'Success' -Because ($r | Out-String)
				Should -Invoke Invoke-DnsUdpQuery -Times 2 -Exactly
			}
		}

		Context 'Smaller points: TXT, URI and CAA bytes' {

			It 'shows valid UTF-8 as text and everything else as \DDD' {
				$utf = [System.Text.Encoding]::UTF8.GetBytes([string]([char]0x00E9) + 'x')
				[DnsText]::Decode($utf) | Should -Be ([string]([char]0x00E9) + 'x')
				[DnsText]::Decode([byte[]]@(0x61, 0x01, 0xFF, 0x5C, 0x7F)) | Should -Be 'a\001\255\092\127'
				[DnsText]::Decode([byte[]]@(0xC2, 0x85)) | Should -Be '\194\133'
			}

			It 'gives the original bytes back for a TXT record' {
				$orig = [byte[]](@(0x68, 0x80, 0xFF, 0x01, 0x5C, 0x41) + [System.Text.Encoding]::UTF8.GetBytes([string][char]0x00E9))
				$wire = [byte[]](@([byte]$orig.Length) + $orig + @(3, 0x61, 0x62, 0x63))
				$rec = [DnsTxtRecord]::Parse([DnsBinaryReader]::new($wire), $wire.Length)
				@($rec.Strings).Count | Should -Be 2
				$rec.Strings[0] | Should -Not -Match '\?'
				[BitConverter]::ToString($rec.ToWire()) | Should -Be ([BitConverter]::ToString($wire))
			}

			It 'gives the original bytes back for a URI and a CAA record' {
				$uriWire = [byte[]](@(0, 1, 0, 2) + @(0x68, 0x74, 0x80, 0x01))
				$uri = [DnsUriRecord]::Parse([DnsBinaryReader]::new($uriWire), $uriWire.Length)
				[BitConverter]::ToString($uri.ToWire()) | Should -Be ([BitConverter]::ToString($uriWire))
				$caaWire = [byte[]](@(0, 5) + [System.Text.Encoding]::ASCII.GetBytes('issue') + @(0x61, 0x00, 0xFE))
				$caa = [DnsCaaRecord]::Parse([DnsBinaryReader]::new($caaWire), $caaWire.Length)
				$caa.Value | Should -Match '\\000'
				[BitConverter]::ToString($caa.ToWire()) | Should -Be ([BitConverter]::ToString($caaWire))
			}
		}

	}
}
