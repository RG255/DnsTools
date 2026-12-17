# Tests/45-ReferralAndAnswerScope.Tests.ps1
# The iterative resolver follows only referrals that move down towards the queried name, takes answer data only for that
# name (or a CNAME target the answering server is responsible for), and does not use glue from outside the referring zone
# while the nameserver can be resolved. Hostile servers are stubbed: no network.

using module dnstools

InModuleScope DnsTools {

	Describe 'Referral and answer scope' {

		BeforeAll {
			function Get-ARr {
				param([string]$Owner, [string]$Address, [uint16]$Class = 1)
				[DnsResourceRecord]::new($Owner, 1, $Class, 300, ([System.Net.IPAddress]::Parse($Address).GetAddressBytes()), [DnsARecord]@{ Address = $Address })
			}
			function Get-NsRr {
				param([string]$Owner, [string]$Target)
				$ns = [DnsNsRecord]::new($Target)
				[DnsResourceRecord]::new($Owner, 2, 1, 300, $ns.ToWire(), $ns)
			}
			function Get-CnameRr {
				param([string]$Owner, [string]$Target)
				$cn = [DnsCnameRecord]::new($Target)
				[DnsResourceRecord]::new($Owner, 5, 1, 300, $cn.ToWire(), $cn)
			}
			function Get-SoaRr {
				param([string]$Owner)
				$soa = [DnsSoaRecord]::new('ns.example', 'h.example', 1, 2, 3, 4, 5)
				[DnsResourceRecord]::new($Owner, 6, 1, 300, $soa.ToWire(), $soa)
			}
			function Get-ScopedReply {
				param([object[]]$Answers = @(), [object[]]$Authority = @(), [object[]]$Additional = @(), [uint16]$Flags = 0x8400)
				@{ Answers = $Answers; Authority = $Authority; Additional = $Additional; Flags = $Flags }
			}
			function ConvertTo-ReplyByte {
				param([string]$QName, [uint16]$QType, [hashtable]$Reply)
				$p = [DnsPacket]::new()
				$p.Header = [DnsHeader]::new(1, $Reply.Flags, 1, [uint16]$Reply.Answers.Count, [uint16]$Reply.Authority.Count, [uint16]$Reply.Additional.Count)
				$null = $p.Questions.Add([DnsQuestion]::new($QName, $QType, 1))
				foreach ($a in $Reply.Answers) { $null = $p.Answers.Add($a) }
				foreach ($a in $Reply.Authority) { $null = $p.Authority.Add($a) }
				foreach ($a in $Reply.Additional) { $null = $p.Additional.Add($a) }
				, $p.ToArray()
			}
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
			# $script:net maps 'server|name|type' (type may be '*') to a reply; anything else does not answer.
			$script:net = @{}
			$script:asked = New-Object System.Collections.Generic.List[string]
			Mock Invoke-DnsUdpQuery {
				$q = [DnsPacket]::Parse($query).Questions[0]
				$key = '{0}|{1}|{2}' -f $server, $q.Name, $q.Type
				$script:asked.Add($key)
				$reply = $script:net[$key]
				if ($null -eq $reply) { $reply = $script:net['{0}|{1}|*' -f $server, $q.Name] }
				if ($null -eq $reply) { throw "no route: $key" }
				, [byte[]](ConvertTo-ReplyByte -QName $q.Name -QType $q.Type -Reply $reply)
			}

			$script:root = '192.0.2.1'
			$script:com = '192.0.2.2'
			$script:zone = '192.0.2.3'
			$script:comReferral = Get-ScopedReply -Authority @(Get-NsRr 'com' 'a.gtld.com') -Additional @(Get-ARr 'a.gtld.com' $script:com)
			$script:zoneReferral = Get-ScopedReply -Authority @(Get-NsRr 'example.com' 'ns.example.com') -Additional @(Get-ARr 'ns.example.com' $script:zone)
			$script:net["$($script:root)|www.example.com|*"] = $script:comReferral
			$script:net["$($script:com)|www.example.com|*"] = $script:zoneReferral
		}

		Context 'referrals' {

			It 'follows a chain of downward referrals' {
				$script:net["$($script:zone)|www.example.com|1"] = Get-ScopedReply -Answers @(Get-ARr 'www.example.com' '203.0.113.7')
				$r = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw
				$r.Status | Should -Be 'Final'
				$r.Response.Answers[0].RDataObject.Address | Should -Be '203.0.113.7'
			}

			It 'ignores a referral <Name>' -ForEach @(
				@{ Name = 'to a sibling zone'; Owner = 'other.com' }
				@{ Name = 'back up to the parent'; Owner = 'com' }
				@{ Name = 'to the root'; Owner = '' }
				@{ Name = 'for the same zone'; Owner = 'example.com' }
				@{ Name = 'below the queried name'; Owner = 'deeper.www.example.com' }
			) {
				$script:net["$($script:zone)|www.example.com|1"] = Get-ScopedReply -Authority @(Get-NsRr $Owner 'ns.evil.test') -Additional @(Get-ARr 'ns.evil.test' '198.51.100.66') -Flags 0x8000
				$script:net['198.51.100.66|www.example.com|1'] = Get-ScopedReply -Answers @(Get-ARr 'www.example.com' '198.51.100.99')
				$r = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw
				$r.Status | Should -Be 'BailOut'
				@($script:asked | Where-Object { $_ -like '198.51.100.66|*' }).Count | Should -Be 0
			}

			It 'treats an SOA with the zone''s own NS records as a negative answer, not a referral' {
				$script:net["$($script:zone)|www.example.com|1"] = Get-ScopedReply -Authority @((Get-SoaRr 'example.com'), (Get-NsRr 'example.com' 'ns.example.com'))
				$r = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw
				$r.Status | Should -Be 'Final'
				$r.Negative | Should -Be 'NODATA'
			}
		}

		Context 'answers' {

			It 'does not take a record of the requested type owned by another name' {
				$script:net["$($script:zone)|www.example.com|1"] = Get-ScopedReply -Answers @(Get-ARr 'victim.test' '198.51.100.66')
				$r = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw
				$r.Status | Should -Be 'BailOut'
			}

			It 'drops unrelated records and records of another class that ride along with a real answer' {
				$script:net["$($script:zone)|www.example.com|1"] = Get-ScopedReply -Answers @(
					(Get-ARr 'www.example.com' '203.0.113.7'), (Get-ARr 'victim.test' '198.51.100.66'), (Get-ARr 'www.example.com' '198.51.100.67' 3))
				$r = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw
				@($r.Response.Answers).Count | Should -Be 1
				$r.Response.Answers[0].RDataObject.Address | Should -Be '203.0.113.7'
			}

			It 'keeps an in-zone CNAME chain answered by the zone server' {
				$script:net["$($script:zone)|www.example.com|1"] = Get-ScopedReply -Answers @(
					(Get-CnameRr 'www.example.com' 'host.example.com'), (Get-ARr 'host.example.com' '203.0.113.8'))
				$r = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw
				$r.Status | Should -Be 'Final'
				@($r.Response.Answers).Count | Should -Be 2
				@($script:asked | Where-Object { $_ -like '*|host.example.com|*' }).Count | Should -Be 0
			}

			It 'resolves an out-of-zone CNAME target itself instead of believing the answering server' {
				$script:net["$($script:zone)|www.example.com|1"] = Get-ScopedReply -Answers @(
					(Get-CnameRr 'www.example.com' 'cdn.test'), (Get-ARr 'cdn.test' '198.51.100.66'))
				$script:net["$($script:root)|cdn.test|*"] = Get-ScopedReply -Answers @(Get-ARr 'cdn.test' '203.0.113.9')
				$r = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw
				$r.Status | Should -Be 'Final'
				@($r.Response.Answers | Where-Object { $_.Type -eq 1 } | ForEach-Object { $_.RDataObject.Address }) | Should -Be @('203.0.113.9')
				@($r.Response.Answers | Where-Object { $_.Type -eq 5 }).Count | Should -Be 1
			}
		}

		Context 'glue' {

			It 'resolves a nameserver outside the parent of the referring zone rather than using its glue' {
				# The example.com servers delegate sub.example.com to a name under another top-level domain.
				$sub = '192.0.2.4'
				$script:net["$($script:zone)|www.sub.example.com|*"] = Get-ScopedReply -Authority @(Get-NsRr 'sub.example.com' 'ns.hoster.test') -Additional @(Get-ARr 'ns.hoster.test' '198.51.100.66') -Flags 0x8000
				$script:net["$($script:root)|www.sub.example.com|*"] = $script:comReferral
				$script:net["$($script:com)|www.sub.example.com|*"] = $script:zoneReferral
				$script:net["$($script:root)|ns.hoster.test|1"] = Get-ScopedReply -Answers @(Get-ARr 'ns.hoster.test' $sub)
				$script:net["$($script:root)|ns.hoster.test|28"] = Get-ScopedReply -Authority @(Get-SoaRr 'hoster.test')
				$script:net["$sub|www.sub.example.com|1"] = Get-ScopedReply -Answers @(Get-ARr 'www.sub.example.com' '203.0.113.7')
				$r = Resolve-DnsIterative -Name 'www.sub.example.com' -Type A -RootServers $script:root -Raw
				$r.Status | Should -Be 'Final'
				@($script:asked | Where-Object { $_ -like '198.51.100.66|*' }).Count | Should -Be 0
			}

			It 'uses sibling glue directly (a .net nameserver in a .com referral)' {
				$script:net["$($script:com)|www.example.com|*"] = Get-ScopedReply -Authority @(Get-NsRr 'example.com' 'ns.hoster.net') -Additional @(Get-ARr 'ns.hoster.net' $script:zone) -Flags 0x8000
				$script:net["$($script:zone)|www.example.com|1"] = Get-ScopedReply -Answers @(Get-ARr 'www.example.com' '203.0.113.7')
				$r = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw
				$r.Status | Should -Be 'Final'
				@($script:asked | Where-Object { $_ -like '*|ns.hoster.net|*' }).Count | Should -Be 0
			}

			It 'stops resolving nameserver names once two have given an address' {
				$names = 1..13 | ForEach-Object { 'ns{0:d2}.hoster.test' -f $_ }
				$script:net["$($script:zone)|www.sub.example.com|*"] = Get-ScopedReply -Authority @($names | ForEach-Object { Get-NsRr 'sub.example.com' $_ }) -Flags 0x8000
				$script:net["$($script:root)|www.sub.example.com|*"] = $script:comReferral
				$script:net["$($script:com)|www.sub.example.com|*"] = $script:zoneReferral
				foreach ($n in $names) { $script:net["$($script:root)|$n|*"] = Get-ScopedReply -Answers @(Get-ARr $n '192.0.2.4') }
				$script:net['192.0.2.4|www.sub.example.com|1'] = Get-ScopedReply -Answers @(Get-ARr 'www.sub.example.com' '203.0.113.7')
				(Resolve-DnsIterative -Name 'www.sub.example.com' -Type A -RootServers $script:root -Raw).Status | Should -Be 'Final'
				@($script:asked | Where-Object { $_ -like '*.hoster.test|*' } | ForEach-Object { $_.Split('|')[1] } | Sort-Object -Unique).Count | Should -Be 2
			}

			It 'tries at most six nameserver names that give no address' {
				$names = 1..13 | ForEach-Object { 'ns{0:d2}.hoster.test' -f $_ }
				$script:net["$($script:com)|www.example.com|*"] = Get-ScopedReply -Authority @($names | ForEach-Object { Get-NsRr 'example.com' $_ }) -Flags 0x8000
				(Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw).Status | Should -Be 'BailOut'
				@($script:asked | Where-Object { $_ -like '*.hoster.test|*' } | ForEach-Object { $_.Split('|')[1] } | Sort-Object -Unique).Count | Should -Be 6
			}

			It 'keeps nameserver lookups within one budget however the delegations nest' {
				# Every nameserver name is delegated to two more unresolvable names, without end.
				Mock Invoke-DnsUdpQuery {
					$q = [DnsPacket]::Parse($query).Questions[0]
					$script:asked.Add(('{0}|{1}|{2}' -f $server, $q.Name, $q.Type))
					$reply = Get-ScopedReply -Authority @((Get-NsRr $q.Name ('a.x{0}.test' -f $script:asked.Count)), (Get-NsRr $q.Name ('b.y{0}.test' -f $script:asked.Count))) -Flags 0x8000
					, [byte[]](ConvertTo-ReplyByte -QName $q.Name -QType $q.Type -Reply $reply)
				}
				$null = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw
				$script:asked.Count | Should -BeLessOrEqual 110
			}

			It 'still uses out-of-zone glue when the nameserver cannot be resolved at all' {
				$script:net["$($script:com)|www.example.com|*"] = Get-ScopedReply -Authority @(Get-NsRr 'example.com' 'ns.hoster.test') -Additional @(Get-ARr 'ns.hoster.test' $script:zone) -Flags 0x8000
				$script:net["$($script:zone)|www.example.com|1"] = Get-ScopedReply -Answers @(Get-ARr 'www.example.com' '203.0.113.7')
				$r = Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw
				$r.Status | Should -Be 'Final'
				$r.Response.Answers[0].RDataObject.Address | Should -Be '203.0.113.7'
			}
		}

		Context 'fallback when the chosen nameservers do not serve the zone' {

			BeforeEach {
				# Names are tried in the order given.
				$script:order = 0
				Mock Get-Random { $script:order++; $script:order }
				$script:names = 1..13 | ForEach-Object { 'ns{0:d2}.hoster.test' -f $_ }
				function Get-Delegation {
					param([int]$Count, [int]$Good, [string]$Name)
					$script:net["$($script:zone)|$Name|*"] = Get-ScopedReply -Authority @($script:names[0..($Count - 1)] | ForEach-Object { Get-NsRr 'sub.example.com' $_ }) -Flags 0x8000
					$script:net["$($script:root)|$Name|*"] = $script:comReferral
					$script:net["$($script:com)|$Name|*"] = $script:zoneReferral
					for ($i = 0; $i -lt $Count; $i++) {
						$address = '192.0.2.{0}' -f (101 + $i)
						$script:net["$($script:root)|$($script:names[$i])|*"] = Get-ScopedReply -Answers @(Get-ARr $script:names[$i] $address)
						if ($i -ge $Good) { $script:net["$address|$Name|*"] = Get-ScopedReply -Answers @(Get-ARr $Name '203.0.113.7') }
					}
					# The first server refuses; the other lame ones do not reply.
					$script:net["192.0.2.101|$Name|*"] = Get-ScopedReply -Flags 0x8005
				}
			}

			It 'tries further nameserver names when the first two are lame' {
				Get-Delegation -Count 4 -Good 2 -Name 'www.sub.example.com'
				$r = Resolve-DnsIterative -Name 'www.sub.example.com' -Type A -RootServers $script:root -Raw
				$r.Status | Should -Be 'Final'
				$r.Response.Answers[0].RDataObject.Address | Should -Be '203.0.113.7'
			}

			It 'gives up after six names, all lame' {
				Get-Delegation -Count 13 -Good 13 -Name 'www.sub.example.com'
				(Resolve-DnsIterative -Name 'www.sub.example.com' -Type A -RootServers $script:root -Raw).Status | Should -Be 'BailOut'
				@($script:asked | Where-Object { $_ -like '*.hoster.test|*' } | ForEach-Object { $_.Split('|')[1] } | Sort-Object -Unique).Count | Should -Be 6
			}

			It 'resolves another nameserver name when the only glue server is lame' {
				$script:net["$($script:com)|www.example.com|*"] = Get-ScopedReply -Authority @((Get-NsRr 'example.com' 'ns.hoster.net'), (Get-NsRr 'example.com' 'ns.hoster.test')) -Additional @(Get-ARr 'ns.hoster.net' '198.51.100.1') -Flags 0x8000
				$script:net["$($script:root)|ns.hoster.net|*"] = Get-ScopedReply -Answers @(Get-ARr 'ns.hoster.net' '198.51.100.1')
				$script:net["$($script:root)|ns.hoster.test|*"] = Get-ScopedReply -Answers @(Get-ARr 'ns.hoster.test' $script:zone)
				$script:net["$($script:zone)|www.example.com|1"] = Get-ScopedReply -Answers @(Get-ARr 'www.example.com' '203.0.113.7')
				(Resolve-DnsIterative -Name 'www.example.com' -Type A -RootServers $script:root -Raw).Status | Should -Be 'Final'
			}

			It 'does the same while resolving a nameserver''s own address' {
				Get-Delegation -Count 4 -Good 2 -Name 'host.sub.example.com'
				@(Resolve-NameserverAddress -nsName 'host.sub.example.com' -BootstrapServers $script:root) | Should -Be @('203.0.113.7')
			}
		}

		Context 'Resolve-NameserverAddress' {

			It 'asks the delegated server for the address instead of returning that server''s own address' {
				$script:net["$($script:root)|ns1.hoster.com|*"] = Get-ScopedReply -Authority @(Get-NsRr 'hoster.com' 'dns.provider.test') -Flags 0x8000
				$script:net["$($script:root)|dns.provider.test|1"] = Get-ScopedReply -Answers @(Get-ARr 'dns.provider.test' $script:zone)
				$script:net["$($script:root)|dns.provider.test|28"] = Get-ScopedReply -Authority @(Get-SoaRr 'provider.test')
				$script:net["$($script:zone)|ns1.hoster.com|1"] = Get-ScopedReply -Answers @(Get-ARr 'ns1.hoster.com' '203.0.113.53')
				$script:net["$($script:zone)|ns1.hoster.com|28"] = Get-ScopedReply -Authority @(Get-SoaRr 'hoster.com')
				@(Resolve-NameserverAddress -nsName 'ns1.hoster.com' -BootstrapServers $script:root) | Should -Be @('203.0.113.53')
			}

			It 'ignores a referral that does not lead towards the nameserver name' {
				$script:net["$($script:root)|ns.example.com|*"] = Get-ScopedReply -Authority @(Get-NsRr 'other.test' 'ns.evil.test') -Additional @(Get-ARr 'ns.evil.test' '198.51.100.66') -Flags 0x8000
				$script:net['198.51.100.66|ns.example.com|1'] = Get-ScopedReply -Answers @(Get-ARr 'ns.example.com' '198.51.100.99')
				$script:net['198.51.100.66|ns.example.com|28'] = Get-ScopedReply
				Resolve-NameserverAddress -nsName 'ns.example.com' -BootstrapServers $script:root | Should -BeNullOrEmpty
				@($script:asked | Where-Object { $_ -like '198.51.100.66|*' }).Count | Should -Be 0
			}

			It 'resolves an out-of-zone CNAME target of a nameserver name itself' {
				$script:net["$($script:root)|ns.example.com|*"] = Get-ScopedReply -Authority @(Get-NsRr 'com' 'a.gtld.com') -Additional @(Get-ARr 'a.gtld.com' $script:com) -Flags 0x8000
				$script:net["$($script:com)|ns.example.com|*"] = Get-ScopedReply -Answers @((Get-CnameRr 'ns.example.com' 'real.test'), (Get-ARr 'real.test' '198.51.100.66'))
				$script:net["$($script:root)|real.test|1"] = Get-ScopedReply -Answers @(Get-ARr 'real.test' '203.0.113.53')
				$script:net["$($script:root)|real.test|28"] = Get-ScopedReply -Authority @(Get-SoaRr 'test')
				@(Resolve-NameserverAddress -nsName 'ns.example.com' -BootstrapServers $script:root) | Should -Be @('203.0.113.53')
			}
		}
	}
}
