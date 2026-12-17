using module DnsTools

InModuleScope DnsTools {

	Describe 'Bootstrap Resolver' {

		BeforeAll {
			# Resolver catch paths write to the catch audit under ProgramData: keep this suite out of the real folder.
			$script:SavedProgramData = $env:ProgramData
			$env:ProgramData = Join-Path -Path $TestDrive -ChildPath 'ProgramData'
			$null = New-Item -ItemType Directory -Path $env:ProgramData -Force
		}
		AfterAll { $env:ProgramData = $script:SavedProgramData }

		It 'Resolves NS names using glue' {
			$bytes = [System.IO.File]::ReadAllBytes("$PSScriptRoot/Fixtures/referral-with-glue.bin")

			Mock Invoke-DnsUdpQuery {
				return [byte[]]$bytes
			} -ModuleName DnsTools

			$ips = Resolve-NameserverAddress -NsName 'ns1.example.net' -BootstrapServers @('192.0.2.1') -UseGlueOnly
			$ips | Should -Contain '192.0.2.53'
		}

		It 'Resolves NS names without glue by recursion' {
			# A glueless delegation of deep.example to a nameserver under example.net.
			$ns = [DnsNsRecord]::new('ns1.example.net')
			$p = [DnsPacket]::new()
			$p.Header = [DnsHeader]::new(1, 0x8000, 1, 0, 1, 0)
			$null = $p.Questions.Add([DnsQuestion]::new('ns1.deep.example', 1, 1))
			$null = $p.Authority.Add([DnsResourceRecord]::new('deep.example', 2, 1, 300, $ns.ToWire(), $ns))
			$bytes1 = [byte[]]$p.ToArray()
			$bytes2 = [System.IO.File]::ReadAllBytes("$PSScriptRoot/Fixtures/referral-with-glue.bin")

			# What the delegated server (the glue address for ns1.example.net) says about ns1.deep.example.
			$a = [DnsResourceRecord]::new('ns1.deep.example', 1, 1, 300, [byte[]](192, 0, 2, 54), [DnsARecord]@{ Address = '192.0.2.54' })
			$p = [DnsPacket]::new()
			$p.Header = [DnsHeader]::new(1, 0x8400, 1, 1, 0, 0)
			$null = $p.Questions.Add([DnsQuestion]::new('ns1.deep.example', 1, 1))
			$null = $p.Answers.Add($a)
			$bytes3 = [byte[]]$p.ToArray()

			Mock Invoke-DnsUdpQuery {
				if ($server -eq '192.0.2.53') { return [byte[]]$bytes3 }
				if ([System.Text.Encoding]::ASCII.GetString($query) -match 'deep') { return [byte[]]$bytes1 }
				return [byte[]]$bytes2
			} -ModuleName DnsTools

			$ips = Resolve-NameserverAddress -NsName 'ns1.deep.example' -BootstrapServers @('192.0.2.1') -UseGlueOnly
			$ips | Should -Contain '192.0.2.54'
		}
	}
}
