# Tests/43-RootHintsOnDemand.Tests.ps1
# Root server addresses are loaded only for calls that use them: iterative resolution and -ValidateDnssec. A DoH / DoT
# query without validation, and a rejected call, must not load them. No network: the loader and the transport are mocked.

using module dnstools

InModuleScope DnsTools {

	Describe 'Root hints are loaded only when the call needs them' {

		BeforeEach {
			Mock Write-MyCatchAudit { }
			Mock Get-DnsRootServerAddress { return [string[]]@('192.0.2.1') }
			# The DoT / DoH path stops here, before any socket is opened.
			Mock ConvertFrom-DnsWireBuffer { throw 'stopped by the test' }
			Mock Invoke-DnsUdpQuery { throw 'stopped by the test' }
		}

		It 'does not load them for a <Name> query without validation' -ForEach @(
			@{ Name = 'DoH'; Params = @{ DoH = 'https://doh.example/dns-query'; Type = 'A' } }
			@{ Name = 'DoT'; Params = @{ DoT = 'dot.example'; Type = 'A' } }
			@{ Name = 'DoH dual-stack'; Params = @{ DoH = 'https://doh.example/dns-query'; DualStack = $true } }
		) {
			$null = Resolve-DnsIterative -Name 'example.com' @Params
			Should -Invoke Get-DnsRootServerAddress -Times 0 -Exactly
		}

		It 'does not load them for a rejected call: <Name>' -ForEach @(
			@{ Name = 'no -Type'; Params = @{ Name = 'example.com' } }
			@{ Name = 'bad name'; Params = @{ Name = 'bad..name'; Type = 'A' } }
			@{ Name = 'DoT and DoH together'; Params = @{ Name = 'example.com'; Type = 'A'; DoT = 'a.example'; DoH = 'https://b.example/dns-query' } }
			@{ Name = 'bad -DoH'; Params = @{ Name = 'example.com'; Type = 'A'; DoH = 'http://b.example/' } }
			@{ Name = 'bad -DoT'; Params = @{ Name = 'example.com'; Type = 'A'; DoT = 'a b' } }
			@{ Name = 'bad -IPAddr'; Params = @{ IPAddr = 'nope' } }
		) {
			(Resolve-DnsIterative @Params).Status | Should -Be 'InvalidArgument'
			Should -Invoke Get-DnsRootServerAddress -Times 0 -Exactly
		}

		It 'loads them for iterative resolution' {
			$null = Resolve-DnsIterative -Name 'example.com' -Type A
			Should -Invoke Get-DnsRootServerAddress -Times 1 -Exactly
			Should -Invoke Invoke-DnsUdpQuery -Times 1 -Exactly -ParameterFilter { $server -eq '192.0.2.1' }
		}

		It 'loads them when an empty set is passed explicitly' {
			$null = Resolve-DnsIterative -Name 'example.com' -Type A -RootServers @()
			Should -Invoke Invoke-DnsUdpQuery -Times 1 -Exactly -ParameterFilter { $server -eq '192.0.2.1' }
		}

		It 'loads them for iterative dual-stack resolution, for both record types' {
			$null = Resolve-DnsIterative -Name 'example.com' -DualStack
			Should -Invoke Invoke-DnsUdpQuery -Times 2 -Exactly -ParameterFilter { $server -eq '192.0.2.1' }
		}

		It 'keeps a caller-supplied set' {
			$null = Resolve-DnsIterative -Name 'example.com' -Type A -RootServers '192.0.2.99'
			Should -Invoke Get-DnsRootServerAddress -Times 0 -Exactly
			Should -Invoke Invoke-DnsUdpQuery -Times 1 -Exactly -ParameterFilter { $server -eq '192.0.2.99' }
		}

		It 'loads them for -ValidateDnssec over DoH and hands them to the validator' {
			Mock ConvertFrom-DnsWireBuffer { [DnsPacket]::new() }
			Mock New-DnsQueryPacket { [byte[]]@(0) }
			# The DoH client is a stub that fails at the send, so nothing leaves the machine.
			$stub = [pscustomobject]@{}
			$stub | Add-Member -MemberType ScriptMethod -Name SendAsync -Value { throw 'stopped by the test' }
			$savedClient = [DnsDohClient]::SharedClient
			$savedCheck = [DnsDohClient]::SharedCheck
			[DnsDohClient]::SharedClient = $stub
			[DnsDohClient]::SharedCheck = $null
			try {
				$null = Resolve-DnsIterative -Name 'example.com' -Type A -DoH 'https://doh.example/dns-query' -ValidateDnssec
				Should -Invoke Get-DnsRootServerAddress -Times 1 -Exactly
			}
			finally
			{
				[DnsDohClient]::SharedClient = $savedClient
				[DnsDohClient]::SharedCheck = $savedCheck
			}
		}

		It 'Resolve-Dnssec does not load them for an invalid -type or name' {
			(Resolve-Dnssec -name 'example.com' -type 'NOSUCHTYPE').Valid | Should -BeFalse
			(Resolve-Dnssec -name 'bad..name').Valid | Should -BeFalse
			(Resolve-DnssecChain -name 'bad..name').Valid | Should -BeFalse
			Should -Invoke Get-DnsRootServerAddress -Times 0 -Exactly
		}

		It 'Test-DnssecValidation does not load them for an invalid -Type' {
			(Test-DnssecValidation -Name 'example.com' -Type 'NOSUCHTYPE' 6>$null).Passed | Should -BeFalse
			Should -Invoke Get-DnsRootServerAddress -Times 0 -Exactly
		}
	}
}
