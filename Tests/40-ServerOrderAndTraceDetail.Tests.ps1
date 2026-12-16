#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
	.SYNOPSIS
	Servers of an address family the host cannot use are tried last, and trace bit 2 records what was asked and answered.
#>
BeforeAll {
	Import-Module -Name (Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath 'DnsTools.psd1') -Force -WarningAction SilentlyContinue
	$Script:Saved = @{}
	foreach ($Name in 'ProgramData', 'MyFunctionTraceEnabled', 'MyFunctionTraceSessionId', 'MyFunctionTraceFilter', 'MyFunctionTraceNoAclWarning') {
		$Script:Saved[$Name] = [Environment]::GetEnvironmentVariable($Name)
	}
	$env:ProgramData = Join-Path -Path $TestDrive -ChildPath 'pd'
	$null = New-Item -ItemType Directory -Path (Join-Path -Path $env:ProgramData -ChildPath 'FunctionTrace') -Force
	$env:MyFunctionTraceNoAclWarning = '1'
}

AfterAll {
	foreach ($Name in $Script:Saved.Keys) { [Environment]::SetEnvironmentVariable($Name, $Script:Saved[$Name]) }
}

Describe 'Get-DnsServerOrder' {
	It 'puts IPv4 first, keeping each group in order, when the host has no IPv6' {
		InModuleScope DnsTools {
			Mock Get-HostIpFamily { [pscustomobject]@{ IPv4 = $true; IPv6 = $false } }
			(Get-DnsServerOrder -Server '2001:db8::1', '192.0.2.1', '2001:db8::2', '192.0.2.2') -join ',' |
				Should -Be '192.0.2.1,192.0.2.2,2001:db8::1,2001:db8::2'
		}
	}

	It 'leaves the order alone when both families are usable' {
		InModuleScope DnsTools {
			Mock Get-HostIpFamily { [pscustomobject]@{ IPv4 = $true; IPv6 = $true } }
			(Get-DnsServerOrder -Server '2001:db8::1', '192.0.2.1') -join ',' | Should -Be '2001:db8::1,192.0.2.1'
		}
	}

	It 'returns one address, or none, unchanged' {
		InModuleScope DnsTools {
			@(Get-DnsServerOrder -Server '2001:db8::1') -join ',' | Should -Be '2001:db8::1'
			@(Get-DnsServerOrder -Server @()).Count | Should -Be 0
		}
	}

	It 'the resolver asks the usable family first and still falls back to the other' {
		InModuleScope DnsTools {
			Mock Get-HostIpFamily { [pscustomobject]@{ IPv4 = $true; IPv6 = $false } }
			$script:Asked = New-Object System.Collections.Generic.List[string]
			Mock Invoke-DnsUdpQuery { $script:Asked.Add($server); throw 'no answer' }
			$null = Resolve-DnsIterative -Name 'example.com' -Type A -RootServers '2001:db8::1', '192.0.2.1' -Raw
			$script:Asked[0] | Should -Be '192.0.2.1'
			$script:Asked | Should -Contain '2001:db8::1'
		}
	}
}

Describe 'trace detail (bit 2)' {
	It 'option <Option> records the failed query: <Expected>' -ForEach @(
		@{ Option = 1; Expected = $false }
		@{ Option = 2; Expected = $true }
	) {
		$null = Enable-MyFunctionTrace -Option $Option -NewSession
		InModuleScope DnsTools {
			Mock Invoke-DnsUdpQuery { throw 'no answer from test' }
			$null = Resolve-DnsIterative -Name 'example.com' -Type A -RootServers '192.0.2.1' -Raw
		}
		$Path = Join-Path -Path $env:ProgramData -ChildPath ('FunctionTrace\FunctionTrace-Session-{0}.log' -f $env:MyFunctionTraceSessionId)
		$null = Disable-MyFunctionTrace
		$Log = @(Get-Content -LiteralPath $Path)
		[bool]($Log -match 'Detail:\[Query:\[example\.com .*Server:\[192\.0\.2\.1\] Failed:\[.*no answer from test') | Should -Be $Expected
		[bool]($Log -match 'Detail:\[Result:\[example\.com .*Status:\[BailOut\]') | Should -Be $Expected
	}
}
