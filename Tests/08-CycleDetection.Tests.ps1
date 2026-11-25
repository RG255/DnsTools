using module dnstools

Describe "Cycle Detection" {

	BeforeAll {
		# Resolver catch paths write to the catch audit under ProgramData: keep this suite out of the real folder.
		$script:SavedProgramData = $env:ProgramData
		$env:ProgramData = Join-Path -Path $TestDrive -ChildPath 'ProgramData'
		$null = New-Item -ItemType Directory -Path $env:ProgramData -Force
	}
	AfterAll { $env:ProgramData = $script:SavedProgramData }

	It "Detects server-set cycles" {
		$referral = [System.IO.File]::ReadAllBytes("$PSScriptRoot/Fixtures/referral-no-glue.bin")
		Mock Invoke-DnsUdpQuery { return $referral } -ModuleName DnsTools

		$resp = Resolve-DnsIterative -Name "loop.example" -Type 1 -RootServers @("192.0.2.1") -Raw
		$resp.Status | Should -Be "BailOut"
		$resp.Reason | Should -Match "cycle"
	}
}
