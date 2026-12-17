using module dnstools
Describe "Glue Handling" {

	BeforeAll {
		# Resolver catch paths write to the catch audit under ProgramData: keep this suite out of the real folder.
		$script:SavedProgramData = $env:ProgramData
		$env:ProgramData = Join-Path -Path $TestDrive -ChildPath 'ProgramData'
		$null = New-Item -ItemType Directory -Path $env:ProgramData -Force
	}
	AfterAll { $env:ProgramData = $script:SavedProgramData }

	It "Prefers glue over NS recursion" {
		$referral = [System.IO.File]::ReadAllBytes("$PSScriptRoot/Fixtures/test06-tld-referral.bin")
		$answer = [System.IO.File]::ReadAllBytes("$PSScriptRoot/Fixtures/simple-a-record.bin")

		$script:call = 0
		Mock Invoke-DnsUdpQuery {
			switch ($script:call++) {
				0 { return $referral }
				default { return $answer }
			}
		} -ModuleName DnsTools

		$resp = Resolve-DnsIterative -Name "www.example.com" -Type 1 -RootServers @("192.0.2.1") -Raw
		$resp.Status | Should -Be "Final"
		$resp.Reason | Should -Match "Answer found"
	}
}
