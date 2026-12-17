using module dnstools

# The module runs under strict mode. Windows PowerShell 5.1 throws when `.Count` is read on a single object (not an array) or
# on an empty pipeline result, so a resolver that read `.Count` on a one-record or empty result treated a good server as failed. Every case
# here feeds a single-object or empty result through a mocked transport (no network) and requires that the catch path is
# never reached (Write-MyCatchAudit is not called) and that the result is the correct one.

InModuleScope DnsTools {

	Describe 'Scalar and empty results do not trip strict-mode Count reads' {

		BeforeAll {
			$script:SavedProgramData = $env:ProgramData
			$env:ProgramData = Join-Path -Path $TestDrive -ChildPath 'ProgramData'
			$null = New-Item -ItemType Directory -Path $env:ProgramData -Force
		}
		AfterAll { $env:ProgramData = $script:SavedProgramData }

		BeforeEach {
			Mock Write-MyCatchAudit { } -ModuleName DnsTools

			# The transport returns one marker byte per kind of reply; the parser mock turns the marker into a packet-shaped object.
			Mock Invoke-DnsUdpQuery {
				$text = [System.Text.Encoding]::ASCII.GetString($Query)
				if ($Server -eq '192.0.2.9') { return [byte[]](5) }
				if ($Server -eq '192.0.2.7') { return [byte[]](6) }
				if ($text -match 'nsname') { return [byte[]](2) }
				if ($text -match 'scalaranswer') { return [byte[]](3) }
				if ($text -match 'nullauthority') { return [byte[]](4) }
				return [byte[]](1)
			} -ModuleName DnsTools

			Mock ConvertFrom-DnsPacket {
				$answerRecord = [pscustomobject]@{ Type = 1; Name = 'nsname.example.'; RDataObject = [pscustomobject]@{ Address = '192.0.2.7' } }
				$nsRecord = [pscustomobject]@{ Type = 2; Name = 'example.'; RDataObject = [pscustomobject]@{ NsName = 'nsname.example.' } }
				$wwwRecord = [pscustomobject]@{ Type = 1; Name = 'www.example.'; RDataObject = [pscustomobject]@{ Address = '192.0.2.6' } }
				$scalarRecord = [pscustomobject]@{ Type = 1; Name = 'scalaranswer.example.'; RDataObject = [pscustomobject]@{ Address = '192.0.2.7' } }
				$targetRecord = [pscustomobject]@{ Type = 1; Name = 'target.example.'; RDataObject = [pscustomobject]@{ Address = '192.0.2.8' } }
				$header = [pscustomobject]@{ Flags = 0x8000 }
				$question = @([pscustomobject]@{ Name = 'x' })
				switch ($Packet[0])
				{
					1 { return [pscustomobject]@{ Header = $header; Questions = $question; Answers = @(); Authority = $nsRecord; Additional = @() } }
					2 { return [pscustomobject]@{ Header = $header; Questions = $question; Answers = $answerRecord; Authority = @(); Additional = @() } }
					3 { return [pscustomobject]@{ Header = $header; Questions = $question; Answers = $scalarRecord; Authority = @(); Additional = @() } }
					5 { return [pscustomobject]@{ Header = $header; Questions = $question; Answers = $wwwRecord; Authority = @(); Additional = @() } }
					6 { return [pscustomobject]@{ Header = $header; Questions = $question; Answers = $targetRecord; Authority = @(); Additional = @() } }
					4 { return [pscustomobject]@{ Header = $header; Questions = $question; Answers = @(); Authority = @(); Additional = @() } }
				}
			} -ModuleName DnsTools
		}

		Context 'Resolve-DnsIterative' {

			It 'follows a referral that carries ONE NS record and ONE resolved address' {
				Mock Resolve-NameserverAddress { return '192.0.2.9' } -ModuleName DnsTools

				$result = Resolve-DnsIterative -Name 'www.example' -Type 1 -RootServers @('192.0.2.1') -Raw

				$result.Status | Should -Be 'Final'
				$result.Reason | Should -Match '192\.0\.2\.9'
				Should -Invoke Write-MyCatchAudit -ModuleName DnsTools -Times 0 -Exactly
			}

			It 'accepts an answer section that holds a single record object' {
				$result = Resolve-DnsIterative -Name 'scalaranswer.example' -Type 1 -RootServers @('192.0.2.1') -Raw

				$result.Status | Should -Be 'Final'
				$result.Reason | Should -Match '192\.0\.2\.1'
				Should -Invoke Write-MyCatchAudit -ModuleName DnsTools -Times 0 -Exactly
			}

			It 'treats a reply with no answers and no authority (empty) as a non-referral without failing the server' {
				$result = Resolve-DnsIterative -Name 'nullauthority.example' -Type 1 -RootServers @('192.0.2.1') -Raw

				$result.Status | Should -Be 'BailOut'
				$result.Reason | Should -Match 'cycle'
				$result.Reason | Should -Not -Match 'cannot be found'
				Should -Invoke Write-MyCatchAudit -ModuleName DnsTools -Times 0 -Exactly
			}
		}

		Context 'Resolve-NameserverAddress' {

			It 'resolves through a referral that carries ONE NS record' {
				$addresses = Resolve-NameserverAddress -nsName 'target.example' -BootstrapServers @('192.0.2.1')

				# The address of the target itself, asked of the delegated server - not the delegated server's address.
				@($addresses) | Should -Be @('192.0.2.8')
				Should -Invoke Write-MyCatchAudit -ModuleName DnsTools -Times 0 -Exactly
			}

			It 'returns nothing, without failing the server, when the reply has no authority section (empty)' {
				$addresses = Resolve-NameserverAddress -nsName 'nullauthority.example' -BootstrapServers @('192.0.2.1')

				$addresses | Should -BeNullOrEmpty
				Should -Invoke Write-MyCatchAudit -ModuleName DnsTools -Times 0 -Exactly
			}
		}

		Context 'Format-DnsIterativeResult' {

			It 'formats a response whose sections are a single object or empty' {
				Mock Format-DnsRecord { return 'formatted' } -ModuleName DnsTools
				$record = [pscustomobject]@{ Type = 1; Name = 'a.example.'; RDataObject = [pscustomobject]@{ Address = '192.0.2.7' } }
				$raw = [pscustomobject]@{
					Status   = 'Final'
					Reason   = 'Answer found from 192.0.2.1'
					Response = [pscustomobject]@{ Header = [pscustomobject]@{ Flags = 0x8180 }; Answers = $record; Authority = @(); Additional = @() }
				}

				$formatted = Format-DnsIterativeResult -Result $raw -QueryName 'a.example' -QueryType 'A(1)'

				$formatted.AnswerCount | Should -Be 1
				$formatted.AuthorityCount | Should -Be 0
				$formatted.AdditionalCount | Should -Be 0
			}
		}
	}
}
