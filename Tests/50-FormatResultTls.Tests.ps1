# Tests/50-FormatResultTls.Tests.ps1
# A successful DoT / DoH result keeps its Tls details when formatted (a local variable once shadowed the -Result parameter).

using module dnstools

InModuleScope DnsTools {

	Describe "Format-DnsIterativeResult Tls" {

		BeforeAll {
			$script:tls = [pscustomobject]@{ Subject = 'CN=dns.example'; Issuer = 'CN=Example CA'; NotAfter = [datetime]'2030-01-01'; Protocol = 'Tls13'; RevocationStatus = 'Good'; RevocationNote = '' }
			$script:response = [pscustomobject]@{
				Header     = [pscustomobject]@{ Flags = 0x8180 }
				Answers    = @()
				Authority  = @()
				Additional = @()
			}
		}

		It "carries Tls on a successful result" {
			$raw = [pscustomobject]@{ Status = 'Final'; Response = $script:response; Reason = 'Answer from 192.0.2.1:853'; Tls = $script:tls }
			$out = Format-DnsIterativeResult -Result $raw -QueryName 'example.com' -QueryType 'A(1)'
			$out.Status | Should -Be 'Success'
			$out.PSObject.Properties['Tls'] | Should -Not -BeNullOrEmpty
			$out.Tls.Subject | Should -Be 'CN=dns.example'
			$out.Tls.RevocationStatus | Should -Be 'Good'
		}

		It "has no Tls property when the transport reported none" {
			$raw = [pscustomobject]@{ Status = 'Final'; Response = $script:response; Reason = 'Answer found from 192.0.2.1' }
			$out = Format-DnsIterativeResult -Result $raw -QueryName 'example.com' -QueryType 'A(1)'
			$out.PSObject.Properties['Tls'] | Should -BeNullOrEmpty
		}

		It "carries Tls on a failed result" {
			$raw = [pscustomobject]@{ Status = 'BailOut'; Reason = 'Transport error: x'; Tls = $script:tls }
			$out = Format-DnsIterativeResult -Result $raw -QueryName 'example.com' -QueryType 'A(1)'
			$out.Status | Should -Be 'BailOut'
			$out.Tls.Issuer | Should -Be 'CN=Example CA'
		}
	}
}
