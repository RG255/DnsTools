# Tests/51-DohCertificateCallback.Tests.ps1
# The DoH certificate callback must really be attached to the HTTP handler (binding by method name failed on both editions,
# so revocation was silently not checked). No network.

using module dnstools

InModuleScope DnsTools {

	Describe "New-DnsTlsCertificateCheck -HttpHandler" {

		BeforeAll {
			Add-Type -AssemblyName System.Net.Http
			$rsa = [System.Security.Cryptography.RSA]::Create(2048)
			$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=doh.example', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			$script:cert = $req.CreateSelfSigned([datetimeoffset]::UtcNow.AddDays(-1), [datetimeoffset]::UtcNow.AddDays(30))
		}

		It "attaches a non-null callback to a real HttpClientHandler" {
			$handler = New-Object -TypeName System.Net.Http.HttpClientHandler
			$check = New-DnsTlsCertificateCheck -HttpHandler $handler
			$check | Should -Not -BeNullOrEmpty
			$handler.ServerCertificateCustomValidationCallback | Should -Not -BeNullOrEmpty
		}

		It "returns the helper's verdict when the callback is invoked, and records the certificate" {
			$handler = New-Object -TypeName System.Net.Http.HttpClientHandler
			$check = New-DnsTlsCertificateCheck -HttpHandler $handler
			$request = New-Object -TypeName System.Net.Http.HttpRequestMessage -ArgumentList ([System.Net.Http.HttpMethod]::Get), 'https://doh.example/dns-query'
			$verdict = $handler.ServerCertificateCustomValidationCallback.Invoke($request, $script:cert, $null, [System.Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch)
			$verdict | Should -BeFalse
			$check.Last.RevocationStatus | Should -Be 'Rejected'
			$check.Last.Subject | Should -Be 'CN=doh.example'
			$check.GetInfo('doh.example').RevocationStatus | Should -Be 'Rejected'
		}

		It "throws when the handler has no such property (the caller records the catch-audit entry)" {
			{ New-DnsTlsCertificateCheck -HttpHandler ([pscustomobject]@{}) } | Should -Throw
		}
	}
}
