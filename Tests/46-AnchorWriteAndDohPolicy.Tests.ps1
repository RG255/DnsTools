# Tests/46-AnchorWriteAndDohPolicy.Tests.ps1
# A failed trust-anchor update leaves the old file as it was; DoH queries with different certificate policies do not share
# a client or a result. Offline: the download, the write and the HTTP client are stubbed.

using module dnstools

InModuleScope DnsTools {

	Describe 'Update-DnssecTrustAnchorFile replaces the file only with a complete one' {

		BeforeAll {
			$script:xml = '<?xml version="1.0"?><TrustAnchor id="x" source="y"><Zone>.</Zone><KeyDigest id="k" validFrom="2010-07-15T00:00:00+00:00"><KeyTag>1</KeyTag><Algorithm>8</Algorithm><DigestType>2</DigestType><Digest>AABBCC</Digest></KeyDigest></TrustAnchor>'
			$script:old = '[{"Zone":".","KeyTag":20326,"Algorithm":8,"DigestType":2,"DigestHex":"00"}]'
		}

		BeforeEach {
			Mock Invoke-WebRequest { [pscustomobject]@{ RawContentStream = [System.IO.MemoryStream]::new([System.Text.Encoding]::UTF8.GetBytes($script:xml)) } }
			Mock Write-MyCatchAudit { }
			Mock Import-DnssecTrustAnchorFile { }
			$script:dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
			$null = New-Item -ItemType Directory -Path $script:dir
			$script:file = Join-Path $script:dir 'trust-anchors.json'
			[System.IO.File]::WriteAllText($script:file, $script:old)
		}

		It 'keeps the old file when the write stops part way' {
			Mock Set-Content {
				[System.IO.File]::WriteAllText(@($Path)[0], '[{"Zo')
				throw [System.IO.IOException]::new('There is not enough space on the disk.')
			}
			{ Update-DnssecTrustAnchorFile -OutputPath $script:file -Force -SkipSignatureCheck 6>$null } | Should -Throw '*NOT saved*'
			[System.IO.File]::ReadAllText($script:file) | Should -Be $script:old
			@(Get-ChildItem -LiteralPath $script:dir).Count | Should -Be 1
			Should -Invoke Import-DnssecTrustAnchorFile -Times 0 -Exactly
		}

		It 'keeps the old file when what was written does not parse' {
			Mock Set-Content { [System.IO.File]::WriteAllText(@($Path)[0], '[{"Zo') }
			{ Update-DnssecTrustAnchorFile -OutputPath $script:file -Force -SkipSignatureCheck 6>$null } | Should -Throw '*NOT saved*'
			[System.IO.File]::ReadAllText($script:file) | Should -Be $script:old
			@(Get-ChildItem -LiteralPath $script:dir).Count | Should -Be 1
		}

		It 'replaces the file and leaves nothing else behind' {
			$null = Update-DnssecTrustAnchorFile -OutputPath $script:file -Force -SkipSignatureCheck 6>$null
			(Get-Content -Raw -LiteralPath $script:file | ConvertFrom-Json).DigestHex | Should -Be 'AABBCC'
			@(Get-ChildItem -LiteralPath $script:dir).Count | Should -Be 1
		}

		It 'creates the file when there is none' {
			Remove-Item -LiteralPath $script:file
			$null = Update-DnssecTrustAnchorFile -OutputPath $script:file -Force -SkipSignatureCheck 6>$null
			Test-Path -LiteralPath $script:file | Should -BeTrue
		}

		It 'writes nothing with -WhatIf' {
			$null = Update-DnssecTrustAnchorFile -OutputPath $script:file -Force -WhatIf -SkipSignatureCheck 6>$null
			[System.IO.File]::ReadAllText($script:file) | Should -Be $script:old
			@(Get-ChildItem -LiteralPath $script:dir).Count | Should -Be 1
		}
	}

	Describe 'DoH keeps a client for each certificate policy' {

		BeforeAll {
			$script:saved = @([DnsDohClient]::SharedClient, [DnsDohClient]::SharedCheck, [DnsDohClient]::StrictClient, [DnsDohClient]::StrictCheck)
			$script:query = [DnsPacket]::new()
			$script:query.Header = [DnsHeader]::new(1, 0x0100, 1, 0, 0, 0)
			$script:query.Questions.Add([DnsQuestion]::new('example.com', 1, 1))
		}

		AfterAll {
			[DnsDohClient]::SharedClient = $script:saved[0]
			[DnsDohClient]::SharedCheck = $script:saved[1]
			[DnsDohClient]::StrictClient = $script:saved[2]
			[DnsDohClient]::StrictCheck = $script:saved[3]
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
			$script:used = New-Object System.Collections.Generic.List[string]
			foreach ($name in 'lenient', 'strict')
			{
				$stub = [pscustomobject]@{ Name = $name }
				$stub | Add-Member -MemberType ScriptMethod -Name SendAsync -Value { $script:used.Add($this.Name); throw 'stopped by the test' }
				if ($name -eq 'lenient') { [DnsDohClient]::SharedClient = $stub }
				if ($name -eq 'strict') { [DnsDohClient]::StrictClient = $stub }
			}
			[DnsDohClient]::SharedCheck = New-DnsTlsCertificateCheck
			[DnsDohClient]::StrictCheck = New-DnsTlsCertificateCheck
			[DnsDohClient]::StrictCheck.FailOnUnknownRevocation = $true
		}

		It 'sends each query through the client of its own policy and leaves the policies alone' {
			foreach ($strict in $false, $true, $false)
			{
				$client = [DnsDohClient]::new('https://doh.example/dns-query')
				$client.RequireRevocationStatus = $strict
				{ $client.Query($script:query) } | Should -Throw '*stopped by the test*'
			}
			($script:used -join ',') | Should -Be 'lenient,strict,lenient'
			[DnsDohClient]::SharedCheck.FailOnUnknownRevocation | Should -BeFalse
			[DnsDohClient]::StrictCheck.FailOnUnknownRevocation | Should -BeTrue
		}

		It 'does not report an earlier query''s certificate rejection as the reason for a later failure' {
			$key = [System.Security.Cryptography.RSA]::Create(2048)
			$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=doh.example', $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			$cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
			$message = [pscustomobject]@{ }
			$null = [DnsDohClient]::SharedCheck.ValidateHttp($message, $cert, [System.Security.Cryptography.X509Certificates.X509Chain]::new(), [System.Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch)
			$client = [DnsDohClient]::new('https://doh.example/dns-query')
			$caught = $null
			try { $null = $client.Query($script:query) }
			catch { $caught = $_.Exception.Message }
			$caught | Should -Match 'stopped by the test'
			$caught | Should -Not -Match 'not accepted'
			$client.TlsInfo | Should -BeNullOrEmpty
		}
	}
}
