# Tests/41-NameBelowAndAnchorSave.Tests.ps1
# Label-by-label "is this name inside that zone", and the trust-anchor update reporting a failed save.

using module dnstools

InModuleScope DnsTools {

	Describe "Test-DnsNameBelow" {

		It "'<Name>' below '<Ancestor>' is <Expected>" -ForEach @(
			@{ Name = 'www.example.com'; Ancestor = 'example.com'; Expected = $true }
			@{ Name = 'a.b.example.com.'; Ancestor = 'Example.COM'; Expected = $true }
			@{ Name = 'example.com'; Ancestor = '.'; Expected = $true }
			@{ Name = 'example.com'; Ancestor = 'example.com'; Expected = $false }
			@{ Name = 'com'; Ancestor = 'example.com'; Expected = $false }
			@{ Name = 'badexample.com'; Ancestor = 'example.com'; Expected = $false }
			@{ Name = 'x\.example.com'; Ancestor = 'example.com'; Expected = $false }
			@{ Name = 'y.x\.example.com'; Ancestor = 'x\.example.com'; Expected = $true }
			@{ Name = 'x\\.example.com'; Ancestor = 'example.com'; Expected = $true }
			@{ Name = ''; Ancestor = ''; Expected = $false }
		) {
			Test-DnsNameBelow -Name $Name -Ancestor $Ancestor | Should -Be $Expected
		}
	}

	Describe "Update-DnssecTrustAnchorFile when the file cannot be written" {

		It "throws 'NOT saved' instead of reporting the file as written" {
			$xml = '<?xml version="1.0"?><TrustAnchor id="x" source="y"><Zone>.</Zone><KeyDigest id="k" validFrom="2010-07-15T00:00:00+00:00"><KeyTag>1</KeyTag><Algorithm>8</Algorithm><DigestType>2</DigestType><Digest>AABBCC</Digest></KeyDigest></TrustAnchor>'
			Mock Invoke-WebRequest { [pscustomobject]@{ RawContentStream = [System.IO.MemoryStream]::new([System.Text.Encoding]::UTF8.GetBytes($xml)) } }
			Mock Set-Content { throw [System.UnauthorizedAccessException]::new('Access to the path is denied.') }
			Mock Write-MyCatchAudit { }
			Mock Import-DnssecTrustAnchorFile { }

			{ Update-DnssecTrustAnchorFile -OutputPath (Join-Path $TestDrive 'ta.json') -Force -SkipSignatureCheck 6>$null } | Should -Throw '*NOT saved*'
			Should -Invoke Import-DnssecTrustAnchorFile -Times 0 -Exactly
		}
	}
}
