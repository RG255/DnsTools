# Tests/58-ReviewFindings317To324.Tests.ps1
# Offline tests for findings 317 to 324 of the second repo review: every lookup, download and record is mocked or made here.

using module dnstools

InModuleScope DnsTools {

	Describe 'Finding 317: a failed SOA lookup is not "not a zone"' {

		BeforeEach { Mock Write-MyCatchAudit { } }

		It 'Test-DnsZoneApex tells a failed lookup from a definite no' {
			$failed = $false
			Mock Resolve-DnsIterative { [pscustomobject]@{ Status = 'Error'; Reason = 'timeout'; Response = $null } }
			Test-DnsZoneApex -Name 'a.test' -RootServers '192.0.2.1' -LookupFailed ([ref]$failed) | Should -BeFalse
			$failed | Should -BeTrue
			$failed = $false
			Mock Resolve-DnsIterative { throw 'broken' }
			Test-DnsZoneApex -Name 'a.test' -RootServers '192.0.2.1' -LookupFailed ([ref]$failed) | Should -BeFalse
			$failed | Should -BeTrue
			$failed = $false
			Mock Resolve-DnsIterative { [pscustomobject]@{ Status = 'Final'; Reason = ''; Response = [pscustomobject]@{ Answers = @() } } }
			Test-DnsZoneApex -Name 'a.test' -RootServers '192.0.2.1' -LookupFailed ([ref]$failed) | Should -BeFalse
			$failed | Should -BeFalse
		}

		It 'the walk asks the parent when the lookup failed: <Status>' -TestCases @(@{ Status = 'Insecure' }, @{ Status = 'Indeterminate' }) {
			param($Status)
			$script:ZoneStatus = $Status
			Mock Test-DnsZoneApex { if ($Name -eq 'a.test') { $LookupFailed.Value = $true; return $false }; $Name -eq 'test' }
			Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = $(if ($Zone -eq 'a.test') { $script:ZoneStatus } else { 'Secure' }); Reason = 'stub'; Dnskeys = @(); DsRecords = @() } }
			$proof = Get-DnssecInsecureProof -Name 'www.a.test' -RootServers '192.0.2.1' -Cache @{}
			$proof.Status | Should -Be $Status
			$proof.Zone | Should -Be 'a.test'
			Should -Invoke Get-DnssecTrustedKey -ParameterFilter { $Zone -eq 'www.a.test' } -Times 0 -Exactly
		}

		It 'no zone further up is taken as the parent when the lookup for the nearer one failed' {
			Mock Test-DnsZoneApex { $LookupFailed.Value = $true; $false }
			Mock Resolve-DnsIterative { throw 'TEST GUARD: a lookup was made' }
			$trust = Get-DnssecChildTrust -Bare 'x.a.test' -CacheKey 'x.a.test' -RootServers '192.0.2.1' -Cache @{}
			$trust.Status | Should -Be 'Indeterminate'
			$trust.Reason | Should -Match 'SOA lookup failed'
			Should -Invoke Resolve-DnsIterative -Times 0 -Exactly
		}
	}

	Describe 'Findings 320 and 321: verdict of Test-DnssecValidation' {

		BeforeAll {
			function Get-FinalResponse { param([object[]]$Answers = @()) [pscustomobject]@{ Status = 'Final'; Response = [pscustomobject]@{ Answers = @($Answers); Authority = @() } } }
			function Get-DsObject { param([int]$Algorithm = 13, [int]$DigestType = 2) [DnsResourceRecord]::new('com.', 43, 1, 3600, [byte[]](1..8), [DnsDsRecord]::new([uint16]1, [byte]$Algorithm, [byte]$DigestType, [byte[]](1..32))) }
			function Get-KeyObject { [DnsResourceRecord]::new('com.', 48, 1, 3600, [byte[]](1..64), [DnsDnskeyRecord]::new(257, 3, 13, [byte[]](1..64))) }
			function Get-SigObject { [DnsResourceRecord]::new('com.', 46, 1, 3600, [byte[]]@(), [DnsRrsigRecord]::new([uint16]48, 13, [byte]1, 3600, 2000000000, 1000000000, [uint16]1, 'com.', [byte[]](1..64))) }
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
			Mock Write-Host { }
			Mock Initialize-DnssecTrustAnchorFile { }
			Mock Get-DnssecTrustAnchorStore { @([pscustomobject]@{ Zone = '.'; KeyTag = 1; Algorithm = 8; DigestType = 2 }) }
			Mock Test-DnsZoneApex { $true }
			$script:ChildTrust = 'Secure'
			Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = $(if ($Zone -eq '.') { 'Secure' } else { $script:ChildTrust }); Reason = 'stub'; Dnskeys = @(); DsRecords = @() } }
			Mock Test-DnssecRrsetSignature { [pscustomobject]@{ Valid = $true; Unsupported = $false; Reason = 'ok' } }
			Mock Resolve-Dnssec { [pscustomobject]@{ Valid = $false; Status = 'Insecure'; Reason = 'unsigned zone' } }
		}

		It 'DS records with algorithm <Algorithm> and digest type <DigestType> only: the zone is unsigned' -TestCases @(@{ Algorithm = 8; DigestType = 1 }, @{ Algorithm = 5; DigestType = 2 }, @{ Algorithm = 7; DigestType = 2 }, @{ Algorithm = 16; DigestType = 2 }) {
			param($Algorithm, $DigestType)
			$script:Ds = Get-DsObject -Algorithm $Algorithm -DigestType $DigestType
			Mock Resolve-DnsIterative { if ($type -eq 48) { throw 'TEST GUARD: DNSKEY was asked for' }; Get-FinalResponse -Answers @($script:Ds) }
			$r = Test-DnssecValidation -Name 'com' -RootServers '192.0.2.1'
			$r.ZonesValidated['com.'].Status | Should -Be 'UNSIGNED'
			$r.Verdict | Should -Be 'NotSigned'
		}

		It 'a parent signature that cannot be checked: unsigned' {
			Mock Test-DnssecRrsetSignature { [pscustomobject]@{ Valid = $false; Unsupported = $true; Reason = 'algorithm 7' } }
			Mock Resolve-DnsIterative { Get-FinalResponse -Answers @(Get-DsObject) }
			(Test-DnssecValidation -Name 'com' -RootServers '192.0.2.1').Verdict | Should -Be 'NotSigned'
		}

		It 'no valid signature on the keys: <Status> when the trust walk says <Trust>' -TestCases @(@{ Trust = 'Insecure'; Status = 'UNSIGNED' }, @{ Trust = 'Bogus'; Status = 'BOGUS' }) {
			param($Trust, $Status)
			$script:ChildTrust = $Trust
			Mock Resolve-DnsIterative { if ($type -eq 43) { return (Get-FinalResponse -Answers @(Get-DsObject)) }; Get-FinalResponse -Answers @((Get-KeyObject), (Get-SigObject)) }
			Mock Test-DnssecDsForDnskey { @([pscustomobject]@{ Valid = $true; DsRecord = [pscustomobject]@{ KeyTag = 1 } }) }
			Mock Get-DnssecDsMatchedKey { @(Get-KeyObject) }
			Mock Test-DnssecTimeWindow { $false }
			(Test-DnssecValidation -Name 'com' -RootServers '192.0.2.1').ZonesValidated['com.'].Status | Should -Be $Status
		}

		It 'a DNSKEY lookup that fails is inconclusive, not a broken chain' {
			Mock Resolve-DnsIterative { if ($type -eq 43) { return (Get-FinalResponse -Answers @(Get-DsObject)) }; [pscustomobject]@{ Status = 'Error'; Reason = 'timeout'; Response = $null } }
			$r = Test-DnssecValidation -Name 'com' -RootServers '192.0.2.1'
			$r.ZonesValidated['com.'].Status | Should -Be 'ERROR'
			$r.Verdict | Should -Be 'Inconclusive'
		}
	}

	Describe 'Finding 323: the IPv4 address is kept when the IPv6 query gives nothing' {

		BeforeEach {
			Mock Write-MyCatchAudit { }
			$script:Queries = 0
			Mock Invoke-DnsUdpQuery { $script:Queries++; if ($script:Queries -gt 1) { throw 'timeout' }; [byte[]](1) }
			Mock ConvertFrom-DnsPacket {
				[pscustomobject]@{ Header = [pscustomobject]@{ Flags = 0x8000 }; Questions = @([pscustomobject]@{ Name = 'x' }); Authority = @(); Additional = @()
					Answers = [pscustomobject]@{ Type = 1; Name = 'ns1.example.'; RDataObject = [pscustomobject]@{ Address = '192.0.2.7' } }
				}
			}
		}

		It 'after a timeout' {
			@(Resolve-NameserverAddress -nsName 'ns1.example' -BootstrapServers @('192.0.2.1')) | Should -Be @('192.0.2.7')
			$script:Queries | Should -Be 2
		}

		It 'at the query limit' {
			@(Resolve-NameserverAddress -nsName 'ns1.example' -BootstrapServers @('192.0.2.1') -Budget @{ Queries = 1 }) | Should -Be @('192.0.2.7')
			$script:Queries | Should -Be 1
		}
	}

	Describe 'Finding 406: a zone below a name whose SOA lookup failed' {

		BeforeEach {
			Mock Write-MyCatchAudit { }
			Mock Write-Host { }
			Mock Initialize-DnssecTrustAnchorFile { }
			Mock Get-DnssecTrustAnchorStore { @([pscustomobject]@{ Zone = '.'; KeyTag = 1; Algorithm = 8; DigestType = 2 }) }
			Mock Get-DnssecTrustedKey { [pscustomobject]@{ Status = 'Secure'; Reason = 'stub'; Dnskeys = @(); DsRecords = @() } }
			Mock Test-DnssecRrsetSignature { [pscustomobject]@{ Valid = $true; Unsupported = $false; Reason = 'ok' } }
			Mock Test-DnssecDsForDnskey { @([pscustomobject]@{ Valid = $true; DsRecord = [pscustomobject]@{ KeyTag = 1 } }) }
			Mock Test-DnssecTimeWindow { $true }
			Mock Get-DnssecSigningKey { $script:KeyRecord }
			Mock Test-DnssecRrsigLabel { $true }
			Mock Get-DnssecSignedData { , [byte[]](1) }
			Mock Test-DnssecSignature { $true }
			Mock Resolve-Dnssec { [pscustomobject]@{ Valid = $false; Status = 'Insecure'; Reason = 'unsigned zone' } }
			$script:KeyRecord = [DnsResourceRecord]::new('test.', 48, 1, 3600, [byte[]](1..64), [DnsDnskeyRecord]::new(257, 3, 13, [byte[]](1..64)))
			Mock Get-DnssecDsMatchedKey { @($script:KeyRecord) }
			# test. is signed and correct. a.b.test. has no DS record in it: that says something only when test. is the parent.
			Mock Resolve-DnsIterative {
				$answers = @()
				if ($Name -eq 'test.' -and $type -eq 43) { $answers = @([DnsResourceRecord]::new('test.', 43, 1, 3600, [byte[]](1..8), [DnsDsRecord]::new([uint16]1, [byte]13, [byte]2, [byte[]](1..32)))) }
				if ($Name -eq 'test.' -and $type -eq 48) { $answers = @($script:KeyRecord, [DnsResourceRecord]::new('test.', 46, 1, 3600, [byte[]]@(), [DnsRrsigRecord]::new([uint16]48, 13, [byte]1, 3600, 2000000000, 1000000000, [uint16]1, 'test.', [byte[]](1..64)))) }
				[pscustomobject]@{ Status = 'Final'; Response = [pscustomobject]@{ Answers = $answers; Authority = @() } }
			}
		}

		It 'is reported as not verified, and its DS records are not looked up in the zone above' {
			Mock Test-DnsZoneApex { if ($Name -eq 'b.test.') { $LookupFailed.Value = $true; return $false }; $true }
			$r = Test-DnssecValidation -Name 'a.b.test' -RootServers '192.0.2.1'
			$r.ZonesValidated['test.'].Verified | Should -BeTrue
			$r.ZonesValidated['a.b.test.'].Status | Should -Be 'ERROR'
			$r.ZonesValidated['a.b.test.'].Reason | Should -Match 'Lookup for b\.test\. failed'
			$r.Verdict | Should -Be 'Inconclusive'
			Should -Invoke Resolve-DnsIterative -ParameterFilter { $Name -eq 'a.b.test.' } -Times 0 -Exactly
		}

		It 'is still judged against the zone above when the name between them is no zone' {
			Mock Test-DnsZoneApex { $Name -ne 'b.test.' }
			$r = Test-DnssecValidation -Name 'a.b.test' -RootServers '192.0.2.1'
			$r.ZonesValidated['a.b.test.'].Reason | Should -Not -Match 'parent zone is not known'
			Should -Invoke Resolve-DnsIterative -ParameterFilter { $Name -eq 'a.b.test.' } -Times 1
		}
	}
}

Describe 'Finding 318: the chain that is built holds the certificates the server sent' {

	It 'the shipped code finds the whole chain <Case>' -TestCases @(@{ Case = 'when the server sent it'; Sent = $true; Want = 3 }, @{ Case = 'and only the certificate itself when nothing was sent'; Sent = $false; Want = 1 }) {
		param($Sent, $Want)
		# The shipped C# text under another namespace, with one line added that keeps the size of the chain it built. Three certificates
		# made in memory: no store, no network (they name no revocation address).
		$ast = [System.Management.Automation.Language.Parser]::ParseFile([System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath '..\Functions\New-DnsTlsCertificateCheck.ps1')), [ref]$null, [ref]$null)
		$source = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -match 'class TlsCertificateCheck' }, $true).Value
		$line = 'bool built = own.Build(new X509Certificate2(certificate));'
		$source.IndexOf($line) | Should -BeGreaterThan 0
		if (-not ('DnsToolsChainTest.TlsCertificateCheck' -as [type])) {
			$source = $source.Replace('DnsToolsNative09', 'DnsToolsChainTest').Replace($line, $line + ' Seen = own.ChainElements.Count;').Replace('public string FailureReason;', 'public string FailureReason; public int Seen;')
			Add-Type -TypeDefinition $source
		}
		$ns = 'System.Security.Cryptography'
		$make = {
			param($Subject, $Issuer, $IssuerKey, [bool]$Authority)
			$key = [System.Security.Cryptography.RSA]::Create()
			$hash = [System.Security.Cryptography.HashAlgorithmName]::SHA256
			$pad = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
			$request = New-Object -TypeName "$ns.X509Certificates.CertificateRequest" -ArgumentList $Subject, $key, $hash, $pad
			$request.CertificateExtensions.Add((New-Object -TypeName "$ns.X509Certificates.X509BasicConstraintsExtension" -ArgumentList $Authority, $false, 0, $true))
			$signer = [System.Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($(if ($IssuerKey) { $IssuerKey } else { $key }), $pad)
			$name = New-Object -TypeName "$ns.X509Certificates.X500DistinguishedName" -ArgumentList $Issuer
			$serial = [byte[]](@(1) + @([guid]::NewGuid().ToByteArray()[0..6]))
			@{ Key = $key; Cert = $request.Create($name, $signer, [DateTimeOffset]::UtcNow.AddDays(-2), [DateTimeOffset]::UtcNow.AddDays(2), $serial) }
		}
		$id = [guid]::NewGuid().ToString('N')
		$root = & $make "CN=root $id" "CN=root $id" $null $true
		$middle = & $make "CN=middle $id" "CN=root $id" $root.Key $true
		$leaf = & $make "CN=leaf $id" "CN=middle $id" $middle.Key $false
		$chain = New-Object -TypeName "$ns.X509Certificates.X509Chain"
		$chain.ChainPolicy.RevocationMode = 'NoCheck'
		if ($Sent) { $null = $chain.ChainPolicy.ExtraStore.Add($middle.Cert); $null = $chain.ChainPolicy.ExtraStore.Add($root.Cert) }
		$null = $chain.Build($leaf.Cert)
		$check = New-Object -TypeName DnsToolsChainTest.TlsCertificateCheck
		# The root is not a trusted one, so the certificate itself must still be refused.
		$check.ValidateHttp($null, $leaf.Cert, $chain, [System.Net.Security.SslPolicyErrors]::None) | Should -BeFalse
		$check.Seen | Should -Be $Want
	}
}

Describe 'Finding 318: the DoH chain gets the certificates the server sent' {

	It 'adds them before the chain is built' {
		# The type is compiled and the chain needs a trusted root, so only the order in the source is checked here.
		$text = [System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath '..\Functions\New-DnsTlsCertificateCheck.ps1')))
		$add = $text.IndexOf('own.ChainPolicy.ExtraStore.Add(e.Certificate)')
		$add | Should -BeGreaterThan 0
		$text.IndexOf('own.Build(') | Should -BeGreaterThan $add
	}
}

Describe 'Finding 322: a root list that arrives as bytes' {

	BeforeAll { . ([System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath '..\Helpers\Update-RootHintsBaseline.ps1'))) }

	It 'is read as the same text as one that arrives as text (<Kind>)' -TestCases @(@{ Kind = 'bytes' }, @{ Kind = 'text' }) {
		param($Kind)
		$script:Payload = if ($Kind -eq 'bytes') { [System.Text.Encoding]::ASCII.GetBytes("; root`n. 1 NS A.") } else { "; root`n. 1 NS A." }
		function Invoke-WebRequest { [pscustomobject]@{ Content = $script:Payload } }
		function Invoke-RootHintsBaselineUpdate { param($HelpersPath, $Text) $script:Seen = $Text; 0 }
		Invoke-RootHintsBaselineMain -HelpersPath "$TestDrive" | Should -Be 0
		$script:Seen | Should -BeExactly "; root`n. 1 NS A."
	}
}

Describe 'Finding 324: the deploy step says "refreshed" only after a download' {

	BeforeEach {
		$script:Root = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
		foreach ($sub in 'Deploy', 'Helpers') { $null = [System.IO.Directory]::CreateDirectory((Join-Path -Path $script:Root -ChildPath $sub)) }
		Copy-Item -LiteralPath ([System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath '..\Deploy\Pre-Deploy.ps1'))) -Destination (Join-Path -Path $script:Root -ChildPath 'Deploy')
		$script:Baseline = Join-Path -Path $script:Root -ChildPath 'Helpers\RootHints-Cache.xml'
		[pscustomobject]@{ RootServers = @(); RootServerAddresses = @('192.0.2.1') } | Export-Clixml -LiteralPath $script:Baseline
		$script:Before = (Get-FileHash -LiteralPath $script:Baseline).Hash
	}

	It 'a failed download keeps the saved list and says so' {
		Copy-Item -LiteralPath ([System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath '..\Helpers\Get-RootHints.ps1'))) -Destination (Join-Path -Path $script:Root -ChildPath 'Helpers')
		function Invoke-WebRequest { throw 'no network' }
		$text = (& (Join-Path -Path $script:Root -ChildPath 'Deploy\Pre-Deploy.ps1') *>&1 | Out-String)
		$text | Should -Match 'kept as-is'
		$text | Should -Not -Match 'baseline refreshed'
		(Get-FileHash -LiteralPath $script:Baseline).Hash | Should -Be $script:Before
	}

	It 'a good download is saved' {
		# A stand-in for the helper: the real one also writes the cache of the user.
		$fake = 'function Get-Fake { $script:DnsRootHintsVerified = [pscustomobject]@{ RootServerAddresses = @("192.0.2.1", "192.0.2.2") }; $script:DnsRootHintsVerified }' + "`nGet-Fake"
		[System.IO.File]::WriteAllText((Join-Path -Path $script:Root -ChildPath 'Helpers\Get-RootHints.ps1'), $fake)
		$text = (& (Join-Path -Path $script:Root -ChildPath 'Deploy\Pre-Deploy.ps1') *>&1 | Out-String)
		$text | Should -Match 'baseline refreshed \(2 addresses\)'
		@((Import-Clixml -LiteralPath $script:Baseline).RootServerAddresses).Count | Should -Be 2
	}
}
