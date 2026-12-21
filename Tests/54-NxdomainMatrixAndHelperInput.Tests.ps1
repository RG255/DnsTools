# Tests/54-NxdomainMatrixAndHelperInput.Tests.ps1
# Third external audit: R-04 (NXDOMAIN parameter-mismatch matrix: algorithm, iterations, salt, each with a positive control) and
# R-05 (NSEC3 proof helpers meet null, wrong-type and property-less entries and answer "not proven" instead of failing). Offline.

using module dnstools

InModuleScope DnsTools {

	Describe 'R-04: NXDOMAIN parameter mismatch matrix' {

		BeforeAll {
			function Get-Hash { param([string]$Name, [int]$Iter = 0) [byte[]](Get-DnssecNsec3Hash -name ($Name + '.') -Algorithm 1 -Iterations $Iter -salt ([byte[]]@())) }
			$script:zeros = [byte[]](@(0) * 20)
			$script:ones = [byte[]](@(255) * 20)
			$script:none = [byte[]]@()
		}

		It 'proves NXDOMAIN when every record carries the named <Name> (control)' -ForEach @(
			@{ Name = 'algorithm and salt, iterations 0'; Iter = 0 }
			@{ Name = 'iterations 5'; Iter = 5 }
		) {
			$ce = [DnsNsec3Record]::new(1, 0, [uint16]$Iter, $script:none, (Get-Hash 'com' $Iter), (Get-Hash 'com' $Iter), [int[]](2, 6))
			$cover = [DnsNsec3Record]::new(1, 0, [uint16]$Iter, $script:none, $script:zeros, $script:ones, [int[]]@())
			(Test-DnssecNsec3Nxdomain -QueryName 'host.com' -Nsec3Records @($ce, $cover) -HashAlgorithm 1 -Iterations $Iter -salt $script:none).Nxdomain | Should -BeTrue
		}

		It 'refuses NXDOMAIN when the covering record has another <Name>' -ForEach @(
			@{ Name = 'algorithm'; Alg = 2; Iter = 0; Salt = [byte[]]@() }
			@{ Name = 'iteration count'; Alg = 1; Iter = 5; Salt = [byte[]]@() }
			@{ Name = 'salt'; Alg = 1; Iter = 0; Salt = [byte[]](1, 2) }
		) {
			$ce = [DnsNsec3Record]::new(1, 0, 0, $script:none, (Get-Hash 'com'), (Get-Hash 'com'), [int[]](2, 6))
			$foreign = [DnsNsec3Record]::new([byte]$Alg, 0, [uint16]$Iter, $Salt, $script:zeros, $script:ones, [int[]]@())
			$result = Test-DnssecNsec3Nxdomain -QueryName 'host.com' -Nsec3Records @($ce, $foreign) -HashAlgorithm 1 -Iterations 0 -salt $script:none
			$result.Nxdomain | Should -BeFalse
			$result.Reason | Should -Match 'different hash parameters'
		}

		It 'refuses NXDOMAIN when the closest-encloser record has another <Name>' -ForEach @(
			@{ Name = 'algorithm'; Alg = 2; Iter = 0; Salt = [byte[]]@() }
			@{ Name = 'iteration count'; Alg = 1; Iter = 5; Salt = [byte[]]@() }
			@{ Name = 'salt'; Alg = 1; Iter = 0; Salt = [byte[]](1, 2) }
		) {
			$ce = [DnsNsec3Record]::new([byte]$Alg, 0, [uint16]$Iter, $Salt, (Get-Hash 'com'), (Get-Hash 'com'), [int[]](2, 6))
			$cover = [DnsNsec3Record]::new(1, 0, 0, $script:none, $script:zeros, $script:ones, [int[]]@())
			$result = Test-DnssecNsec3Nxdomain -QueryName 'host.com' -Nsec3Records @($ce, $cover) -HashAlgorithm 1 -Iterations 0 -salt $script:none
			$result.Nxdomain | Should -BeFalse
			$result.Reason | Should -Match 'different hash parameters'
		}
	}

	Describe 'R-05: NSEC3 helpers and unexpected input' {

		BeforeAll {
			$script:good = [DnsNsec3Record]::new(1, 0, 0, [byte[]]@(), [byte[]](@(0) * 20), [byte[]](@(255) * 20), [int[]]@())
			$script:salt = [byte[]]@()
		}

		BeforeEach {
			Mock Write-MyCatchAudit { }
		}

		It 'answers not-proven for NODATA with <Name> in the record list' -ForEach @(
			@{ Name = 'a null entry'; Entry = $null }
			@{ Name = 'a string'; Entry = 'not a record' }
			@{ Name = 'an object without the NSEC3 properties'; Entry = [pscustomobject]@{ Other = 1 } }
		) {
			$r = Test-DnssecNsec3Nodata -QueryName 'host.com' -QueryType 1 -Nsec3Records @($script:good, $Entry) -HashAlgorithm 1 -Iterations 0 -salt $script:salt
			$r.Nodata | Should -BeFalse
			$r.Reason | Should -Match 'not an NSEC3 record'
		}

		It 'answers not-proven for NXDOMAIN with <Name> in the record list' -ForEach @(
			@{ Name = 'a null entry'; Entry = $null }
			@{ Name = 'a string'; Entry = 'not a record' }
			@{ Name = 'an object without the NSEC3 properties'; Entry = [pscustomobject]@{ Other = 1 } }
		) {
			$r = Test-DnssecNsec3Nxdomain -QueryName 'host.com' -Nsec3Records @($script:good, $Entry) -HashAlgorithm 1 -Iterations 0 -salt $script:salt
			$r.Nxdomain | Should -BeFalse
			$r.Reason | Should -Match 'not an NSEC3 record'
		}

		It 'the finders ignore <Name> entries' -ForEach @(
			@{ Name = 'null'; Entry = $null }
			@{ Name = 'string'; Entry = 'x' }
			@{ Name = 'property-less'; Entry = [pscustomobject]@{ Other = 1 } }
		) {
			{ Find-DnssecNsec3ClosestEncloser -QueryName 'host.com' -Nsec3Records @($Entry) -HashAlgorithm 1 -Iterations 0 -salt $script:salt } | Should -Not -Throw
			Find-DnssecNsec3ClosestEncloser -QueryName 'host.com' -Nsec3Records @($Entry) -HashAlgorithm 1 -Iterations 0 -salt $script:salt | Should -BeNullOrEmpty
			{ Find-DnssecNsec3NextCloser -QueryName 'host.com' -ClosestEncloserName 'com' -Nsec3Records @($Entry) -HashAlgorithm 1 -Iterations 0 -salt $script:salt } | Should -Not -Throw
			Find-DnssecNsec3NextCloser -QueryName 'host.com' -ClosestEncloserName 'com' -Nsec3Records @($Entry) -HashAlgorithm 1 -Iterations 0 -salt $script:salt | Should -BeNullOrEmpty
		}

		It 'the span helper covers nothing for <Name>' -ForEach @(
			@{ Name = 'a string'; Rec = 'x' }
			@{ Name = 'an object without RDataObject'; Rec = [pscustomobject]@{ Other = 1 } }
			@{ Name = 'an RDataObject of another type'; Rec = [pscustomobject]@{ RDataObject = 'x' } }
		) {
			Test-DnssecNsec3Span -Record $Rec -Hash ([byte[]](@(5) * 20)) | Should -BeFalse
		}

		It 'DS absence and the wildcard proof give a structured not-proven for <Name> in the authority section' -ForEach @(
			@{ Name = 'a string'; Entry = 'x' }
			@{ Name = 'an object without Type'; Entry = [pscustomobject]@{ Other = 1 } }
			@{ Name = 'a null entry'; Entry = $null }
		) {
			# The response is any object here: a DnsPacket cannot hold a foreign entry, the function parameter can.
			$p = [pscustomobject]@{ Authority = @($Entry) }
			$ds = Test-DnssecDsAbsence -Zone 'child.com' -ParentZone 'com' -ParentKeys @() -Response $p
			$ds.Proven | Should -BeFalse
			$ds.Reason | Should -Not -BeNullOrEmpty
			# A null element is refused by parameter binding before the function runs, so only the other two reach it.
			if ($null -ne $Entry) {
				$wc = Test-DnssecWildcardProof -Owner 'www.com' -LabelCount 1 -Authority @($Entry) -Keys @() -Zone 'com'
				$wc.Proven | Should -BeFalse
				$wc.Reason | Should -Not -BeNullOrEmpty
			}
		}
	}
}
