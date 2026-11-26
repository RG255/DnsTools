# Tests/33-RootHintsElevatedWrite.Tests.ps1
# Update-DnsRootHintsFile elevates a short, readable command that runs the baseline script from the admin-only
# module folder, and only when that folder really is admin-only. The baseline script's logic is tested in-process;
# no test starts a child process.

using module dnstools

InModuleScope DnsTools {

	Describe "Update-DnsRootHintsFile - elevation" {

		BeforeEach {
			$script:Captured = $null
			Mock Test-AdminOnlyPath { $true }
			Mock Start-Process {
				$script:Captured = [pscustomobject]@{FilePath = $FilePath; ArgumentList = $ArgumentList; Verb = $Verb}
				[pscustomobject]@{ExitCode = 0}
			}
			Mock Set-Content { }
			Mock New-Item { }
			Mock Export-Clixml { }
			Mock Copy-Item { }
			Mock Invoke-WebRequest { throw 'no network access in a unit test' }
		}

		It "elevates the baseline script with a short plain -File command" {
			Update-DnsRootHintsFile 6>$null
			$script:Captured | Should -Not -BeNullOrEmpty
			$script:Captured.Verb | Should -Be 'RunAs'
			$script:Captured.ArgumentList | Should -BeOfType [string]
			$script:Captured.ArgumentList | Should -Match '^-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "[^"]+\\Helpers\\Update-RootHintsBaseline\.ps1"$'
			$script:Captured.ArgumentList.Length | Should -BeLessThan 400
		}

		It "starts Windows PowerShell by its full system path" {
			Update-DnsRootHintsFile 6>$null
			$expected = Join-Path -Path ([System.Environment]::GetFolderPath('System')) -ChildPath 'WindowsPowerShell\v1.0\powershell.exe'
			$script:Captured.FilePath | Should -Be $expected
		}

		It "passes no data and stages nothing" {
			Update-DnsRootHintsFile 6>$null
			$script:Captured.ArgumentList | Should -Not -Match '\.xml|Temp|[A-Za-z0-9+/]{60}'
			Should -Invoke Set-Content -Times 0 -Exactly
			Should -Invoke New-Item -Times 0 -Exactly
			Should -Invoke Export-Clixml -Times 0 -Exactly
			Should -Invoke Copy-Item -Times 0 -Exactly
			Should -Invoke Invoke-WebRequest -Times 0 -Exactly
		}

		It "does not elevate a copy that is not admin-only" {
			Mock Test-AdminOnlyPath { $false }
			$null = Update-DnsRootHintsFile -WarningVariable w -WarningAction SilentlyContinue 6>$null
			Should -Invoke Start-Process -Times 0 -Exactly
			(@($w) -join ' ') | Should -Match 'standard users can write'
			(@($w) -join ' ') | Should -Match 'Deploy the module'
		}

		It "names the folder at fault and what is wrong with it" {
			Mock Test-AdminOnlyPath { $false }
			Mock Get-MyPathAclFinding { [pscustomobject]@{Path = 'C:\Loose'; Detail = 'Everyone has FullControl'} }
			$null = Update-DnsRootHintsFile -WarningVariable w -WarningAction SilentlyContinue 6>$null
			(@($w) -join ' ') | Should -Match 'C:\\Loose - Everyone has FullControl'
		}

		It "says so when the reason cannot be read" {
			Mock Test-AdminOnlyPath { $false }
			Mock Get-MyPathAclFinding { throw 'access denied' }
			Mock Write-MyCatchAudit { }
			$null = Update-DnsRootHintsFile -WarningVariable w -WarningAction SilentlyContinue 6>$null
			(@($w) -join ' ') | Should -Match 'permissions could not be read'
		}

		It "treats a declined UAC prompt as a quiet no-op" {
			Mock Start-Process { throw 'The operation was canceled by the user.' }
			{ Update-DnsRootHintsFile 6>$null } | Should -Not -Throw
		}

		It "warns on a non-zero exit code" {
			Mock Start-Process { [pscustomobject]@{ExitCode = 3} }
			$null = Update-DnsRootHintsFile -WarningVariable w -WarningAction SilentlyContinue 6>$null
			(@($w) -join ' ') | Should -Match 'exit code 3'
		}
	}

	Describe "Test-AdminOnlyPath" {

		BeforeAll {
			Mock Write-MyCatchAudit { }
			$script:SysFile = Join-Path -Path ([System.Environment]::GetFolderPath('System')) -ChildPath 'WindowsPowerShell\v1.0\powershell.exe'

			function script:New-TestSecurity
			{
				param([string]$OwnerSid, [string]$RuleSid, [string]$Rights)
				$sd = New-Object -TypeName System.Security.AccessControl.FileSecurity
				$sd.SetOwner([System.Security.Principal.SecurityIdentifier]$OwnerSid)
				$rule = New-Object -TypeName System.Security.AccessControl.FileSystemAccessRule -ArgumentList ([System.Security.Principal.SecurityIdentifier]$RuleSid), $Rights, 'Allow'
				$sd.AddAccessRule($rule)
				$sd
			}
		}

		It "accepts a real system file" {
			Test-AdminOnlyPath -Path $script:SysFile | Should -BeTrue
		}

		It "rejects a file under a folder that standard users can write to" {
			$f = Join-Path -Path $TestDrive -ChildPath 'user-writable.ps1'
			Set-Content -LiteralPath $f -Value '# test'
			Test-AdminOnlyPath -Path $f | Should -BeFalse
		}

		It "rejects a missing file and a relative path" {
			Test-AdminOnlyPath -Path (Join-Path -Path $TestDrive -ChildPath 'nope.ps1') | Should -BeFalse
			Test-AdminOnlyPath -Path 'Helpers\x.ps1' | Should -BeFalse
		}

		It "accepts read-only access for Users and rejects modify access for Users" {
			$script:TestSd = New-TestSecurity -OwnerSid 'S-1-5-32-544' -RuleSid 'S-1-5-32-545' -Rights 'ReadAndExecute'
			Mock Get-Acl { $script:TestSd }
			Test-AdminOnlyPath -Path $script:SysFile | Should -BeTrue
			$script:TestSd = New-TestSecurity -OwnerSid 'S-1-5-32-544' -RuleSid 'S-1-5-32-545' -Rights 'Modify'
			Test-AdminOnlyPath -Path $script:SysFile | Should -BeFalse
		}

		It "rejects write access for Authenticated Users and a file owned by Users" {
			Mock Get-Acl { $script:TestSd }
			$script:TestSd = New-TestSecurity -OwnerSid 'S-1-5-32-544' -RuleSid 'S-1-5-11' -Rights 'WriteData'
			Test-AdminOnlyPath -Path $script:SysFile | Should -BeFalse
			$script:TestSd = New-TestSecurity -OwnerSid 'S-1-5-32-545' -RuleSid 'S-1-5-32-544' -Rights 'FullControl'
			Test-AdminOnlyPath -Path $script:SysFile | Should -BeFalse
		}

		It "rejects the path when the permissions cannot be read" {
			Mock Get-Acl { throw 'access denied' }
			Test-AdminOnlyPath -Path $script:SysFile | Should -BeFalse
		}
	}

	Describe "Helpers\Update-RootHintsBaseline.ps1 - logic in-process" {

		BeforeAll {
			$script:HelperFile = [System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath '..\Helpers\Update-RootHintsBaseline.ps1'))
			. $script:HelperFile

			function script:New-RootText
			{
				param([int]$Count = 13, [switch]$BadAddress)
				$sb = New-Object -TypeName System.Text.StringBuilder
				[void]$sb.AppendLine('; test fixture')
				for ($i = 0; $i -lt $Count; $i++)
				{
					$n = '{0}.ROOT-SERVERS.NET.' -f [char](65 + $i)
					$v4 = if ($BadAddress -and $i -eq 0) {'999.1.1.1'} else {'192.0.2.{0}' -f ($i + 1)}
					[void]$sb.AppendLine(('.                        3600000      NS    {0}' -f $n))
					[void]$sb.AppendLine(('{0}      3600000      A     {1}' -f $n, $v4))
					[void]$sb.AppendLine(('{0}      3600000      AAAA  2001:db8::{1:x}' -f $n, ($i + 1)))
				}
				$sb.ToString()
			}

			function script:New-HelpersLayout
			{
				param([string]$Name, [switch]$WithSibling)
				$base = Join-Path -Path $TestDrive -ChildPath $Name
				$own = [System.IO.Path]::Combine($base, 'PowerShell', 'Modules', 'DnsTools', '0.8', 'Helpers')
				$null = [System.IO.Directory]::CreateDirectory($own)
				$sib = [System.IO.Path]::Combine($base, 'WindowsPowerShell', 'Modules', 'DnsTools', '0.8', 'Helpers')
				if ($WithSibling)
				{$null = [System.IO.Directory]::CreateDirectory($sib)}
				[pscustomobject]@{Own = $own; Sibling = $sib}
			}
		}

		It "defines functions only when dot-sourced" {
			Get-Command -Name Invoke-RootHintsBaselineUpdate -CommandType Function | Should -Not -BeNullOrEmpty
		}

		It "parses a root list into servers and addresses" {
			$h = ConvertFrom-RootHintsText -Text (New-RootText)
			@($h.RootServers).Count | Should -Be 13
			@($h.RootServerAddresses).Count | Should -Be 26
			@($h.RootServers)[0].HostName | Should -Match '^A\.ROOT-SERVERS\.NET\.+$'
			@($h.RootServers)[0].IPv4 | Should -Be '192.0.2.1'
			@($h.RootServers)[0].IPv6 | Should -Be '2001:db8::1'
		}

		It "rejects a bad address, a truncated list and an empty download" {
			{ ConvertFrom-RootHintsText -Text (New-RootText -BadAddress) } | Should -Throw '*address is not valid*'
			{ ConvertFrom-RootHintsText -Text (New-RootText -Count 3) } | Should -Throw '*too short*'
			{ ConvertFrom-RootHintsText -Text '' } | Should -Throw '*too short*'
			{ ConvertFrom-RootHintsText -Text '<html>blocked by proxy</html>' } | Should -Throw '*too short*'
		}

		It "targets its own Helpers folder, plus the other edition's when that exists" {
			$one = New-HelpersLayout -Name 'solo'
			@(Get-RootHintsBaselineTarget -HelpersPath $one.Own).Count | Should -Be 1
			$two = New-HelpersLayout -Name 'both' -WithSibling
			$t = @(Get-RootHintsBaselineTarget -HelpersPath $two.Own)
			$t.Count | Should -Be 2
			$t[0] | Should -Be (Join-Path -Path $two.Own -ChildPath 'RootHints-Cache.xml')
			$t[1] | Should -Be (Join-Path -Path $two.Sibling -ChildPath 'RootHints-Cache.xml')
		}

		It "refuses targets that are not a Helpers baseline path" {
			$l = New-HelpersLayout -Name 'chk'
			{ Assert-RootHintsBaselineTarget -Path (Join-Path -Path $l.Own -ChildPath 'RootHints-Cache.xml') } | Should -Not -Throw
			{ Assert-RootHintsBaselineTarget -Path (Join-Path -Path $l.Own -ChildPath 'Other.xml') } | Should -Throw '*not a root-hints baseline path*'
			{ Assert-RootHintsBaselineTarget -Path 'Helpers\RootHints-Cache.xml' } | Should -Throw '*not a root-hints baseline path*'
			{ Assert-RootHintsBaselineTarget -Path ($l.Own + '\..\Helpers\RootHints-Cache.xml') } | Should -Throw '*not a root-hints baseline path*'
		}

		It "writes the validated list to every target and returns 0" {
			$l = New-HelpersLayout -Name 'ok' -WithSibling
			Invoke-RootHintsBaselineUpdate -HelpersPath $l.Own -Text (New-RootText) | Should -Be 0
			foreach ($d in $l.Own, $l.Sibling)
			{
				$back = Import-Clixml -LiteralPath (Join-Path -Path $d -ChildPath 'RootHints-Cache.xml')
				@($back.RootServerAddresses).Count | Should -Be 26
				@($back.RootServers).Count | Should -Be 13
			}
		}

		It "returns 2 and writes nothing when the download fails" {
			$l = New-HelpersLayout -Name 'nofetch' -WithSibling
			Mock Invoke-WebRequest { throw 'offline' }
			Invoke-RootHintsBaselineMain -HelpersPath $l.Own 3>$null | Should -Be 2
			Test-Path -LiteralPath (Join-Path -Path $l.Own -ChildPath 'RootHints-Cache.xml') | Should -BeFalse
			Get-Content -LiteralPath (Join-Path -Path $l.Own -ChildPath 'RootHints-Update.log') -Raw | Should -Match 'Could not download named.root: offline'
		}

		It "downloads from the named.root HTTPS address and writes the result" {
			$l = New-HelpersLayout -Name 'fetchok'
			Mock Invoke-WebRequest { [pscustomobject]@{Content = New-RootText} }
			Invoke-RootHintsBaselineMain -HelpersPath $l.Own | Should -Be 0
			Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://www.internic.net/domain/named.root' }
			@((Import-Clixml -LiteralPath (Join-Path -Path $l.Own -ChildPath 'RootHints-Cache.xml')).RootServerAddresses).Count | Should -Be 26
		}

		It "returns 3 and writes nothing when the downloaded list fails validation" {
			$l = New-HelpersLayout -Name 'badlist' -WithSibling
			Invoke-RootHintsBaselineUpdate -HelpersPath $l.Own -Text (New-RootText -BadAddress) 3>$null | Should -Be 3
			Test-Path -LiteralPath (Join-Path -Path $l.Own -ChildPath 'RootHints-Cache.xml') | Should -BeFalse
			Get-Content -LiteralPath (Join-Path -Path $l.Own -ChildPath 'RootHints-Update.log') -Raw | Should -Match 'address is not valid'
			Test-Path -LiteralPath (Join-Path -Path $l.Sibling -ChildPath 'RootHints-Cache.xml') | Should -BeFalse
		}

		It "writes to no target when one target folder is a link" {
			$l = New-HelpersLayout -Name 'linked'
			$real = Join-Path -Path $TestDrive -ChildPath 'linked-real'
			$null = [System.IO.Directory]::CreateDirectory($real)
			$null = [System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($l.Sibling))
			$null = New-Item -ItemType Junction -Path $l.Sibling -Target $real
			try
			{
				Invoke-RootHintsBaselineUpdate -HelpersPath $l.Own -Text (New-RootText) 3>$null | Should -Be 3
				Test-Path -LiteralPath (Join-Path -Path $l.Own -ChildPath 'RootHints-Cache.xml') | Should -BeFalse
				Test-Path -LiteralPath (Join-Path -Path $real -ChildPath 'RootHints-Cache.xml') | Should -BeFalse
			}
			finally
			{[System.IO.Directory]::Delete($l.Sibling)}
		}

		It "takes no arguments and reads no staged input" {
			$errs = $null
			$ast = [System.Management.Automation.Language.Parser]::ParseFile($script:HelperFile, [ref]$null, [ref]$errs)
			@($errs).Count | Should -Be 0
			@($ast.ParamBlock.Parameters).Count | Should -Be 0
			$cmds = @($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst]}, $true) | ForEach-Object -Process {$_.GetCommandName()})
			$cmds | Should -Not -Contain 'Import-Clixml'
			$cmds | Should -Not -Contain 'Get-Content'
		}
	}
}
