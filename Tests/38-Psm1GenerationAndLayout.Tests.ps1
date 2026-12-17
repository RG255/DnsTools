# Tests/38-Psm1GenerationAndLayout.Tests.ps1
# (1) DnsTools.psm1 is exactly what Helpers\GenPsm1File.ps1 generates from Classes\ and the tail script. The generator
#     writes in place, so it runs on a throwaway copy of the module tree and the result is compared byte for byte.
# (2) The module name comes from the module file, so the installed layout (DnsTools\<version>\), a differently named clone
#     (x\<version>\) and a flat clone (dnstools-main\) all import under the same name. Child processes import throwaway copies;
#     the real module path is never used.

#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

Describe 'DnsTools.psm1 generation and install layout' {

	BeforeAll {
		$script:ModuleRoot = Split-Path -Path $PSScriptRoot -Parent
		$script:Exe        = (Get-Process -Id $PID).Path
		$script:Version    = (Import-PowerShellDataFile -Path (Join-Path -Path $script:ModuleRoot -ChildPath 'DnsTools.psd1')).ModuleVersion

		function script:Copy-ModuleTree {
			param([string]$Destination)
			$null = New-Item -Path $Destination -ItemType Directory -Force
			Get-ChildItem -LiteralPath $script:ModuleRoot -Force | Where-Object { $_.Name -notin 'Tests', '.git', '.claude', 'Other', 'Debug' } |
				Copy-Item -Destination $Destination -Recurse -Force
		}
	}

	It 'the committed DnsTools.psm1 is byte-identical to the generator output' {
		$work = Join-Path -Path $TestDrive -ChildPath ('gen\DnsTools\' + $script:Version)
		Copy-ModuleTree -Destination $work
		$target = Join-Path -Path $work -ChildPath 'DnsTools.psm1'
		Remove-Item -LiteralPath $target -Force
		$null = & $script:Exe -NoProfile -NonInteractive -File (Join-Path -Path $work -ChildPath 'Helpers\GenPsm1File.ps1') *>&1
		Test-Path -LiteralPath $target | Should -BeTrue
		$a = [IO.File]::ReadAllBytes($target)
		$b = [IO.File]::ReadAllBytes((Join-Path -Path $script:ModuleRoot -ChildPath 'DnsTools.psm1'))
		[BitConverter]::ToString($a) | Should -Be ([BitConverter]::ToString($b))
	}

	It 'imports under the same name and with the same exports in <Layout>' -ForEach @(
		@{ Layout = 'DnsTools\{version}' }
		@{ Layout = 'x\{version}' }
		@{ Layout = 'dnstools-main' }
	) {
		$dest = Join-Path -Path $TestDrive -ChildPath ('lay-' + [Guid]::NewGuid().ToString('N') + '\' + $Layout.Replace('{version}', $script:Version))
		Copy-ModuleTree -Destination $dest
		$psd1 = Join-Path -Path $dest -ChildPath 'DnsTools.psd1'
		$cmd = "`$ErrorActionPreference='Stop'; try { `$m = Import-Module -Name '$psd1' -Force -PassThru -WarningAction SilentlyContinue; 'RESULT name={0} cmds={1} vars={2}' -f `$m.Name, `$m.ExportedCommands.Count, `$m.ExportedVariables.Count } catch { 'IMPORTFAILED ' + `$_.Exception.Message }"
		$out = & $script:Exe -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String
		# One line, so a failure reports everything the child printed (runners show only the first line of a message).
		($out.Trim() -replace '\s*\r?\n\s*', ' ') | Should -Match 'RESULT name=DnsTools cmds=35 vars=67'
	}
}
