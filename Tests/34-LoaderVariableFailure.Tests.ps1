# Tests/34-LoaderVariableFailure.Tests.ps1
# A module variable that cannot be created at import stops the import with a clear error; the per-OS function loops
# test their own info flag. Child processes import a temp copy of the module; nothing is elevated and the real
# module folders are never modified.

#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

Describe 'DnsTools loader - variable creation failure' {

	BeforeAll {
		$script:ModuleRoot = Split-Path -Path $PSScriptRoot -Parent
		$script:Exe        = (Get-Process -Id $PID).Path
		$script:TailPath   = Join-Path -Path $script:ModuleRoot -ChildPath 'Helpers\DnsTools-psm1-Tail.ps1'

		function script:New-Fixture {
			param([string]$Name, [switch]$BreakVariable, [switch]$InfoOn)
			$dest = Join-Path -Path $TestDrive -ChildPath ('{0}\DnsTools\{1}' -f $Name, (Import-PowerShellDataFile -Path (Join-Path -Path $script:ModuleRoot -ChildPath 'DnsTools.psd1')).ModuleVersion)
			$null = New-Item -Path $dest -ItemType Directory -Force
			Get-ChildItem -LiteralPath $script:ModuleRoot -Force | Where-Object { $_.Name -notin 'Tests', '.git', '.claude' } |
				Copy-Item -Destination $dest -Recurse -Force
			if ($InfoOn)
			{
				$def = Join-Path -Path $dest -ChildPath 'Functions\Define-Variables.ps1'
				$txt = [IO.File]::ReadAllText($def)
				$new = [regex]::Replace($txt, '(VInfoOn\s*=\s*@\{\s*Value\s*=\s*)\$False', '${1}$$true', 'IgnoreCase')
				if ($new -eq $txt) { throw 'VInfoOn definition not found in fixture' }
				[IO.File]::WriteAllText($def, $new, (New-Object System.Text.UTF8Encoding $true))
			}
			if ($BreakVariable)
			{
				# An unknown variable Option makes New-Variable throw.
				$def = Join-Path -Path $dest -ChildPath 'Functions\Define-Variables.ps1'
				Add-Content -LiteralPath $def -Value "`r`nPublish-Variable -Variables ([Ordered]@{ N99Probe = @{ S14ProbeVar = @{ Value = 1; Scope = 'Script'; Option = 'NoSuchOption' } } })`r`n"
			}
			Join-Path -Path $dest -ChildPath 'DnsTools.psd1'
		}

		function script:Invoke-ChildImport {
			param([string]$Psd1)
			$cmd = "`$ErrorActionPreference='Stop'; try { `$m = Import-Module -Name '$Psd1' -Force -PassThru -WarningAction SilentlyContinue; 'RESULT cmds={0} vars={1}' -f `$m.ExportedCommands.Count, `$m.ExportedVariables.Count } catch { 'IMPORTFAILED ' + `$_.Exception.Message }"
			$out = & $script:Exe -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String
			[pscustomobject]@{ Output = $out; ExitCode = $LASTEXITCODE }
		}
	}

	It 'a normal import succeeds and exports the full command and variable sets' {
		$psd1 = New-Fixture -Name 'ok'
		$r = Invoke-ChildImport -Psd1 $psd1
		$r.Output | Should -Match 'RESULT cmds=35 vars=67'
	}

	It 'a variable that cannot be created fails the import with a message naming the module and the variable' {
		$psd1 = New-Fixture -Name 'bad' -BreakVariable
		$r = Invoke-ChildImport -Psd1 $psd1
		$r.Output | Should -Not -Match 'RESULT cmds='
		$r.Output | Should -Match 'IMPORTFAILED'
		$r.Output | Should -Match 'DnsTools'
		$r.Output | Should -Match 'S14ProbeVar'
	}

	It 'the per-variable info message prints when the flag is on and is silent when it is off' {
		$on  = Invoke-ChildImport -Psd1 (New-Fixture -Name 'info-on' -InfoOn)
		$off = Invoke-ChildImport -Psd1 (New-Fixture -Name 'info-off')
		$on.Output  | Should -Match 'RESULT cmds=35 vars=67'
		$on.Output  | Should -Match 'Variable:\[\w+\] created Value:'
		$off.Output | Should -Not -Match 'created Value:'
	}

	Context 'static checks on the loader tail' {
		BeforeAll {
			$errs = $null
			$script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:TailPath, [ref]$null, [ref]$errs)
			function script:Get-OsClauseText {
				param([string]$Clause)
				$sw = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.SwitchStatementAst] -and $n.Clauses.Count -ge 3 }, $true) | Select-Object -First 1
				($sw.Clauses | Where-Object { $_.Item1.Extent.Text -eq $Clause }).Item2.Extent.Text
			}
		}

		It 'the Windows loop tests FWInfoOn only' {
			$t = Get-OsClauseText '2'
			$t | Should -Match '\$FWInfoOn'
			$t | Should -Not -Match '\$FInfoOn|\$FLInfoOn|\$FMInfoOn'
		}
		It 'the Linux loop tests FLInfoOn only' {
			$t = Get-OsClauseText '4'
			$t | Should -Match '\$FLInfoOn'
			$t | Should -Not -Match '\$FInfoOn|\$FWInfoOn|\$FMInfoOn'
		}
		It 'the macOS loop tests FMInfoOn only' {
			$t = Get-OsClauseText '6'
			$t | Should -Match '\$FMInfoOn'
			$t | Should -Not -Match '\$FInfoOn|\$FWInfoOn|\$FLInfoOn'
		}
		It 'the Publish-Variable info message reads VInfoOn through the scope chain (no -Scope Local) and is not inside a bare scriptblock' {
			$fn = $script:Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Publish-Variable' }, $true)
			$info = $fn.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Write-Information' }, $true)
			$info | Should -Not -BeNullOrEmpty
			$p = $info.Parent
			$inBare = $false
			while ($p -and $p -ne $fn)
			{
				if ($p -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { $inBare = $true }
				$p = $p.Parent
			}
			$inBare | Should -BeFalse
			$lookup = $fn.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-Variable' -and $n.Extent.Text -match 'VInfoOn' }, $true)
			$lookup | Should -Not -BeNullOrEmpty
			$lookup.Extent.Text | Should -Not -Match '-Scope'
		}
		It 'Publish-Variable catch rethrows and does not only write information' {
			$fn = $script:Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Publish-Variable' }, $true)
			$catch = $fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.CatchClauseAst] }, $true) | Select-Object -Last 1
			$catch.Body.Extent.Text | Should -Match '\bthrow\b'
			$catch.Body.Extent.Text | Should -Not -Match 'Write-Information'
		}
	}
}
