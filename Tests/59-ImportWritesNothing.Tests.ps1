# Tests/59-ImportWritesNothing.Tests.ps1
# A download from GitHub has no empty folders, and a standard user cannot create them under Program Files. A copy without them is imported in a
# child process: no error, and no folder is added.
Describe 'Import of a copy without the empty folders' {
	BeforeAll {
		$Source = Split-Path -Parent $PSScriptRoot
		$script:Copy = Join-Path $TestDrive 'DnsTools\0.9'
		foreach ($File in (Get-ChildItem -LiteralPath $Source -Recurse -File | Where-Object { $_.FullName.Substring($Source.Length) -notmatch '^\\(\.git|Tests|Deploy)\\' }))
		{
			$To = Join-Path $script:Copy $File.FullName.Substring($Source.Length + 1)
			$null = New-Item -ItemType Directory -Path (Split-Path -Parent $To) -Force
			Copy-Item -LiteralPath $File.FullName -Destination $To
		}
		$script:Before = @(Get-ChildItem -LiteralPath $script:Copy -Recurse -Directory | ForEach-Object { $_.FullName } | Sort-Object)
		$Cmd = "try {{ `$M = Import-Module -Name '{0}' -Force -PassThru -WarningAction SilentlyContinue; 'RESULT cmds={{0}} errors={{1}}' -f (`$M.ExportedCommands.Count -gt 0), `$Error.Count; `$Error | ForEach-Object {{ [string]`$_ }} }} catch {{ 'IMPORTFAILED ' + `$_.Exception.Message }}" -f (Join-Path $script:Copy 'DnsTools.psd1')
		$script:Out = @(& (Get-Process -Id $PID).Path -NoProfile -NonInteractive -Command $Cmd 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
	}
	It 'the copy really lacks the folders' {
		Test-Path (Join-Path $script:Copy 'FunctionsLinux') | Should -BeFalse
		Test-Path (Join-Path $script:Copy 'FunctionsMacOS') | Should -BeFalse
	}
	It 'imports without an error' { $script:Out | Should -Match 'RESULT cmds=True' }
	It 'adds no folder' { @(Get-ChildItem -LiteralPath $script:Copy -Recurse -Directory | ForEach-Object { $_.FullName } | Sort-Object) | Should -Be $script:Before }
}
