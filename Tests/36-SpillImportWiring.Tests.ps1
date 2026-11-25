# Tests/36-SpillImportWiring.Tests.ps1
# The vendored catch-audit spill-import offer (Get-MyCatchAuditLog -ImportSpill) is wired into the module: its helpers
# resolve, the new internal names stay out of the public surface, and the offer works with elevation mocked. No real
# elevation or prompt; ProgramData is redirected to a temp folder so the real catch-audit folder is never touched.

#Requires -Modules @{ModuleName='Pester'; ModuleVersion='5.0'}

using module dnstools

Describe 'Spill-import offer wiring' {

	BeforeAll {
		$script:SavedProgramData = $env:ProgramData
		$script:Root = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath ('DnsToolsSpill-' + [Guid]::NewGuid().ToString('N'))
		$null = New-Item -Path $script:Root -ItemType Directory -Force
		$env:ProgramData = $script:Root
		if ($env:ProgramData -ne $script:Root -or $env:ProgramData -like 'C:\ProgramData*')
		{throw 'ProgramData redirect did not take - refusing to run against the real catch-audit folder'}
		$script:Folder = Join-Path -Path $script:Root -ChildPath 'CatchAudit\Spill'
		# The module runs under strict mode and creates these globals lazily; seed the ones the read path touches.
		$script:SeededGlobals = @('MyCatchAuditLog', 'MyCatchAuditLogDropped', 'MyCatchAuditNoticeShown', 'MyCatchAuditUnpersisted', 'MyCatchAuditSpilled')
		foreach ($g in $script:SeededGlobals)
		{
			if (-not (Get-Variable -Name $g -Scope Global -ErrorAction SilentlyContinue))
			{Set-Variable -Name $g -Scope Global -Value $(if ($g -eq 'MyCatchAuditLog') { [System.Collections.Generic.List[PSCustomObject]]::new() } else { 0 })}
		}
		$script:Names = @('Request-MyCatchAuditSpillImport', 'Test-MyCatchAuditInteractive', 'Invoke-MyElevatedScript', 'Format-EscapedLiteral')
	}

	AfterAll {
		$env:ProgramData = $script:SavedProgramData
		foreach ($g in $script:SeededGlobals) { Remove-Variable -Name $g -Scope Global -ErrorAction SilentlyContinue }
		Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
	}

	It 'keeps the four new vendored names (and the spill helpers) out of the exported function set' {
		$exported = @((Get-Module -Name DnsTools).ExportedFunctions.Keys)
		foreach ($n in $script:Names + 'Import-MyCatchAuditSpill', 'Read-MyCatchAuditSpill', 'Test-MyAdminOnlyPath')
		{$exported | Should -Not -Contain $n -Because "$n is an internal helper"}
		$exported | Should -Contain 'Get-MyCatchAuditLog'
		$exported.Count | Should -Be 35
	}

	It 'declares every new internal name $false in the export table' {
		InModuleScope DnsTools {
			foreach ($n in 'Request-MyCatchAuditSpillImport', 'Test-MyCatchAuditInteractive', 'Invoke-MyElevatedScript', 'Format-EscapedLiteral')
			{
				$script:FunctionExportTable.ContainsKey($n) | Should -BeTrue -Because "$n needs an explicit entry"
				$script:FunctionExportTable[$n] | Should -BeFalse
			}
		}
	}

	It 'resolves every helper the -ImportSpill path needs inside the module' {
		InModuleScope DnsTools {
			foreach ($n in 'Request-MyCatchAuditSpillImport', 'Test-MyCatchAuditInteractive', 'Invoke-MyElevatedScript', 'Format-EscapedLiteral', 'Test-MyAdminOnlyPath', 'Import-MyCatchAuditSpill', 'Read-MyCatchAuditSpill', 'Test-MyCatchAuditElevated')
			{Get-Command -Name $n -CommandType Function -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty -Because "$n must resolve"}
		}
	}

	It '-ImportSpill with nothing pending prints one line and elevates nothing' {
		InModuleScope DnsTools {
			Mock Test-MyCatchAuditElevated { $false }
			Mock Invoke-MyElevatedScript { 0 }
			Mock Read-Host { 'y' }
			$info = Get-MyCatchAuditLog -ImportSpill 6>&1 3>$null
			Should -Not -Invoke Invoke-MyElevatedScript
			Should -Not -Invoke Read-Host
			@($info | Where-Object { $_ -is [Management.Automation.InformationRecord] }).Count | Should -BeLessOrEqual 1
		}
	}

	It '-ImportSpill with a pending entry resolves the helpers, asks once, and a no answer elevates nothing' {
		$null = New-Item -Path $script:Folder -ItemType Directory -Force
		$json = ([Ordered]@{ Id = 'abcd1234'; Timestamp = [DateTime]::UtcNow.ToString('o'); Source = 'test'; CallerLocation = 'Fn (x.ps1: line 1)'; ExceptionType = 'System.InvalidOperationException'; Message = 'boom'; ScriptName = 'x.ps1'; LineNumber = 7; ProcessId = 4242; UserName = 'someone'; MachineName = 'PC1'; IsTeardown = $false } | ConvertTo-Json -Compress)
		[IO.File]::WriteAllLines((Join-Path -Path $script:Folder -ChildPath 'Spill-alice-100.jsonl'), @($json))
		InModuleScope DnsTools {
			Mock Test-MyCatchAuditElevated { $false }
			Mock Test-MyCatchAuditInteractive { $true }
			Mock Test-MyAdminOnlyPath { $true }
			Mock Read-Host { 'n' }
			Mock Invoke-MyElevatedScript { 0 }
			Mock Write-MyCatchAudit { }
			$null = Get-MyCatchAuditLog -ImportSpill 6>$null 3>$null
			Should -Invoke Read-Host -Times 1 -Exactly
			Should -Not -Invoke Invoke-MyElevatedScript
		}
	}

	It '-ImportSpill answered yes runs the elevation helper once with a script that imports this module (mocked, no UAC)' {
		InModuleScope DnsTools {
			Mock Test-MyCatchAuditElevated { $false }
			Mock Test-MyCatchAuditInteractive { $true }
			Mock Test-MyAdminOnlyPath { $true }
			Mock Read-Host { 'y' }
			Mock Invoke-MyElevatedScript { 0 }
			Mock Write-MyCatchAudit { }
			$null = Get-MyCatchAuditLog -ImportSpill 6>$null 3>$null
			Should -Invoke Invoke-MyElevatedScript -Times 1 -Exactly -ParameterFilter { (@($ScriptLines) -join "`n") -match 'Import-MyCatchAuditSpill' -and (@($ScriptLines) -join "`n") -match 'DnsTools\.psd1' }
		}
	}
}
