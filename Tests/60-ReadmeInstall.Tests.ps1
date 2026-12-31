# The install command in README.md: its release number matches the manifest, and the command itself installs, updates and leaves alone what it should.
# The command text is taken from the README and run on folders under TestDrive with a stand-in for the download: nothing is fetched or installed.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'A stand-in for the download, in one test scope.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Used by the stand-in inside the script block.')]
param()

Describe 'The install command in the README' {
	BeforeAll {
		$Root = Split-Path -Parent $PSScriptRoot
		$Manifest = @(Get-ChildItem -LiteralPath $Root -Filter '*.psd1' -File | Where-Object { Select-String -LiteralPath $_.FullName -Pattern '^\s*ModuleVersion\s*=' -Quiet })[0]
		$script:Name = $Manifest.BaseName
		$script:Data = Import-PowerShellDataFile -LiteralPath $Manifest.FullName
		$Readme = [System.IO.File]::ReadAllText((Join-Path $Root 'README.md')).Replace("`r`n", "`n")
		$script:Command = [regex]::Match($Readme, '(?s)```powershell\n(& \{\n.*?\n\})\n```').Groups[1].Value
		$script:Roots = "'C:\Program Files\PowerShell\Modules', 'C:\Program Files\WindowsPowerShell\Modules'"
		$script:AdminCheck = '-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'

		# Runs the README command on two folders of its own; $Admin stands for the answer of the administrator check.
		$script:Run = {
			Param ([String]$Base, [Bool]$Admin = $true, [Bool]$DownloadFails = $false)
			$Text = $script:Command.Replace($script:Roots, ("'{0}\ps7', '{0}\ps5'" -f $Base)).Replace($script:AdminCheck, $(if ($Admin) { '$false' } else { '$true' }))
			$ModuleName = $script:Name; $Release = $script:Data.PrivateData.Release
			function Invoke-WebRequest
			{
				Param ([Parameter(Position = 0)][String]$Uri, [String]$OutFile, [Switch]$UseBasicParsing)
				$null = $UseBasicParsing
				$script:Asked += $Uri
				if ($DownloadFails) { throw 'the download failed' }
				$Pack = Join-Path $Base ('pack-' + [Guid]::NewGuid().ToString('N'))
				$Folder = New-Item -ItemType Directory -Path (Join-Path $Pack ('{0}-{1}' -f $ModuleName, $Release))
				Set-Content -LiteralPath (Join-Path $Folder.FullName ($ModuleName + '.psd1')) -Value ("@{{`n`tRelease = '{0}'`n}}" -f $Release)
				Compress-Archive -Path $Folder.FullName -DestinationPath $OutFile
			}
			$script:Asked = @()
			. ([ScriptBlock]::Create($Text)) 3>&1
		}
		$script:NewBase = { $B = Join-Path (Get-Item -LiteralPath $TestDrive).FullName ([Guid]::NewGuid().ToString('N')); $null = New-Item -ItemType Directory -Path "$B\ps7", "$B\ps5"; $B }
		$script:Installed = { Param ($Base, $Ps) Join-Path $Base ('{0}\{1}\{2}' -f $Ps, $script:Name, $script:Data.ModuleVersion) }
	}

	It 'the manifest has a release number that belongs to the module version, and the README names the same one' {
		$script:Data.PrivateData.Release | Should -Match ('^{0}\.\d+$' -f [regex]::Escape($script:Data.ModuleVersion))
		$script:Command | Should -Match ([regex]::Escape("`$name = '$($script:Name)'; `$release = '$($script:Data.PrivateData.Release)'; `$version = '$($script:Data.ModuleVersion)'"))
	}
	It 'the texts that this test replaces are in the command' {
		$script:Command.Contains($script:Roots) | Should -BeTrue
		$script:Command.Contains($script:AdminCheck) | Should -BeTrue
	}
	It 'changes nothing in a window that is not elevated' {
		$B = & $script:NewBase
		(& $script:Run $B $false) -join ' ' | Should -Match 'Nothing was installed'
		@(Get-ChildItem -LiteralPath $B -Recurse -File).Count | Should -Be 0
		$script:Asked.Count | Should -Be 0
	}
	It 'installs into both folders, and a second run downloads nothing' {
		$B = & $script:NewBase
		$null = & $script:Run $B
		foreach ($Ps in 'ps7', 'ps5')
		{
			Test-Path -LiteralPath (Join-Path (& $script:Installed $B $Ps) ($script:Name + '.psd1')) | Should -BeTrue
			@(Get-ChildItem -LiteralPath (Join-Path $B $Ps)).Name | Should -Be $script:Name
		}
		(& $script:Run $B) -join ' ' | Should -Match 'already has release'
		$script:Asked.Count | Should -Be 0
	}
	It 'replaces an older release, <Case>' -ForEach @(@{ Case = 'with a release line'; Line = "`tRelease = '0.0.1'" }, @{ Case = 'without one'; Line = '' }) {
		$B = & $script:NewBase
		$Old = & $script:Installed $B 'ps7'
		$null = New-Item -ItemType Directory -Path $Old
		Set-Content -LiteralPath (Join-Path $Old ($script:Name + '.psd1')) -Value ("@{{`n{0}`n}}" -f $Line)
		Set-Content -LiteralPath (Join-Path $Old 'gone.ps1') -Value 'old'
		$null = & $script:Run $B
		Test-Path -LiteralPath (Join-Path $Old 'gone.ps1') | Should -BeFalse
		Get-Content -LiteralPath (Join-Path $Old ($script:Name + '.psd1')) -Raw | Should -Match ([regex]::Escape($script:Data.PrivateData.Release))
		@(Get-ChildItem -LiteralPath (Join-Path $B 'ps7')).Name | Should -Be $script:Name
	}
	It 'keeps the installed release when the download fails' {
		$B = & $script:NewBase
		$Old = & $script:Installed $B 'ps7'
		$null = New-Item -ItemType Directory -Path $Old
		Set-Content -LiteralPath (Join-Path $Old 'kept.ps1') -Value 'old'
		{ & $script:Run $B $true $true } | Should -Throw '*the download failed*'
		Test-Path -LiteralPath (Join-Path $Old 'kept.ps1') | Should -BeTrue
	}
}
