# ============================================================
# Module paths / identity
# ============================================================

$ModuleScriptRoot = $PSScriptRoot
# The name comes from this module file (DnsTools.psm1), not from the folder it sits in, so a clone in a folder with
# another name or a flat layout (no version folder) still resolves DnsTools.psd1 and the right variable/log names.
$ModuleName       = [System.IO.Path]::GetFileNameWithoutExtension($(if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }))
$PSD1Path         = Join-Path -Path $ModuleScriptRoot -ChildPath ('{0}.psd1' -f $ModuleName)

# ============================================================
# 1. Support functions
# ============================================================

# never traced: runs during module import, before Write-MyFunctionTrace is loaded.
function Get-Psd1Data
{
	[CmdletBinding()]
	[OutputType([Hashtable])]
	param(
		[Parameter(Mandatory)]
		[Microsoft.PowerShell.DesiredStateConfiguration.ArgumentToConfigurationDataTransformation()]
		[Hashtable] $PathToPsd1file
	)
	$PathToPsd1file
}

# never traced: runs during module import, before Write-MyFunctionTrace is loaded.
function Initialize-Folder
{
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)]
		[Array] $Folders
	)

	foreach ($Item in $Folders)
	{
		$Path = Join-Path -Path $ModuleScriptRoot -ChildPath $Item
		if (-not (Test-Path -Path $Path))
		{$null = New-Item -Path $Path -ItemType Directory}
	}
}

# never traced: runs during module import, before Write-MyFunctionTrace is loaded.
function Publish-MyEnvironment
{
	[CmdletBinding()]
	param(
		[String] $Option = $null
	)

	foreach ($Item in ($PSD1Data.PrivateData.ModuleVars[$Option].keys | Sort-Object))
	{
		$FilePath = Join-Path -Path $ModuleScriptRoot -ChildPath ('Functions{0}\{1}' -f $Option, $PSD1Data.PrivateData.ModuleVars[$Option][$Item]) -ErrorAction Stop
		If (Test-Path -Path $FilePath)
		{
			# Dot-source the DefineVariables file to load its variables
			. $FilePath
		}
	}

	if ($MyCustomXML = Get-ChildItem -Path (Join-Path $ModuleScriptRoot -ChildPath ('Functions{0}\Define-CustomXML.ps1' -f $Option)) -ErrorAction Ignore)
	{
		foreach ($Item in ($MyCustomXML.FullName | Sort-Object))
		{. $Item}
	}
}

# never traced: runs during module import, before Write-MyFunctionTrace is loaded.
function Publish-CustomXML
{
	foreach ($Item in ($MyCustomXML.GetEnumerator() | Sort-Object -Property key).Name)
	{
		$XMLItem = Join-Path -Path $ModuleScriptRoot -ChildPath ('Functions{0}\{1}' -f $Option, $MyCustomXML[$Item].file)
		if (Test-Path -Path $XMLItem)
		{
			switch ($MyCustomXML[$Item].Action) {
				'Update-FormatData'
				{
					switch ($MyCustomXML[$Item].Option) {
						'Prependpath'
						{Update-FormatData -PrependPath $XMLItem -ErrorAction Stop}
						'Appendpath'
						{Update-FormatData -AppendPath  $XMLItem -ErrorAction Stop}
					}
				}
				default
				{"Unknown item in `$MyCustomXML: [$Item] Option: [$($MyCustomXML[$Item].Option)]" | Write-Warning}
			}
		}
	}
}

# never traced: runs during module import, before Write-MyFunctionTrace is loaded.
Function Publish-Variable
{
	<#
			.SYNOPSIS
			Takes the definitions in $Variables and processes them into the variables defined.

			.DESCRIPTION
			As Above

			.EXAMPLE
			Publish-Variable is called from the file Define-Variables.ps1 which is executed as part
			of this psm1 file when the module is initialised.

			.EXAMPLE
			Publish-Variable -Variables $MyVars
	#>
	Param ([hashtable]$Variables)
	Try
	{
		ForEach ($VarSet in ($Variables.GetEnumerator() | Sort-Object -Property key).Name)
		{
			ForEach ($Item in ($Variables[$VarSet].GetEnumerator() | Sort-Object -Property key).Name)
			{
				$Params = @{
					Name   = $null
					Value  = $null
					Option = $null
					Scope  = $null
				}
				If (Test-Path -Path ('Variable:{0}:{1}' -f $Variables[$VarSet][$Item].Scope, $Item))
				{
					$Params = @{
						Name  = $Item
						Scope = $Variables[$VarSet][$Item].Scope
					}
					If ($Params.Scope -inotmatch $VOConstant)
					{Remove-Variable @Params -Force -WhatIf:$false}
				}
				$Params = @{
					Name   = $Item
					Value  = $Variables[$VarSet][$Item].Value
					Option = $Variables[$VarSet][$Item].Option
					Scope  = $Variables[$VarSet][$Item].Scope
				}
				# -WhatIf:$false on BOTH this and the Remove-Variable above (2026-09-27; same defect found live
				# in NamedPipe 0.15 and fixed across every live module the same day). New-Variable and
				# Remove-Variable honour ShouldProcess, so they inherit $WhatIfPreference - which is set for the
				# WHOLE SCOPE, including everything downstream, as soon as any caller runs a
				# SupportsShouldProcess script with -WhatIf. The module then IMPORTS BUT DOES NOT INITIALISE:
				# every variable skipped, Export-ModuleMember throwing on each missing one, and the failure
				# finally surfacing as a bogus "X is not recognized" - a half-loaded module masquerading as a
				# missing function.
				#
				# Creating a module's OWN internal variables at import time is not a user-visible state change
				# that -WhatIf should ever preview.
				#
				# EDIT THIS TAIL, NOT DnsTools.psm1 - that file is GENERATED by Helpers\GenPsm1File.ps1, and a
				# hand-edit there is silently lost on the next regeneration.
				New-Variable @Params -ErrorAction Stop -WhatIf:$false
				Export-ModuleMember -Variable $Item -ErrorAction Stop
				# VInfoOn does not exist yet while the first variables are created. Test first (strict-mode safe, normal scope
				# chain): a failed Get-Variable is recorded in $Error even with SilentlyContinue.
				$InfoOn = $false
				If (Test-Path -LiteralPath 'Variable:\VInfoOn') { $InfoOn = Get-Variable -Name VInfoOn -ValueOnly }
				If ($InfoOn -eq $true)
				{
					$Msg = 'Variable:[{0}] created Value: [{1}]' -f $Item, $Params.Value
					Write-Information -MessageData $Msg -InformationAction Continue
				}
			}
		}
	}
	Catch
	{
		# A variable that cannot be created must stop the import, not leave the module half-loaded.
		throw ('Module [{0}]: variable [{1}] could not be created or exported: {2}' -f $ModuleName, $Item, $_.Exception.Message)
	}
}

# ============================================================
# 2. MAIN MODULE INITIALIZATION
# ============================================================

try
{
	Initialize-Folder -Folders @(
		'Classes\BinaryInfrastructure',
		'Classes\Core',
		'Classes\Basic',
		'Classes\DNSSEC',
		'Classes\Resource',
		'Classes\EDNS-OPT',
		'Classes\DNS',
		'Classes\Transport',
		'Helpers',
		'Functions',
		'FunctionsLinux',
		'FunctionsWindows',
		'FunctionsMacOS'
	)

	$PSD1Data = Get-Psd1Data -PathToPsd1file ('{0}' -f $PSD1Path)

	# Root-hints session state (populated on first use by Get-DnsRootServerAddress via Helpers\Get-RootHints.ps1;
	# initialised here so it is always defined under Set-StrictMode). Import itself makes no network request.
	$script:DnsRootHintsVerified        = $null
	$script:DnsRootHintsBaselineDiffers = $false
	$script:DnsRootHintsLoadAttempted   = $false

	Publish-MyEnvironment

	# Check if we should export all functions (for testing)
	$ExportAll = ($env:DNSTOOLS_EXPORT_ALL -eq '1')

	# Load common functions
	$VarDefFiles = @($PSD1Data.PrivateData.ModuleVars[''].Values)
	$Exclude = @('Define-CustomXML|\.zip$')
	$MyPath = (Join-Path -Path $ModuleScriptRoot -ChildPath ('Functions\*{0}' -f $StrExtPS1) -ErrorAction Stop)
	# Vendored shared-utility copies sit in their own 'vendored' subfolder
	# (changed 2026-09-13) for filesystem visibility - unioned in here so they go through the same
	# export-table logic below.
	$MyVendoredPath = (Join-Path -Path $ModuleScriptRoot -ChildPath ('Functions\vendored\*{0}' -f $StrExtPS1))
	$CommonFunctions = (@(Get-ChildItem -Path $MyPath -ErrorAction stop) + @(Get-ChildItem -Path $MyVendoredPath -ErrorAction SilentlyContinue) | Where-Object {$_.Name -inotmatch $Exclude -and $_.Name -notin $VarDefFiles} ) |
		Where-Object {$_.Name -inotmatch $Exclude}

	foreach ($Item in $CommonFunctions)
	{
		If ($FInfoOn)
		{
			$Msg = 'Processing Function:[{0}]' -f $Item.FullName
			Write-Information -MessageData $Msg -InformationAction Continue
		}
		. $Item.FullName
		if (-not (Get-Command $Item.BaseName -CommandType Function -ErrorAction SilentlyContinue))
		{Write-Host "Function [$($Item.BaseName)] was NOT created by file [$($Item.Name)]"}
		else
		{
			$funcName = $Item.BaseName
			# Export all if env var set, otherwise check export table
			$shouldExport = $ExportAll -or $true  # Default to export if not in table
			if (-not $ExportAll -and $script:FunctionExportTable -and $script:FunctionExportTable.ContainsKey($funcName))
			{$shouldExport = $script:FunctionExportTable[$funcName]}
			if ($shouldExport)
			{Export-ModuleMember -Function $funcName -ErrorAction Stop}
		}
	}

	# OS-specific functions 2=Windows 4=Linux 6=MacOS
	switch ([System.Environment]::OSVersion.Platform.value__) {
		2
		{
			Publish-MyEnvironment -Option 'Windows'
			$VarDefFiles = @($PSD1Data.PrivateData.ModuleVars['Windows'].Values)
			$Exclude = @('Define-CustomXML|{0}$' -f $StrExtZip)
			# Vendored Windows-only shared utilities (the admin-only path checks) sit in FunctionsWindows\vendored.
			$WinFunctions = (@(Get-ChildItem (Join-Path $ModuleScriptRoot -ChildPath 'FunctionsWindows\*.ps1')) + @(Get-ChildItem (Join-Path $ModuleScriptRoot -ChildPath 'FunctionsWindows\vendored\*.ps1') -ErrorAction SilentlyContinue)) |
				Where-Object {$_.Name -inotmatch $Exclude -and $_.Name -notin $VarDefFiles}

			foreach ($Item in $WinFunctions)
			{
				If ($FWInfoOn)
				{
					$Msg = 'Processing Function:[{0}]' -f $Item.FullName
					Write-Information -MessageData $Msg -InformationAction Continue
				}
				. $Item.FullName
				if (-not (Get-Command $Item.BaseName -CommandType Function -ErrorAction SilentlyContinue))
				{Write-Host "Function [$($Item.BaseName)] was NOT created by file [$($Item.Name)]"}
				else
				{
					$funcName = $Item.BaseName
					$shouldExport = $ExportAll -or $true
					if (-not $ExportAll -and $script:FunctionExportTable -and $script:FunctionExportTable.ContainsKey($funcName))
					{$shouldExport = $script:FunctionExportTable[$funcName]}
					if ($shouldExport)
					{Export-ModuleMember -Function $funcName -ErrorAction Stop}
				}
			}
		}
		4
		{
			Publish-MyEnvironment -Option 'Linux'
			$LinFunctions = Get-ChildItem (Join-Path $ModuleScriptRoot -ChildPath 'FunctionsLinux\*.ps1') |
				Where-Object {$_.Name -inotmatch $Exclude}

			foreach ($Item in $LinFunctions)
			{
				If ($FLInfoOn)
				{
					$Msg = 'Processing Function:[{0}]' -f $Item.FullName
					Write-Information -MessageData $Msg -InformationAction Continue
				}
				. $Item.FullName
				if (-not (Get-Command $Item.BaseName -CommandType Function -ErrorAction SilentlyContinue))
				{Write-Host "Function [$($Item.BaseName)] was NOT created by file [$($Item.Name)]"}
				else
				{
					$funcName = $Item.BaseName
					$shouldExport = $ExportAll -or $true
					if (-not $ExportAll -and $script:FunctionExportTable -and $script:FunctionExportTable.ContainsKey($funcName))
					{$shouldExport = $script:FunctionExportTable[$funcName]}
					if ($shouldExport)
					{Export-ModuleMember -Function $funcName -ErrorAction Stop}
				}
			}
		}
		6
		{
			Publish-MyEnvironment -Option 'MacOS'
			$MacFunctions = Get-ChildItem (Join-Path $ModuleScriptRoot -ChildPath 'FunctionsMacOS\*.ps1') |
				Where-Object {$_.Name -inotmatch $Exclude}

			foreach ($Item in $MacFunctions)
			{
				If ($FMInfoOn)
				{
					$Msg = 'Processing Function:[{0}]' -f $Item.FullName
					Write-Information -MessageData $Msg -InformationAction Continue
				}
				. $Item.FullName
				if (-not (Get-Command $Item.BaseName -CommandType Function -ErrorAction SilentlyContinue))
				{Write-Host "Function [$($Item.BaseName)] was NOT created by file [$($Item.Name)]"}
				else
				{
					$funcName = $Item.BaseName
					$shouldExport = $ExportAll -or $true
					if (-not $ExportAll -and $script:FunctionExportTable -and $script:FunctionExportTable.ContainsKey($funcName))
					{$shouldExport = $script:FunctionExportTable[$funcName]}
					if ($shouldExport)
					{Export-ModuleMember -Function $funcName -ErrorAction Stop}
				}
			}
		}
		default
		{throw 'Operating System Unknown'}
	}

}
catch
{
	Write-Warning "Module initialization failed: $($_.Exception.Message)"
	throw "Unable to initialise module: $ModuleName"
}
