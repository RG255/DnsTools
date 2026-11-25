function Update-DnsRootHintsFile
{
	<#
		.SYNOPSIS
		Refreshes the protected (admin-only) root-hints baseline from named.root, elevating once.

		.DESCRIPTION
		The iterative resolver bootstraps from RootServerAddresses, loaded the first time they are needed (importing the
		module makes no network request) from a live, TLS-verified fetch of named.root (it falls back to the shipped
		baseline when offline). This command updates that
		baseline in the deployed module folder(s). Those folders are admin-only, so it elevates once
		(Start-Process -Verb RunAs) to run Helpers\Update-RootHintsBaseline.ps1 from the deployed module
		folder. That script downloads named.root itself over HTTPS, checks every name and address, and writes
		the baseline only if everything passes. Nothing is passed to it.

		The elevated script is only started when the module folder and the script are writable by administrators
		alone. A copy loaded from a folder that standard users can write to (a source tree, for example) is not
		elevated: the command says so and changes nothing. Deploy the module (its pre-deploy step refreshes the
		baseline) and run this command from the deployed copy.

		Declining the UAC prompt, or running where elevation is unavailable, is NOT treated as an error:
		nothing is written and the session keeps using the root hints it already loaded.

		.PARAMETER Refresh
		Accepted for compatibility. The elevated script always downloads a fresh named.root, so it changes nothing.

		.EXAMPLE
		Update-DnsRootHintsFile
		Downloads and validates named.root and saves it to the protected baseline (one UAC prompt).
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Persists the root hints to the protected baseline - the verb is the purpose, and declining the UAC prompt is already handled as a non-error no-op.')]
	[CmdletBinding()]
	param(
		[Switch]$Refresh
	)

	$null = $Refresh

	$modRoot    = Split-Path -Path $PSScriptRoot -Parent
	$scriptPath = Join-Path -Path $modRoot -ChildPath 'Helpers\Update-RootHintsBaseline.ps1'

	# Elevate only a script that nobody but administrators can change.
	if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf))
	{Write-Warning -Message ('Root hints baseline not updated: the update script is missing ({0}).' -f $scriptPath); return}
	if (-not (Test-AdminOnlyPath -Path $scriptPath))
	{
		Write-Warning -Message ('Root hints baseline not updated: this copy of DnsTools is in a folder that standard users can write to ({0}), so it is not run elevated. Deploy the module (its pre-deploy step refreshes the baseline) and run Update-DnsRootHintsFile from the deployed copy.' -f $modRoot)
		return
	}

	# Baseline(s) the script will write, only to report the count: this module's Helpers folder plus the sibling
	# edition's when present (the script derives the same list from its own location).
	$targets = [System.Collections.Generic.List[string]]::new()
	$targets.Add((Join-Path -Path $modRoot -ChildPath 'Helpers\RootHints-Cache.xml'))
	$sibRoot = $null
	if ($modRoot -match '\\PowerShell\\Modules\\')
	{$sibRoot = $modRoot -replace '\\PowerShell\\Modules\\', '\WindowsPowerShell\Modules\'}
	elseif ($modRoot -match '\\WindowsPowerShell\\Modules\\')
	{$sibRoot = $modRoot -replace '\\WindowsPowerShell\\Modules\\', '\PowerShell\Modules\'}
	if ($sibRoot -and (Test-Path -LiteralPath (Join-Path -Path $sibRoot -ChildPath 'Helpers')))
	{$targets.Add((Join-Path -Path $sibRoot -ChildPath 'Helpers\RootHints-Cache.xml'))}

	# Full path to the in-box Windows PowerShell, never a PATH search. One string, so the quoted path survives the space in "Program Files".
	$hostExe  = Join-Path -Path ([System.Environment]::GetFolderPath('System')) -ChildPath 'WindowsPowerShell\v1.0\powershell.exe'
	$argument = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}"' -f $scriptPath
	try
	{
		$proc = Start-Process -FilePath $hostExe -Verb RunAs -WindowStyle Hidden -PassThru -Wait -ArgumentList $argument -ErrorAction Stop
		if ($proc.ExitCode -eq 0)
		{
			Write-Host ('Root hints baseline updated ({0} location(s)).' -f $targets.Count) -ForegroundColor Green
			$script:DnsRootHintsBaselineDiffers = $false
		}
		else
		{Write-Warning -Message ('Elevated write returned exit code {0} - baseline may not have been updated.' -f $proc.ExitCode)}
	}
	catch
	{
		# UAC declined or elevation unavailable - explicitly NOT an error, by design.
		Write-Host 'Root hints baseline not updated (elevation was declined or unavailable).' -ForegroundColor DarkGray
	}
}
