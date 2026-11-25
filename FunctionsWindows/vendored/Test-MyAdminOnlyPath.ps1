# VENDORED from CommonScripts\0.2\FunctionsWindows\Test-MyAdminOnlyPath.ps1 by Sync-SharedUtilities [SHA256 DB5E2B448713747712D0CE545FD13894217BD8FDE507E6F2E017032CE86D5EFB] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
Function Test-MyAdminOnlyPath
{
	<#
		.SYNOPSIS
		$true only when no one but SYSTEM, Administrators and TrustedInstaller can change the file or replace it.

		.DESCRIPTION
		For code that is about to be run elevated. The file and every folder above it must be owned by a trusted
		account, must not be a link (junction or symbolic link), and must grant no write, delete, change-permissions or
		take-ownership right to anyone else (on the folders above: no right to delete or re-permission). Entries that only
		apply to new children are ignored. A missing file, a relative path or any doubt returns $false.
		The findings behind a $false come from Get-MyPathAclFinding with the AdminOnlyPath policy.

		.PARAMETER Path
		Full path of an existing file.

		.PARAMETER ExtraTrusted
		Further SIDs to trust (tests only).

		.EXAMPLE
		Test-MyAdminOnlyPath -Path 'C:\Program Files\PowerShell\Modules\DnsTools\0.8\Helpers\Update-RootHintsBaseline.ps1'

		.OUTPUTS
		[Bool]
	#>
	[CmdletBinding()]
	[OutputType([Bool])]
	Param (
		[Parameter(Mandatory)][AllowEmptyString()][String]$Path,
		[String[]]$ExtraTrusted = @()
	)

	Try
	{
		$Findings = @(Get-MyPathAclFinding -Path $Path -Policy (Get-MyAclPolicy -Name AdminOnlyPath) -PathType Leaf -ExtraTrusted $ExtraTrusted)
		Return ($Findings.Count -eq 0)
	}
	# SILENT-OK: the check answers $false (not admin-only) on any failure; a path check must never itself throw into its caller.
	Catch { $null = $_; Return $false }
}
