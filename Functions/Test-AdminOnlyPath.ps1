function Test-AdminOnlyPath
{
	<#
		.SYNOPSIS
		Returns $true when only administrators (SYSTEM, Administrators, TrustedInstaller) can change a file.

		.DESCRIPTION
		Internal check used before a file is run elevated; a thin adapter over the shared Test-MyAdminOnlyPath (vendored
		from the shared utilities). The file and every folder above it must be owned by a trusted account, must not be
		a link (junction or symbolic link) at any level, and must grant no change right to anyone else: on the file,
		write, append, delete, change-permissions or take-ownership; on a folder, delete-children, delete,
		change-permissions or take-ownership. Rights that only apply to new child items are ignored. A missing path,
		any doubt or error returns $false.

		.PARAMETER Path
		Full path of an existing file.

		.EXAMPLE
		Test-AdminOnlyPath -Path 'C:\Program Files\PowerShell\Modules\DnsTools\0.9\Helpers\Update-RootHintsBaseline.ps1'
		Returns $true for a normal deployed copy and $false for a copy under a folder that standard users can write to.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory)]
		[string]$Path
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{return [bool](Test-MyAdminOnlyPath -Path $Path)}
	catch
	{
		Write-MyCatchAudit -Source 'Test-AdminOnlyPath: could not read the permissions - treating the path as NOT admin-only' -ErrorRecord $_
		return $false
	}
}