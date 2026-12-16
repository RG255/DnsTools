# VENDORED from CommonScripts\0.2\Functions\Test-MyCatchAuditInteractive.ps1 by Sync-SharedUtilities [SHA256 88A1C91149B6F21BF17A9D2DBF224216E76CE7A17AAF078040A4E79E1605ED69] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
Function Test-MyCatchAuditInteractive
{
	<#
		.SYNOPSIS
		Internal: $true when this process is an interactive console where a person can answer a prompt.

		.DESCRIPTION
		2026-11-24. The one place the question "may I ask the user something?" is answered for the catch-audit spill
		import offer (Request-MyCatchAuditSpillImport), so a test can mock it. $false when the session is not user
		interactive, input is redirected, the host is a remoting host, or the process was started with -NonInteractive.
		Never throws: any failure answers $false (the safe answer - nothing is asked, nothing is elevated).

		Not exported - internal plumbing.

		.OUTPUTS
		[Bool]
	#>
	[CmdletBinding()]
	[OutputType([Bool])]
	Param ()

	Try
	{
		If (-not [Environment]::UserInteractive) { Return $false }
		If ([Console]::IsInputRedirected) { Return $false }
		If ($Host.Name -eq 'ServerRemoteHost') { Return $false }
		ForEach ($Arg in [Environment]::GetCommandLineArgs())
		{ If ($Arg -match '^[-/](noni|NonInteractive)') { Return $false } }
		Return $true
	}
	# SILENT-OK: any failure to tell answers $false, the safe answer (no prompt, no elevation); asking whether we may ask must never itself fail.
	Catch { $null = $_; Return $false }
}
