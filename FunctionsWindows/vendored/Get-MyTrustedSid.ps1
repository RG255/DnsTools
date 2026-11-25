# VENDORED from CommonScripts\0.2\FunctionsWindows\Get-MyTrustedSid.ps1 by Sync-SharedUtilities [SHA256 EC52193A9F6A7A37631908E09C48D425B3F11E5B657D1A7B7357999D36C4F11A] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
Function Get-MyTrustedSid
{
	<#
		.SYNOPSIS
		Returns the SIDs that may hold write rights on an admin-only path: SYSTEM, Administrators, TrustedInstaller and CREATOR OWNER.

		.DESCRIPTION
		The single trusted-principal list of the admin-only path / ACL checks (Get-MyAclFinding and the Test-MyAdminOnly*
		wrappers). Well-known SIDs only, never account names, so it is the same on every Windows language.
		CREATOR OWNER (S-1-3-0) is a template that new child items replace with their real owner, so it never names a
		principal on the item itself.

		.PARAMETER Extra
		Further SIDs to treat as trusted for one call (a test that cannot become Administrators passes the current user).

		.OUTPUTS
		[String[]] SID strings.
	#>
	[CmdletBinding()]
	[OutputType([String[]])]
	Param ([String[]]$Extra = @())

	Try
	{
		Return @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0') + @($Extra | Where-Object { $_ })
	}
	Catch { Throw ('Get-MyTrustedSid: {0}' -f $_.Exception.Message) }
}
