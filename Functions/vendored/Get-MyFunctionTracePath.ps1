# VENDORED from CommonScripts\0.2\Functions\Get-MyFunctionTracePath.ps1 by Sync-SharedUtilities [SHA256 A9FAE4ED15B9DC7DB98910A08A349C036F9C5C34C4ECF1F0564AE44966A892FE] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
Function Get-MyFunctionTracePath
{
	<#
		.SYNOPSIS
		Internal: resolves the shared, cross-process, cross-module function-trace log path, creating its
		folder if necessary.

		.DESCRIPTION
		2026-09-15. Mirrors Get-MyCatchAuditPersistPath.ps1's exact shape - one shared file for every
		module on the machine, under $env:ProgramData (not %LOCALAPPDATA%) because function tracing spans
		both elevated and non-elevated processes, sometimes under genuinely different accounts (a NamedPipe
		elevated server is a separate process from its GUI/CLI caller) - unlike a per-user path, this
		location is the same file regardless of which account writes to it.

		Not exported - internal plumbing shared by Write-MyFunctionTrace (writer) and Get-MyError's
		trace-mirroring addition (writer), so both agree on exactly one path with no risk of drift between
		a hand-typed copy in each.

		The folder-creation catch below is deliberately silent, same reasoning as
		Get-MyCatchAuditPersistPath's own: best-effort, genuinely benign either way, and every actual
		caller already handles a still-missing folder correctly on its own (Add-Content failing against a
		missing folder surfaces one level up, at the caller, which already has its own recursion-safe
		error handling).

		2026-09-20: when $env:MyFunctionTraceSessionId is set (Enable-MyFunctionTrace now sets one) the file
		is FunctionTrace-Session-<Id>.log, one per PowerShell window, and a NamedPipe client and its own
		elevated server share it via the id. With no id set it is the shared FunctionTrace.log.

		.OUTPUTS
		[String] full path to the log file (the file itself may not exist yet - callers create it by
		writing, per Add-Content's normal behaviour).
	#>
	[CmdletBinding()]
	[OutputType([String])]
	Param ()

	$Private:_folder = Join-Path -Path $env:ProgramData -ChildPath 'FunctionTrace'
	# The folder must be a plain directory: a link or junction there (pre-created by an ordinary user) would redirect an elevated writer.
	# When it is not, the returned path has an illegal character in its folder part, so a write fails like a missing folder does and
	# nothing is ever written through the link (readers see "nothing captured"). A missing folder is created, then re-checked.
	# Process-wide state (initialised here so callers under Set-StrictMode never read an unset variable).
	ForEach ($Private:_v in @{ MyLogFolderTrusted = @{}; MyLogFolderRefused = $false; MyLogFolderTestHook = $null; MyLogIsElevated = $null }.GetEnumerator()) { If (-not (Test-Path -LiteralPath ('Variable:\Script:' + $Private:_v.Key))) { Set-Variable -Name $Private:_v.Key -Scope Script -Value $Private:_v.Value -WhatIf:$false -Confirm:$false } }
	# (.NET attribute reads: they describe the link itself, never follow it, and do not depend on cmdlets.)
	$Private:_attr = $null
	Try { $Private:_attr = [System.IO.File]::GetAttributes($Private:_folder) }
	# SILENT-OK: an unreadable or missing folder is the "missing" case handled right below.
	Catch { $Private:_attr = $null }
	If ($null -eq $Private:_attr)
	{
		Try { $null = New-Item -Path $Private:_folder -ItemType Directory -Force -WhatIf:$false -Confirm:$false -ErrorAction Stop }
		# SILENT-OK: best-effort folder creation - see this function's own .DESCRIPTION.
		Catch { $null = $_ }
		Try { $Private:_attr = [System.IO.File]::GetAttributes($Private:_folder) }
		# SILENT-OK: still missing after the create attempt: the write fails like any missing folder, as before.
		Catch { $Private:_attr = $null }
	}
	$Private:_bad = ($null -ne $Private:_attr -and (-not ($Private:_attr -band [System.IO.FileAttributes]::Directory) -or ($Private:_attr -band [System.IO.FileAttributes]::ReparsePoint)))
	# Check-then-write race: the link check above is only stable when nobody else can replace the folder. An ELEVATED process
	# therefore also requires the folder to be owned by SYSTEM/Administrators/TrustedInstaller (the owner of a folder can swap it for a
	# link; Deploy-Modules and Protect-MyFunctionTraceFolder set that owner). A trusted verdict is cached per process; a non-elevated
	# process skips this (it cannot be redirected into anything it could not already write). Unreadable owner = refuse.
	If (-not $Private:_bad -and $null -ne $Private:_attr)
	{
		$Private:_hook = $Script:MyLogFolderTestHook
		$Private:_elev = $false
		If ($Private:_hook -and $Private:_hook.ContainsKey('Elevated')) { $Private:_elev = [Bool]$Private:_hook['Elevated'] }
		Else
		{
			If ($null -eq $Script:MyLogIsElevated) { $Script:MyLogIsElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
			$Private:_elev = [Bool]$Script:MyLogIsElevated
		}
		If ($Private:_elev -and ($Private:_hook -or -not $Script:MyLogFolderTrusted -or -not $Script:MyLogFolderTrusted.ContainsKey($Private:_folder)))
		{
			$Private:_owner = $null
			Try
			{
				If ($Private:_hook -and $Private:_hook.ContainsKey('OwnerSid')) { $Private:_owner = [String]$Private:_hook['OwnerSid'] }
				Else { $Private:_owner = (Get-Acl -LiteralPath $Private:_folder -ErrorAction Stop).GetOwner([Security.Principal.SecurityIdentifier]).Value }
			}
			# SILENT-OK: an unreadable owner is judged untrusted (fails closed) just below.
			Catch { $Private:_owner = $null }
			If ($Private:_owner -in 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
			{
				If (-not $Private:_hook) { If (-not $Script:MyLogFolderTrusted) { $Script:MyLogFolderTrusted = @{} }; $Script:MyLogFolderTrusted[$Private:_folder] = $true }
			}
			Else { $Private:_bad = $true }
		}
	}
	If ($Private:_bad)
	{
		If (-not $Script:MyLogFolderRefused) { $Script:MyLogFolderRefused = $true; Write-Warning -Message ('Function-trace folder {0} is a link, not a folder, or (elevated) not owned by Administrators/SYSTEM: not writing there.' -f $Private:_folder) }
		$Private:_folder = $Private:_folder + '|refused-link'
	}

	# 2026-09-20: one file per session id, so two PowerShell windows tracing at once do not interleave.
	# The id arrives from an environment variable (and, for an elevated NamedPipe server, from serialized
	# ServerClientParams), so it is reduced to safe filename characters first - it must never be able to
	# add a path separator or ".." to where this file lands. No id set = the shared file, as before.
	$Private:_id = ([String]$env:MyFunctionTraceSessionId) -replace '[^A-Za-z0-9_-]', ''
	If ($Private:_id.Length -gt 32) { $Private:_id = $Private:_id.Substring(0, 32) }
	$Private:_name = If ($Private:_id) { 'FunctionTrace-Session-{0}.log' -f $Private:_id } Else { 'FunctionTrace.log' }
	$Private:_file = Join-Path -Path $Private:_folder -ChildPath $Private:_name
	# An existing log that is itself a link is refused the same way.
	$Private:_fattr = $null
	Try { $Private:_fattr = [System.IO.File]::GetAttributes($Private:_file) }
	# SILENT-OK: no log file yet is the normal case.
	Catch { $Private:_fattr = $null }
	If ($null -ne $Private:_fattr -and ($Private:_fattr -band [System.IO.FileAttributes]::ReparsePoint))
	{ $Private:_file = (Join-Path -Path ($Private:_folder + '|refused-link') -ChildPath $Private:_name) }
	$Private:_file
}
