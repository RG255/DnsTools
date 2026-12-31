# VENDORED from CommonScripts\0.2\Functions\Get-MyCatchAuditPersistPath.ps1 by Sync-SharedUtilities [SHA256 7F329E94FA5AC997156E0C396B2ED5F151860E73AE6EC4FEC8911FA7044F63F2] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
Function Get-MyCatchAuditPersistPath
{
	<#
		.SYNOPSIS
		Internal: resolves the shared, cross-process, cross-module PERSISTED catch-audit log path,
		creating its folder if necessary.

		.DESCRIPTION
		2026-09-10. $Global:MyCatchAuditLog (see Write-MyCatchAudit) is pure in-memory state - closing
		the window, or the process crashing, loses it completely with no trace. This adds a durable
		on-disk mirror so nothing caught is ever lost just because nobody happened to check before the
		process ended. One shared file for every module on the machine, matching Write-MyCatchAudit's
		own "one shared trail across every module in the process" reasoning - just extended across
		process lifetimes too.

		Location: $env:ProgramData\CatchAudit\CatchAudit.jsonl - ProgramData because catch-audit calls
		happen from both elevated and non-elevated processes (sometimes under genuinely different
		accounts - see the whole AdminAccess/separate-elevation-account thread in VHDTools), and unlike
		a per-user path (%LOCALAPPDATA%) this location is the same file regardless of which account
		writes to it. Matches the existing convention for other shared, cross-account module state
		(VHDTools' Settings.psd1, VaultTools' KeyVault) - both already live under $env:ProgramData.

		Format: JSON Lines (one compact JSON object per line, append-only) - crash-safe by construction
		(never a read-modify-write of the whole file, so a write in progress at the moment of a crash
		can corrupt at most the one line being appended, never anything already durable), and trivially
		parseable a line at a time.

		Not exported - internal plumbing shared by Write-MyCatchAudit (writer),
		Get-MyCatchAuditLog -Persisted (reader), Clear-MyCatchAuditLog (archiver), and
		Show-MyCatchAuditPendingNotice (module-init check), so all four agree on exactly one path with
		no risk of drift between a hand-typed copy in each.

		The folder-creation catch below is deliberately silent and NOT routed through
		Write-MyCatchAudit: folder creation is best-effort and genuinely benign either way - this
		function still returns the path exactly as it would on success, and every actual caller already
		handles that outcome correctly on its own (Write-MyCatchAudit's own persist Try/Catch will then
		hit Add-Content failing against the missing folder and report THAT, with its own call-stack
		recursion guard; every reader already treats "file not found" as "nothing captured yet", which
		is exactly true here). Nothing is lost by staying silent at this one specific point - the
		failure surfaces one level up regardless.

		.OUTPUTS
		[String] full path to the JSONL file (the file itself may not exist yet - callers create it by
		writing, per Add-Content's normal behaviour).
	#>
	[CmdletBinding()]
	[OutputType([String])]
	Param ()

	$Private:_folder = Join-Path -Path $env:ProgramData -ChildPath 'CatchAudit'
	# The folder must be a plain directory (see Get-MyFunctionTracePath): a link or junction is refused by returning a path with an
	# illegal character in its folder part, so a write fails like a missing folder does and nothing goes through the link.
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
		# SILENT-OK: best-effort folder creation, deliberately NOT routed through Write-MyCatchAudit -
		# see this function's own .DESCRIPTION for the full reasoning (every caller already handles a
		# still-missing folder correctly on its own; nothing is lost by staying silent here).
		Catch { $null = $_ }
		Try { $Private:_attr = [System.IO.File]::GetAttributes($Private:_folder) }
		# SILENT-OK: still missing after the create attempt: the write fails like any missing folder, as before.
		Catch { $Private:_attr = $null }
	}
	$Private:_bad = ($null -ne $Private:_attr -and (-not ($Private:_attr -band [System.IO.FileAttributes]::Directory) -or ($Private:_attr -band [System.IO.FileAttributes]::ReparsePoint)))
	# Check-then-write race (see Get-MyFunctionTracePath): an ELEVATED process also requires the folder to be owned by
	# SYSTEM/Administrators/TrustedInstaller; the trusted verdict is cached per process; unreadable owner = refuse.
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
		If (-not $Script:MyLogFolderRefused) { $Script:MyLogFolderRefused = $true; Write-Warning -Message ('Catch-audit folder {0} is a link, not a folder, or (elevated) not owned by Administrators/SYSTEM: not writing there.' -f $Private:_folder) }
		$Private:_folder = $Private:_folder + '|refused-link'
	}
	$Private:_file = Join-Path -Path $Private:_folder -ChildPath 'CatchAudit.jsonl'
	$Private:_fattr = $null
	Try { $Private:_fattr = [System.IO.File]::GetAttributes($Private:_file) }
	# SILENT-OK: no log file yet is the normal case.
	Catch { $Private:_fattr = $null }
	If ($null -ne $Private:_fattr -and ($Private:_fattr -band [System.IO.FileAttributes]::ReparsePoint))
	{ $Private:_file = Join-Path -Path ($Private:_folder + '|refused-link') -ChildPath 'CatchAudit.jsonl' }
	$Private:_file
}
