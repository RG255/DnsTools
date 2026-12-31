# VENDORED from CommonScripts\0.2\Functions\Get-MyCatchAuditSpillPath.ps1 by Sync-SharedUtilities [SHA256 5381D09484C5EF32EF10B49C5C024F943D8D1B97A75BA9711E43BD546A2AA5BE] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
Function Get-MyCatchAuditSpillPath
{
	<#
		.SYNOPSIS
		Internal: resolves the catch-audit SPILL folder (or this process's spill file inside it).

		.DESCRIPTION
		2026-11-08. The persisted catch-audit log (see Get-MyCatchAuditPersistPath) is created by whichever process
		writes first; once an elevated process has created it, an ordinary process is denied. Such an entry used to
		be queued in memory only and was lost when the process ended without relaying it. Write-MyCatchAudit now
		writes it IMMEDIATELY to a spill file in a folder that anything can add a file to:

		    <ProgramData>\CatchAudit\Spill\Spill-<user>-<PID>.jsonl

		ProgramData and not %LOCALAPPDATA%, because the elevation account is often a different account from the
		daily one, so an elevated process cannot see the daily user's profile. One file per process (user + PID) so
		writers never collide. The folder's ACL is the FunctionTrace pattern (see Protect-MyCatchAuditSpillFolder):
		Users may list it and add a file, nothing more; each writer owns, and so can modify, only its own files;
		SYSTEM and Administrators have full control. Deploy-Modules asserts it on every deploy.

		Spill files are IMPORTED into the persisted log by an elevated Get-MyCatchAuditLog,
		Show-MyCatchAuditSummary, Invoke-MyCatchAuditTriage or Deploy-Modules (Import-MyCatchAuditSpill).

		The folder-creation catch is deliberately silent and NOT routed through Write-MyCatchAudit (this runs inside
		Write-MyCatchAudit's own failure path): a missing folder simply makes the spill write fail, which the caller
		handles.

		Not exported - internal plumbing shared by the writer, reader, importer and the ACL helper so they agree on
		one path.

		.PARAMETER File
		Return this process's spill file instead of the folder.

		.PARAMETER NoCreate
		Do not create the folder if it is missing (readers and the ACL checker use this).

		.OUTPUTS
		[String] the folder, or with -File the file path (the file may not exist yet).
	#>
	[CmdletBinding()]
	[OutputType([String])]
	Param ([Switch]$File, [Switch]$NoCreate)

	$Parent = Join-Path -Path $env:ProgramData -ChildPath 'CatchAudit'
	$Folder = Join-Path -Path $Parent -ChildPath 'Spill'
	# Neither CatchAudit nor Spill may be a link or junction (see Get-MyFunctionTracePath): a link is refused by returning a path
	# with an illegal character in its folder part, so a write fails like a missing folder and nothing goes through the link.
	$Unsafe = $false
	# Process-wide state (initialised here so callers under Set-StrictMode never read an unset variable).
	ForEach ($Private:_v in @{ MyLogFolderTrusted = @{}; MyLogFolderRefused = $false; MyLogFolderTestHook = $null; MyLogIsElevated = $null }.GetEnumerator()) { If (-not (Test-Path -LiteralPath ('Variable:\Script:' + $Private:_v.Key))) { Set-Variable -Name $Private:_v.Key -Scope Script -Value $Private:_v.Value -WhatIf:$false -Confirm:$false } }
	ForEach ($Dir in $Parent, $Folder)
	{
		# .NET attribute reads describe the link itself and never follow it.
		$Attr = $null
		Try { $Attr = [System.IO.File]::GetAttributes($Dir) }
		# SILENT-OK: an unreadable or missing folder is the "missing" case handled right below.
		Catch { $Attr = $null }
		If ($null -eq $Attr -and -not $NoCreate)
		{
			Try { $null = New-Item -Path $Dir -ItemType Directory -Force -WhatIf:$false -Confirm:$false -ErrorAction Stop }
			# SILENT-OK: best-effort folder creation inside Write-MyCatchAudit's failure path - cannot call
			# Write-MyCatchAudit from here (recursion); a still-missing folder just makes the spill write fail, which
			# the caller handles by falling back to the in-memory queue.
			Catch { $null = $_ }
			Try { $Attr = [System.IO.File]::GetAttributes($Dir) }
			# SILENT-OK: still missing after the create attempt: the spill write fails and the caller falls back to memory.
			Catch { $Attr = $null }
		}
		If ($null -ne $Attr -and (-not ($Attr -band [System.IO.FileAttributes]::Directory) -or ($Attr -band [System.IO.FileAttributes]::ReparsePoint))) { $Unsafe = $true; Break }
		# Check-then-write race (see Get-MyFunctionTracePath): an ELEVATED writer also requires each folder to be owned by
		# SYSTEM/Administrators/TrustedInstaller (Deploy-Modules sets that owner); verdict cached per process; unreadable owner = refuse.
		If ($null -ne $Attr -and -not $NoCreate)
		{
			$Hook = $Script:MyLogFolderTestHook
			$Elev = $false
			If ($Hook -and $Hook.ContainsKey('Elevated')) { $Elev = [Bool]$Hook['Elevated'] }
			Else
			{
				If ($null -eq $Script:MyLogIsElevated) { $Script:MyLogIsElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
				$Elev = [Bool]$Script:MyLogIsElevated
			}
			If ($Elev -and ($Hook -or -not $Script:MyLogFolderTrusted -or -not $Script:MyLogFolderTrusted.ContainsKey($Dir)))
			{
				$Owner = $null
				Try
				{
					If ($Hook -and $Hook.ContainsKey('OwnerSid')) { $Owner = [String]$Hook['OwnerSid'] }
					Else { $Owner = (Get-Acl -LiteralPath $Dir -ErrorAction Stop).GetOwner([Security.Principal.SecurityIdentifier]).Value }
				}
				# SILENT-OK: an unreadable owner is judged untrusted (fails closed) just below.
				Catch { $Owner = $null }
				If ($Owner -in 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
				{
					If (-not $Hook) { If (-not $Script:MyLogFolderTrusted) { $Script:MyLogFolderTrusted = @{} }; $Script:MyLogFolderTrusted[$Dir] = $true }
				}
				Else { $Unsafe = $true; Break }
			}
		}
	}
	# Readers (-NoCreate: the importer, the reader, the ACL helper) get the real path and judge links themselves; no warning here, the
	# writer's own spill-failure warning covers the refusal.
	If ($Unsafe -and -not $NoCreate) { $Folder = $Folder + '|refused-link' }
	If (-not $File) { Return $Folder }

	$UserPart = ([Environment]::UserName -replace '[^A-Za-z0-9._-]', '_')
	If ($UserPart.Length -gt 64) { $UserPart = $UserPart.Substring(0, 64) }
	If (-not $UserPart) { $UserPart = 'unknown' }
	Return (Join-Path -Path $Folder -ChildPath ('Spill-{0}-{1}.jsonl' -f $UserPart, $PID))
}
