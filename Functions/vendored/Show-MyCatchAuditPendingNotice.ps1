# VENDORED from CommonScripts\0.2\Functions\Show-MyCatchAuditPendingNotice.ps1 by Sync-SharedUtilities [SHA256 10C2E7595BC58F72F20ED8BBCD3F1730F88E4125634C34BC7786D095DBF7BB6A] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
Function Show-MyCatchAuditPendingNotice
{
	<#
		.SYNOPSIS
		Prints a one-line notice if the PERSISTED catch-audit log has any entries - meant to be called
		automatically, once, from every vendoring module's own initialization.

		.DESCRIPTION
		2026-09-10. The whole point of persisting catch-audit entries to disk (see
		Get-MyCatchAuditPersistPath) is that closing the window, or a crash, must never silently lose
		the fact that something was caught - but persistence alone still requires someone to think to
		go and check. This closes that gap at the most natural trigger point available: every one of
		the 7 modules that vendor this file calls it once at the end of their own root .psm1, right
		after everything else has finished loading - so the moment ANY of them is imported (explicitly,
		or auto-loaded on first use of one of their commands), a pending entry surfaces without the
		user needing to remember to run anything.

		ONCE PER PROCESS, not once per module: a session that loads several of these modules (or
		re-imports one with -Force during development, which happens constantly in this repo) would
		otherwise repeat the notice every time. Guarded via $Global:MyCatchAuditNoticeShown - whichever
		module happens to load first in a given process shows it (if there is anything to show) and
		sets the flag; every later module's own call in that same process sees the flag and returns
		immediately, silently.

		Deliberately does NOT cover a genuinely headless run (e.g. a Task Scheduler job with no
		interactive console) - Write-Warning/Write-Output there go nowhere anyone will ever see. That
		is a real, separate gap (an unattended run needs a durable, out-of-process signal - the Windows
		Event Log is the natural fit, not built here yet) - out of scope for this pass, which only
		solves "I closed the window/it crashed before I thought to check."

		Never opens, imports, or otherwise triggers anything - a pure read of the persisted file, so
		calling this from a module's own init can never itself cause a failure loop.

		.EXAMPLE
		Show-MyCatchAuditPendingNotice
		# prints nothing if the persisted log is empty, or already reported this process; otherwise a
		# one-line count + hint to run Show-MyCatchAuditSummary -Persisted
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '',
		Justification = 'Deliberately process-wide - the "show this once per process, not once per module" guard only works if every vendoring module shares the same flag (see this function''s own DESCRIPTION).')]
	[CmdletBinding()]
	Param ()

	# Strict-mode safe: the flag does not exist until the first notice, and reading an unset global throws under Set-StrictMode.
	# Test-Path, not Get-Variable: a failed lookup is recorded in $Error even with SilentlyContinue.
	If (-not (Test-Path -LiteralPath 'Variable:\Global:MyCatchAuditNoticeShown')) { Set-Variable -Name MyCatchAuditNoticeShown -Scope Global -Value $false -WhatIf:$false -Confirm:$false }
	If ($Global:MyCatchAuditNoticeShown) { return }

	$Private:_path = Get-MyCatchAuditPersistPath
	$Private:_lineCount = 0
	If (Test-Path -LiteralPath $Private:_path -PathType Leaf)
	{
		Try { $Private:_lineCount = @(Get-Content -LiteralPath $Private:_path -ErrorAction Stop | Where-Object { $_ }).Count }
		Catch { $Private:_lineCount = 0 }
	}

	# Entries in the spill folder (written by every ordinary session, since only elevated code may write the persisted log)
	# are unresolved until an elevated Get-MyCatchAuditLog / deploy imports them. Counted here, never imported. This is a
	# plain line count of the files this account can open, up to the same caps as the importer (50 files, 1000 lines):
	# validating them with Read-MyCatchAuditSpill costs about half a millisecond per line on every module import. A copy
	# still waiting for import is counted too, so the number is an upper bound ("about N").
	$Private:_spillPending = 0
	If (Get-Command -Name Get-MyCatchAuditSpillPath -CommandType Function -ErrorAction SilentlyContinue)
	{
		Try
		{
			$Private:_spillFolder = Get-MyCatchAuditSpillPath -NoCreate
			If (Test-Path -LiteralPath $Private:_spillFolder -PathType Container)
			{
				ForEach ($Private:_file in @(Get-ChildItem -LiteralPath $Private:_spillFolder -File -Force -Filter 'Spill-*.jsonl' -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $_.Length -le 1048576 } | Select-Object -First 50))
				{
					# SILENT-OK: another account's file is not ours to open (the folder ACL hides it on purpose); it is simply not counted here.
					Try
					{
						$Private:_stream = [System.IO.File]::Open($Private:_file.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
						Try
						{
							$Private:_reader = New-Object System.IO.StreamReader($Private:_stream, [System.Text.Encoding]::UTF8, $true)
							$Private:_n = 0
							While ($Private:_n -lt 1000 -and $null -ne ($Private:_text = $Private:_reader.ReadLine())) { If ($Private:_text.Trim()) { $Private:_n++ } }
							$Private:_spillPending += $Private:_n
						}
						Finally { $Private:_stream.Dispose() }
					}
					# SILENT-OK: another account's file is not ours to open (the folder ACL hides it on purpose); it is simply not counted here.
					Catch { $null = $_ }
				}
			}
		}
		# SILENT-OK: a notice must never fail a module import; an unreadable spill folder just means nothing is reported from it.
		Catch { $null = $_ }
	}

	$Private:_total = $Private:_lineCount + $Private:_spillPending
	If ($Private:_total -eq 0) { return }

	# Set the flag ONLY once there is something real to report - an unreadable/empty file should not
	# permanently suppress a LATER module's check within the same process (e.g. the file could still be
	# mid-write by another process the first time this ran).
	$Global:MyCatchAuditNoticeShown = $true
	$Private:_spillText = ''
	If ($Private:_spillPending -gt 0)
	{ $Private:_spillText = (' {0} of them pending import from the spill folder: run Get-MyCatchAuditLog -ImportSpill (asks once) or Get-MyCatchAuditLog from an elevated window (or deploy the modules) to import them.' -f $Private:_spillPending) }
	Write-Warning -Message ('{0} unresolved catch-audit entr{1} recorded (possibly from an earlier session) - run Show-MyCatchAuditSummary -Persisted to review, then Invoke-MyCatchAuditTriage or Clear-MyCatchAuditLog once triaged.{2}' -f `
			$Private:_total, $(If ($Private:_total -eq 1) { 'y' } Else { 'ies' }), $Private:_spillText)
}
