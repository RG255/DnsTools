# VENDORED from CommonScripts\0.2\Functions\Get-MyCatchAuditLog.ps1 by Sync-SharedUtilities [SHA256 F08E77FF33FA79B82E95E9DEACCB8FD471FCBFDE807D547F990A2F9948212564] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
Function Get-MyCatchAuditLog
{
	<#
		.SYNOPSIS
		Returns catch-audit entries - either what THIS PROCESS has captured so far (default), or the
		full PERSISTED log that survives across process restarts.

		.DESCRIPTION
		2026-09-07: the read-side of the always-on capture $Global:MyCatchAuditLog - see
		Write-MyCatchAudit's own doc for why capture is unconditional and shared across every module in
		the process rather than per-module. Returns an empty array (never $null) when nothing has been
		captured yet, so a caller can always safely check `.Count` without a null-guard.

		2026-09-10: added -Persisted. The default (in-memory) view is lost the moment the process ends -
		closing the window or a crash takes it with it, with no trace. -Persisted instead reads the
		durable on-disk mirror (see Get-MyCatchAuditPersistPath), which is written alongside the
		in-memory capture on every Write-MyCatchAudit call and survives independently of any one
		process. Use -Persisted to answer "did ANYTHING get caught, possibly in a session that has
		already ended" - the question the in-memory view can never answer after the fact.

		2026-11-08: when the caller is ELEVATED, both modes first import the spill files (see
		Import-MyCatchAuditSpill): entries that non-elevated processes could not write to the persisted log are
		appended to it, tagged Origin='Spill' (with SpillFile, SpillOwner, ImportedAt), after validation, and the
		consumed spill files are archived under Spill\Imported. No switch is needed; a non-elevated caller imports
		nothing. -Persisted shows an Id once even if a relayed copy and an imported copy both reached the file.

		.PARAMETER Clear
		Default (in-memory) mode only: also empties the in-memory log after returning it - use for "what
		happened since I last checked, this process." Has no effect combined with -Persisted - use
		Clear-MyCatchAuditLog (bulk archive-everything) or Invoke-MyCatchAuditTriage (per-entry resolve)
		to remove PERSISTED entries instead, since "just wipe it" is a much bigger, less reversible
		action for state that outlives this one process.

		.PARAMETER Persisted
		Read the durable, cross-process, cross-module log from disk instead of this process's in-memory
		one. Malformed lines (a write interrupted mid-append by a crash - possible only for the LAST
		line, since JSON Lines is append-only) are silently skipped rather than failing the whole read.

		2026-11-24: -Persisted ALSO returns, read-only, the spill entries this account can read that are not imported
		yet (Origin='Spill', ImportState='pending import'; validated by Read-MyCatchAuditSpill, nothing written or
		moved). Spill files of other accounts cannot be opened and are not shown (Show-MyCatchAuditSummary counts them).

		.PARAMETER ImportSpill
		Opt-in. From a NON-elevated session with pending spill entries, asks ONCE in an interactive console
		('Import N pending entries now? This needs administrator approval. [y/N]', default No) and on yes imports them
		through an elevated child process (Invoke-MyElevatedScript: locked work folder, hash check, no -EncodedCommand).
		Refused when the host module's own files are not admin-only. Never asks on module import or in a
		non-interactive run; a declined or failed UAC prompt prints one line and writes no catch-audit entry.
		An elevated session imports without this switch. Supports -WhatIf.

		.EXAMPLE
		Get-MyCatchAuditLog | Group-Object ExceptionType | Sort-Object Count -Descending
		See which exception types are recurring across everything caught so far this process.

		.EXAMPLE
		Get-MyCatchAuditLog -Persisted | Sort-Object Timestamp -Descending | Select-Object -First 20
		The 20 most recent entries ever recorded, regardless of which process/session caught them.

		.EXAMPLE
		Get-MyCatchAuditLog -Clear | Export-Csv -Path 'C:\Temp\catch-audit.csv' -NoTypeInformation
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '',
		Justification = 'Deliberately process-wide, not per-module - $Global:MyCatchAuditLog is the shared always-on capture every module''s Write-MyCatchAudit writes into, by design (see this function''s own DESCRIPTION).')]
	[CmdletBinding(SupportsShouldProcess)]
	[OutputType([object[]])]
	[OutputType([PSCustomObject[]])]
	Param ([Switch]$Clear, [Switch]$Persisted, [Switch]$ImportSpill)

	# 2026-11-08: when ELEVATED, first import any catch-audit entries that non-elevated processes saved to the spill
	# folder (Import-MyCatchAuditSpill - does nothing unless elevated, never throws, labels each Origin='Spill').
	# Guarded so an older vendored copy without the helper behaves as before.
	Try
	{
		If (Get-Command -Name Import-MyCatchAuditSpill -CommandType Function -ErrorAction SilentlyContinue)
		{ $null = Import-MyCatchAuditSpill }
	}
	Catch { Write-MyCatchAudit -Source 'Get-MyCatchAuditLog: import spilled catch-audit entries' -ErrorRecord $_ }

	# Opt-in only: -ImportSpill from a NON-elevated session offers (once, interactive console only) an elevated import.
	# Nothing here runs on module import or without the switch. A refusal or failure prints a line and writes NO audit entry.
	If ($ImportSpill -and (Get-Command -Name Read-MyCatchAuditSpill -CommandType Function -ErrorAction SilentlyContinue) -and -not (Test-MyCatchAuditElevated))
	{
		Try
		{
			$Private:_wait = Read-MyCatchAuditSpill
			If (@($Private:_wait.Entries).Count -eq 0 -and [Int]$Private:_wait.HiddenFiles -eq 0)
			{ Write-Information -MessageData 'No catch-audit entries are pending import.' -InformationAction Continue }
			ElseIf (-not (Get-Command -Name Request-MyCatchAuditSpillImport -CommandType Function -ErrorAction SilentlyContinue))
			{ Write-Information -MessageData 'This module has no spill import offer; run Get-MyCatchAuditLog from an elevated window to import the pending entries.' -InformationAction Continue }
			ElseIf ($PSCmdlet.ShouldProcess('the catch-audit spill folder', 'Import the pending entries through an elevated process'))
			{ $null = Request-MyCatchAuditSpillImport -Count @($Private:_wait.Entries).Count -HiddenFiles ([Int]$Private:_wait.HiddenFiles) }
		}
		# SILENT-OK: the opt-in offer reports its own failure as one line and must NOT call Write-MyCatchAudit (a refusal that created an entry would feed the backlog being imported).
		Catch { Write-Information -MessageData ('Spill entries were not imported: {0}' -f $_.Exception.Message) -InformationAction Continue }
	}

	If ($Persisted)
	{
		$Private:_path = Get-MyCatchAuditPersistPath
		$Private:_rows = @()
		If (Test-Path -LiteralPath $Private:_path -PathType Leaf)
		{
			Try
			{
				# A relayed entry and its spill copy can both reach the file (relay after import); Triage removes by Id, so
				# a repeat of an Id is shown once.
				$SeenIds = New-Object 'System.Collections.Generic.HashSet[String]' ([StringComparer]::OrdinalIgnoreCase)
				$Private:_rows = @(Get-Content -LiteralPath $Private:_path -ErrorAction Stop |
						Where-Object { $_ } |
						ForEach-Object {
							Try { $_ | ConvertFrom-Json -ErrorAction Stop }
							# SILENT-OK: a malformed line (only ever possible for the last one, if a crash landed
							# mid-write to an append-only file) is skipped rather than failing the whole read -
							# the surrounding Where-Object { $_ } drops the resulting $null, same as an empty line.
							Catch { $null }
						} |
						Where-Object { $_ } |
						Where-Object { (-not $_.PSObject.Properties['Id']) -or (-not $_.Id) -or $SeenIds.Add([String]$_.Id) })
			}
			Catch { $Private:_rows = @() }
		}

		# Spill entries this account can read but that are not imported yet (a non-elevated session, or an import that
		# failed): shown READ-ONLY, marked ImportState='pending import'. Nothing is written or moved here.
		$Private:_pending = @()
		If (Get-Command -Name Read-MyCatchAuditSpill -CommandType Function -ErrorAction SilentlyContinue)
		{
			Try
			{
				$Private:_pending = @((Read-MyCatchAuditSpill).Entries | ForEach-Object { Add-Member -InputObject $_ -NotePropertyName ImportState -NotePropertyValue 'pending import' -PassThru })
			}
			# SILENT-OK: the pending view is an extra; the persisted log above is still returned if the spill folder cannot be read.
			Catch { $Private:_pending = @() }
		}
		return @($Private:_rows + $Private:_pending)
	}

	# Strict-mode safe: nothing has been caught yet in a fresh session, so the globals do not exist (an unset global throws under Set-StrictMode).
	ForEach ($GlobalName in @('MyCatchAuditLog', 'MyCatchAuditLogDropped'))
	{ If (-not (Test-Path -LiteralPath ('Variable:\Global:' + $GlobalName))) { Set-Variable -Name $GlobalName -Scope Global -Value $null -WhatIf:$false -Confirm:$false } }
	$Private:_result = If ($Global:MyCatchAuditLog) { $Global:MyCatchAuditLog.ToArray() } Else { @() }
	If ($Clear -and $Global:MyCatchAuditLog) { $Global:MyCatchAuditLog.Clear(); $Global:MyCatchAuditLogDropped = 0 }
	return $Private:_result
}
