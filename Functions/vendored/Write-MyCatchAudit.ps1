# VENDORED from CommonScripts\0.2\Functions\Write-MyCatchAudit.ps1 by Sync-SharedUtilities [SHA256 9DC7FFBDE01C29B483EE02ADB21620FD3DE75DF16C4ED7855311769CB1835470] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
Function Write-MyCatchAudit
{
	<#
		.SYNOPSIS
		Records what triggered an accepted "best-effort" catch block, and optionally echoes it live.

		.DESCRIPTION
		Many catch blocks across these modules are deliberately empty or swallow their error - each one
		triaged and accepted in that module's `Tools\ErrorHandling-Baseline.psd1` entry for a SPECIFIC
		predicted failure (a cosmetic status update that may fail if a config is momentarily unreadable,
		a diagnostic fallback field that can safely default, teardown that must never throw). That
		triage answers "is this catch acceptable" ONCE, at review time - it cannot tell whether what
		actually lands there later is still that same predicted failure, or something different that
		happens to hit the same line. Calling this from inside such a catch closes that gap.

		2026-09-07, replaces VHDTools' Write-VHDCatchAudit and ConfigureDefender's Write-CDCatchAudit
		(both retired) with one shared, vendored version - the only thing that was ever genuinely
		module-specific about either (a per-module env-var name gating an opt-in toggle) goes away with
		this version, since CAPTURE is now unconditional (see below); what remains is exactly the shape
		of Get-MyError/Format-MyTextLine, already shared the same way.

		CAPTURE IS ALWAYS ON - every call appends a record to $Global:MyCatchAuditLog (a plain
		in-memory list, no I/O), regardless of any setting. This used to be opt-in
		($env:VHDCatchAuditEnabled et al) - a real incident (see memory project history) showed a
		genuinely non-repeatable, silent failure was lost forever because the toggle happened to be off
		at the time. $Global:, not $Script: - deliberately ONE shared trail across every module in the
		process, since a single user action often crosses module boundaries (e.g. a VHDTools operation
		calling into NamedPipe) and a fragmented per-module list would miss that.

		DENIED WRITES SPILL (2026-11-08): the persisted file is created by whichever process writes first, and
		once an elevated process has created it an ordinary process is denied. Such an entry is written at once
		to <ProgramData>\CatchAudit\Spill\Spill-<user>-<PID>.jsonl (see Get-MyCatchAuditSpillPath), still queued
		in $Global:MyCatchAuditUnpersisted (cap 500) for a module that relays through an elevated session, and
		kept in $Global:MyCatchAuditLog. An elevated Get-MyCatchAuditLog, Show-MyCatchAuditSummary,
		Invoke-MyCatchAuditTriage or Deploy-Modules imports the spill files into the persisted log, labelled
		Origin='Spill' (Import-MyCatchAuditSpill); a non-elevated session only counts them as pending. A saved
		spill entry is SILENT (the normal path for an ordinary session); a process with no relay is warned ONCE,
		only when the spill write fails as well. Copies vendored before 2026-11-24 still warn on the first spilled
		entry until re-vendored. This function still NEVER throws.

		LIVE ECHO IS OPT-IN, via $env:MyCatchAuditVerbose = '1' (see Enable-MyCatchAudit/
		Disable-MyCatchAudit) - when set, ALSO writes a short, friendly report directly to
		[Console]::Error (a real OS console handle for the CURRENT process, unlike Write-Warning, which
		a calling context's own stream redirection - e.g. a GUI panel-op's `*>&1` merge - can silently
		swallow before it ever reaches a visible surface) and via Write-Warning (still the right,
		idiomatic signal for a plain script/console invocation, and what a GUI's own output-capturing
		wrapper still picks up). This is NOT the primary way to find out something was caught any more -
		see Show-MyCatchAuditSummary for that - it exists for "I am actively debugging right now, show
		me each one as it happens."

		CALLER LOCATION is captured automatically via Get-PSCallStack (the immediate caller - the real
		catch site - not $ErrorRecord.InvocationInfo, which points to where the underlying exception was
		originally RAISED and can genuinely differ). This replaces the old convention of manually typing
		a "FunctionName: " prefix into -Source, which silently goes stale the moment that function is
		renamed since nothing kept the two in sync. KNOWN LIMITATION, not solved by either approach: a
		catch site living inside an anonymous WPF event-handler scriptblock or `.GetNewClosure()` body
		reports its call-stack frame as literally `<ScriptBlock>`, not a useful name - a PowerShell
		limitation on anonymous scriptblocks, not something this function can fix. -Source's own text is
		what actually carries useful identification for those specific sites.

		-Source itself is UNCHANGED in purpose from the original per-module versions: free text, in the
		author's own words, for WHY this specific catch is accepted the way it is - a reminder for
		whoever reads it later. No mechanism can auto-derive that intent, so it stays mandatory.

		.PARAMETER Source
		Free-text reason this catch is accepted (e.g. 'Register-VHDChain: clear stale fingerprint - a
		missing/unreadable manifest here just means nothing to clear yet, not a real failure').

		.PARAMETER ErrorRecord
		The caught error - pass $_ from inside the Catch block.

		.PARAMETER Teardown
		2026-09-11. Pass this when the catch site lives inside a Finally/Dispose-style teardown block -
		code whose whole purpose is "must never throw, must complete no matter what" (e.g.
		Close-VHDPipeSession.ps1's Finally block). Capture (in-memory + persisted) is completely
		unaffected - it happens exactly the same either way. What changes is the live-echo tier: with
		-Teardown, live echo never fires, even if $env:MyCatchAuditVerbose is '1' - a deliberate extra
		safety margin, since teardown code's entire point is that nothing should risk interrupting it,
		not even the observability tooling that's supposed to be watching it. Also stamps IsTeardown on
		the record so a reviewer (Show-MyCatchAuditSummary, Invoke-MyCatchAuditTriage, or a raw read of
		the persisted log) can tell which entries came from teardown context after the fact.

		.EXAMPLE
		Catch { Write-MyCatchAudit -Source 'Register-VHDChain: clear stale fingerprint' -ErrorRecord $_ }

		.EXAMPLE
		Finally { Try { $Pipe.Dispose() } Catch { Write-MyCatchAudit -Source 'Close-VHDPipeSession: dispose pipe handle' -ErrorRecord $_ -Teardown } }

		.EXAMPLE
		Enable-MyCatchAudit
		# ... reproduce the issue - each accepted catch now also prints live ...
		Disable-MyCatchAudit

		.EXAMPLE
		Get-MyCatchAuditLog | Group-Object ExceptionType | Sort-Object Count -Descending
		# see which exception types are recurring across everything caught so far this process
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '',
		Justification = 'Deliberately process-wide, not per-module - one shared trail across every module in the process (see this function''s own DESCRIPTION for why $Script: would fragment it).')]
	[CmdletBinding()]
	Param (
		[Parameter(Mandatory)]
		[String]$Source,
		[Parameter(Mandatory)]
		[System.Management.Automation.ErrorRecord]$ErrorRecord,
		[Switch]$Teardown
	)

	# Catch-auditing itself must never throw - it exists to make an accepted catch more visible, not
	# to introduce a NEW failure inside one (including inside a Finally/teardown block, where this is
	# just as safe to call as anywhere else - a plain in-memory append plus a self-guarded console
	# write cannot interrupt teardown).
	Try
	{
		# Strict-mode safe: reading a global that was never set throws under Set-StrictMode, so create the ones read below (as $null) first.
		ForEach ($GlobalName in @('MyCatchAuditLog', 'MyCatchAuditLogDropped', 'MyCatchAuditUnpersisted', 'MyCatchAuditUnpersistedDropped', 'MyCatchAuditUnpersistedOverflowWarned', 'MyCatchAuditSpilled', 'MyCatchAuditRelayAvailable', 'MyCatchAuditSpillFailWarned'))
		{ If (-not (Test-Path -LiteralPath ('Variable:\Global:' + $GlobalName))) { Set-Variable -Name $GlobalName -Scope Global -Value $null -WhatIf:$false -Confirm:$false } }

		$Private:_callerFrame = (Get-PSCallStack)[1]
		$Private:_callerLocation = If ($Private:_callerFrame)
		{ '{0} ({1})' -f $Private:_callerFrame.Command, $Private:_callerFrame.Location }
		Else { '<unknown caller>' }

		If (-not $Global:MyCatchAuditLog)
		{ $Global:MyCatchAuditLog = [System.Collections.Generic.List[PSCustomObject]]::new() }

		$Private:_exceptionTypeFull = $ErrorRecord.Exception.GetType().FullName
		$Private:_exceptionTypeName = $ErrorRecord.Exception.GetType().Name
		# InvocationInfo or ScriptName is empty for an error raised in string-compiled code (e.g. a pipe-server scriptblock)
		# or a synthetic ErrorRecord; Split-Path rejects an empty path with a terminating binding error, which would drop the whole entry.
		$Private:_inv = $ErrorRecord.InvocationInfo
		$Private:_scriptLeaf = $null
		If ($Private:_inv -and -not [String]::IsNullOrEmpty($Private:_inv.ScriptName))
		{ $Private:_scriptLeaf = Split-Path -Path $Private:_inv.ScriptName -Leaf -ErrorAction SilentlyContinue }
		$Private:_lineNo = If ($Private:_inv) { $Private:_inv.ScriptLineNumber } Else { 0 }
		# Short, stable per-entry ID (2026-09-10) - lets Invoke-MyCatchAuditTriage remove SPECIFIC
		# resolved entries from the persisted log without disturbing ones nobody has looked at yet.
		# Not used by the in-memory view at all (that is process-scoped and never individually pruned).
		$Private:_id = [Guid]::NewGuid().ToString('N').Substring(0, 8)

		$Private:_record = [PSCustomObject]@{
			Id             = $Private:_id
			Timestamp      = Get-Date
			Source         = $Source
			CallerLocation = $Private:_callerLocation
			ExceptionType  = $Private:_exceptionTypeFull
			Message        = $ErrorRecord.Exception.Message
			ScriptName     = $Private:_scriptLeaf
			LineNumber     = $Private:_lineNo
			IsTeardown     = [Bool]$Teardown
		}
		$Global:MyCatchAuditLog.Add($Private:_record)
		# Cap the in-memory view (a runaway loop must not grow it without bound). Oldest entries go first and are
		# counted in $Global:MyCatchAuditLogDropped (reported by Show-MyCatchAuditSummary). The persisted file,
		# when writable, is unaffected and keeps everything.
		$Private:_logCap = 1000
		While ($Global:MyCatchAuditLog.Count -gt $Private:_logCap)
		{
			$Global:MyCatchAuditLog.RemoveAt(0)
			$Global:MyCatchAuditLogDropped = 1 + [Int]$Global:MyCatchAuditLogDropped
		}

		# PERSIST (2026-09-10) - see Get-MyCatchAuditPersistPath's own doc for why and where. This is a
		# best-effort durability layer ON TOP of the in-memory capture above, which has already
		# succeeded by this point regardless of what happens here - a full disk, a locked-down
		# ProgramData, or any other write failure must never turn a successful catch-audit capture into
		# a thrown exception, so this has its own inner Try/Catch rather than relying on the outer one.
		Try
		{
			$Private:_persistPath = Get-MyCatchAuditPersistPath
			$Private:_jsonLine = [PSCustomObject]@{
				Id             = $Private:_id
				Timestamp      = $Private:_record.Timestamp.ToUniversalTime().ToString('o')
				Source         = $Source
				CallerLocation = $Private:_callerLocation
				ExceptionType  = $Private:_exceptionTypeFull
				Message        = $ErrorRecord.Exception.Message
				ScriptName     = $Private:_scriptLeaf
				LineNumber     = $Private:_lineNo
				ProcessId      = $PID
				UserName       = [System.Environment]::UserName
				MachineName    = [System.Environment]::MachineName
				IsTeardown     = [Bool]$Teardown
			} | ConvertTo-Json -Compress -Depth 3
			Add-Content -LiteralPath $Private:_persistPath -Value $Private:_jsonLine -Encoding utf8 -WhatIf:$false -Confirm:$false -ErrorAction Stop
		}
		Catch
		{
			# EXPECTED for a non-elevated session (2026-10-06): the persisted file is created by whichever process
			# writes first, and once an ELEVATED process (e.g. the pipe server) has created it, only SYSTEM and
			# Administrators can append. The entry is not lost: it is queued in $Global:MyCatchAuditUnpersisted,
			# and a module that owns an elevated session relays the queue through it (VHDTools'
			# Send-VHDCatchAuditPending, called when its session closes). 2026-11-08: it is ALSO saved at once to the
			# spill folder (below), so a process that never relays no longer loses it; only a process with NO relay is warned.
			If ($_.Exception -is [System.UnauthorizedAccessException] -and $Private:_jsonLine)
			{
				$Private:_denied = $_.Exception.Message
				# SPILL (2026-11-08): write the entry IMMEDIATELY to a spill file in a folder anything can add a file
				# to, so it survives a process that ends without ever relaying (see Get-MyCatchAuditSpillPath). An
				# elevated Get-MyCatchAuditLog / Show-MyCatchAuditSummary / Invoke-MyCatchAuditTriage / Deploy-Modules
				# imports it, labelled Origin=Spill. The Get-Command guard keeps an older vendored copy that lacks the
				# helper working exactly as before (queue + relay + warning below). Write-MyCatchAuditSpill never throws.
				$Private:_spilled = $false
				If (Get-Command -Name Write-MyCatchAuditSpill -CommandType Function -ErrorAction SilentlyContinue)
				{ $Private:_spilled = [Bool](Write-MyCatchAuditSpill -JsonLine ([String]$Private:_jsonLine)) }
				If (-not $Global:MyCatchAuditUnpersisted)
				{ $Global:MyCatchAuditUnpersisted = [System.Collections.Generic.List[String]]::new() }
				# Cap on the relay queue (wanted - keeps a runaway loop from growing it without bound). When it is
				# full the entry is NOT queued: count it, warn once per process, and it survives only in
				# $Global:MyCatchAuditLog (the separate in-memory log, which has already received it above).
				$Private:_queueCap = 500
				$Private:_queued = $false
				If ($Global:MyCatchAuditUnpersisted.Count -lt $Private:_queueCap)
				{ $Global:MyCatchAuditUnpersisted.Add([String]$Private:_jsonLine); $Private:_queued = $true }
				Else
				{
					$Global:MyCatchAuditUnpersistedDropped = 1 + [Int]$Global:MyCatchAuditUnpersistedDropped
					If (-not $Global:MyCatchAuditUnpersistedOverflowWarned)
					{
						$Global:MyCatchAuditUnpersistedOverflowWarned = $true
						Write-Warning -Message ('Write-MyCatchAudit: the unpersisted catch-audit queue is full ({0} entries); further entries are kept only in $Global:MyCatchAuditLog (in memory) and counted in $Global:MyCatchAuditUnpersistedDropped.' -f $Private:_queueCap)
					}
				}
				# A saved spill entry is the NORMAL path for an ordinary session, so it is silent (Show-MyCatchAuditPendingNotice
				# reports pending spill entries later). Warn only when the spill failed too, and then once per process.
				If ($Private:_spilled)
				{ $Global:MyCatchAuditSpilled = 1 + [Int]$Global:MyCatchAuditSpilled }
				ElseIf (-not $Global:MyCatchAuditRelayAvailable -and $Private:_queued -and -not $Global:MyCatchAuditSpillFailWarned)
				{
					$Global:MyCatchAuditSpillFailWarned = $true
					Write-Warning -Message ('Write-MyCatchAudit: this session cannot write the persisted catch-audit file (access denied), the entry could not be saved to the spill folder either, and there is no elevated session to relay it through; entries are queued in memory only (this warning is shown once per process): {0}' -f $Private:_denied)
				}
			}
			Else
			{
				# Not silent - but calling Write-MyCatchAudit to report ITS OWN persist step failing is
				# recursive by construction, so this checks the call stack first: if THIS is already a
				# recursive call (i.e. Write-MyCatchAudit already appears once below this frame, meaning
				# we got here by trying to report a PREVIOUS persist failure), stop recursing and fall back
				# to a direct Write-Warning instead - bounding the recursion to exactly one extra level
				# while still surfacing every failure, rather than silently swallowing the second one.
				$Private:_alreadyRecursing = @(Get-PSCallStack | Where-Object { $_.Command -eq 'Write-MyCatchAudit' }).Count -gt 1
				If ($Private:_alreadyRecursing)
				{ Write-Warning -Message ('Write-MyCatchAudit: could not persist a catch-audit entry, and the recursive report of that also failed to persist: {0}' -f $_.Exception.Message) }
				Else
				{ Write-MyCatchAudit -Source 'Write-MyCatchAudit: failed to persist a catch-audit entry to disk' -ErrorRecord $_ }
			}
		}

		If (-not $Teardown -and $env:MyCatchAuditVerbose -eq '1')
		{
			$Private:_message = "CatchAudit :: {0}`n  at {1}`n  {2}: {3}`n  (error raised at {4}:{5})" -f
			$Source, $Private:_callerLocation, $Private:_exceptionTypeName, $Private:_record.Message,
			$Private:_scriptLeaf, $Private:_record.LineNumber

			Try { [Console]::Error.WriteLine($Private:_message) }
			# SILENT-OK: a process with no attached console (rare, but possible for some hosting
			# scenarios) would throw here; Write-Warning below is still attempted regardless.
			Catch { $null = $_ }

			Try { Write-Warning -Message $Private:_message }
			# SILENT-OK: same reasoning as above.
			Catch { $null = $_ }
		}
	}
	# SILENT-OK: catch-auditing itself must never throw.
	Catch { $null = $_ }
}
