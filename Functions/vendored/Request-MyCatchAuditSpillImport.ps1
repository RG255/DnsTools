# VENDORED from CommonScripts\0.2\Functions\Request-MyCatchAuditSpillImport.ps1 by Sync-SharedUtilities [SHA256 BF6DF3A2A3C5BC5BB3B3369D15F595EDD435F6A044975519BD85EF8CCCC74D24] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
Function Request-MyCatchAuditSpillImport
{
	<#
		.SYNOPSIS
		Internal: asks ONCE, in an interactive console only, whether to import the pending catch-audit spill entries
		through an elevated child process, and does so on a yes.

		.DESCRIPTION
		2026-11-24. The opt-in half of Get-MyCatchAuditLog -ImportSpill / Show-MyCatchAuditSummary -ImportSpill. Never
		called on module import or from a non-interactive run, and never throws.

		Order of checks, each ending in one plain line and a Status:
		  NotInteractive - no console to ask in (Test-MyCatchAuditInteractive): nothing is asked or elevated.
		  NoHelper       - Invoke-MyElevatedScript, Test-MyAdminOnlyPath or Format-EscapedLiteral is not part of this module's vendored set.
		  NoModule       - the host module cannot be identified (the functions were dot-sourced, not imported).
		  NotAdminOnly   - the host module's manifest or script file is not admin-only (Test-MyAdminOnlyPath), so an
		                   elevated process must not load it: the same rule DnsTools' Test-AdminOnlyPath applies.
		  Declined       - the answer was not y/yes (default No).
		  Failed         - the elevation helper returned a non-zero code (UAC declined or the step failed).
		  Imported       - the elevated step ran Import-MyCatchAuditSpill and finished cleanly.

		The elevation goes through Invoke-MyElevatedScript, which writes the script into a work folder created with its
		final admin-only ACL, checks its SHA-256 before running it and uses a readable -Command (no -EncodedCommand).
		The elevated script imports the host module from its manifest path and runs the module-internal
		Import-MyCatchAuditSpill inside it.

		A declined or failed UAC prompt writes NO catch-audit entry (a refusal that created an entry would feed the very
		backlog being imported): this function has no Write-MyCatchAudit call and swallows its own failures into a line.

		.PARAMETER Count
		Entries this account can read (shown in the prompt).

		.PARAMETER HiddenFiles
		Spill files of other accounts that this account cannot open (they are imported by the elevated step too).

		.OUTPUTS
		[PSCustomObject] Status, ExitCode, Message.
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	Param ([Int]$Count = 0, [Int]$HiddenFiles = 0)

	$Result = [PSCustomObject]@{ Status = 'Failed'; ExitCode = $null; Message = '' }
	Try
	{
		If (-not (Test-MyCatchAuditInteractive))
		{
			$Result.Status = 'NotInteractive'
			$Result.Message = 'Spill entries were not imported: this is not an interactive console. Run Get-MyCatchAuditLog -ImportSpill from one, or Get-MyCatchAuditLog from an elevated window.'
			Write-Information -MessageData $Result.Message -InformationAction Continue
			Return $Result
		}

		$Elevate = Get-Command -Name Invoke-MyElevatedScript -CommandType Function -ErrorAction SilentlyContinue
		$AdminCheck = Get-Command -Name Test-MyAdminOnlyPath -CommandType Function -ErrorAction SilentlyContinue
		$Escape = Get-Command -Name Format-EscapedLiteral -CommandType Function -ErrorAction SilentlyContinue
		If (-not $Elevate -or -not $AdminCheck -or -not $Escape)
		{
			$Result.Status = 'NoHelper'
			$Result.Message = 'Spill entries were not imported: this module does not carry the elevation helper. Run Get-MyCatchAuditLog from an elevated window instead.'
			Write-Information -MessageData $Result.Message -InformationAction Continue
			Return $Result
		}

		# The elevated child must load THIS module, so the module's own files must be admin-only before anything is elevated.
		$Module = (Get-Command -Name Import-MyCatchAuditSpill -CommandType Function -ErrorAction SilentlyContinue).Module
		$Files = New-Object System.Collections.Generic.List[String]
		If ($Module)
		{
			$Manifest = Join-Path -Path $Module.ModuleBase -ChildPath ('{0}.psd1' -f $Module.Name)
			If (Test-Path -LiteralPath $Manifest -PathType Leaf) { $Files.Add($Manifest) }
			If ($Module.Path -and (Test-Path -LiteralPath $Module.Path -PathType Leaf) -and $Module.Path -ne $Manifest) { $Files.Add([String]$Module.Path) }
		}
		If ($Files.Count -eq 0)
		{
			$Result.Status = 'NoModule'
			$Result.Message = 'Spill entries were not imported: the host module could not be identified. Run Get-MyCatchAuditLog from an elevated window instead.'
			Write-Information -MessageData $Result.Message -InformationAction Continue
			Return $Result
		}
		ForEach ($File in $Files)
		{
			If (-not (Test-MyAdminOnlyPath -Path $File))
			{
				$Result.Status = 'NotAdminOnly'
				$Result.Message = ('Spill entries were not imported: {0} is not in an admin-only location (deploy the module to Program Files first), so it will not be loaded elevated.' -f $File)
				Write-Information -MessageData $Result.Message -InformationAction Continue
				Return $Result
			}
		}

		$Question = $(If ($Count -gt 0) { 'Import {0} pending entries now?' -f $Count } Else { 'Import the pending entries now?' })
		If ($HiddenFiles -gt 0) { Write-Information -MessageData ('{0} more spill file(s) belong to other accounts and cannot be read here; the administrator step imports those too.' -f $HiddenFiles) -InformationAction Continue }
		$Answer = [String](Read-Host -Prompt ('{0} This needs administrator approval. [y/N]' -f $Question))
		If ($Answer.Trim() -notmatch '^(y|yes)$')
		{
			$Result.Status = 'Declined'
			$Result.Message = 'Not imported (answered no).'
			Write-Information -MessageData $Result.Message -InformationAction Continue
			Return $Result
		}

		$Target = Format-EscapedLiteral -Value ([String]$Files[0]) -Quote
		$Lines = @(
			'$ErrorActionPreference = ''Stop'''
			'try'
			'{'
			('	$m = Import-Module -Name {0} -Force -PassThru -WarningAction SilentlyContinue' -f $Target)
			'	$r = & $m { Import-MyCatchAuditSpill }'
			'	if ($r.Failed -or -not $r.Elevated) { exit 1 }'
			'	exit 0'
			'}'
			'catch { exit 1 }'
		)
		$Code = Invoke-MyElevatedScript -ScriptLines $Lines
		$Result.ExitCode = $Code
		If ($Code -eq 0)
		{
			$Result.Status = 'Imported'
			$Result.Message = 'The pending catch-audit entries were imported into the persisted log (Origin=Spill).'
		}
		Else
		{
			$Result.Status = 'Failed'
			$Result.Message = ('The administrator step did not complete (code {0}); nothing was imported.' -f $Code)
		}
		Write-Information -MessageData $Result.Message -InformationAction Continue
		Return $Result
	}
	# No Write-MyCatchAudit here on purpose: a failed or refused elevation must not create the next entry to import.
	Catch
	{
		$Result.Status = 'Failed'
		$Result.Message = ('Spill entries were not imported: {0}' -f $_.Exception.Message)
		Write-Information -MessageData $Result.Message -InformationAction Continue
		Return $Result
	}
}
