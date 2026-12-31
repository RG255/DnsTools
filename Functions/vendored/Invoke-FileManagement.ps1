# VENDORED from CommonScripts\0.2\Functions\Invoke-FileManagement.ps1 by Sync-SharedUtilities [SHA256 2C5DAAA9F7AD4E0CEF10F7AC31C8D5308EAE678835B6819B1B321D3A812E4F48] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
Function Invoke-FileManagement
{
	<#
		.SYNOPSIS
		Manages files by age, count, or size with optional log rotation.

		.DESCRIPTION
		Deletes or rotates files matching a path pattern based on one of four rules:

		  DaysOld      - delete files older than N days
		  Number       - keep only the N most recent files
		  NumberAndDays - keep only the N most recent AND delete files older than N days
		  Size         - rotate one log file when it exceeds the size limit, keeping KeepCopies files (the
		                 current log counts as one)

		The rule is selected automatically based on which parameters are provided.

		Size rule: the rotated copy is named <name>_<yyyyMMdd_HHmmss><extension> from the time of the rotation
		(with _1, _2 ... added if that name exists). Only files with exactly that shape count as copies
		of this log; 'app2.log' or 'app-errors.log' are never touched when rotating 'app.log'. A name such as
		'my.app.log' keeps 'my.app' as its name and '.log' as its extension.

		The 'Deleting: ...' lines are shown on the host for an interactive user only; nothing is written to
		the output stream.

		.PARAMETER FilePath
		Path (or wildcard pattern) for the files to manage. Must resolve to at
		least one existing file.

		.PARAMETER DaysOld
		Delete files last written more than this many days ago. Default: 0 (disabled).

		.PARAMETER NumberOfFiles
		Keep no more than this many files. Default: 0 (disabled).

		.PARAMETER Size
		Selects the Size rule (any value above 0). It is also the size limit in bytes unless
		-MaxLogSizeBytes is given. Default: 0 (disabled).

		.PARAMETER MaxLogSizeBytes
		Size limit in bytes before rotation, overriding the -Size value (Size option). Default: 0 (use -Size).

		.PARAMETER KeepCopies
		Number of rotated copies to keep (Size option). Default: 5.

		.PARAMETER PathToLogFile
		Full path to the log file for deletion messages. Ignored if empty.

		.PARAMETER LogLevel
		Minimum log level to write deletion messages. Default: 0.

		.PARAMETER Encoding
		File encoding for log entries written during rotation. Default: UTF8.

		.EXAMPLE
		Invoke-FileManagement -FilePath 'C:\Logs\app*.log' -DaysOld 30

		.EXAMPLE
		Invoke-FileManagement -FilePath 'C:\Logs\app*.log' -NumberOfFiles 10

		.EXAMPLE
		Invoke-FileManagement -FilePath 'C:\Logs\app.log' -Size 1 -MaxLogSizeBytes 1048576 -KeepCopies 3
	#>

	[CmdletBinding(PositionalBinding = $False)]
	Param (
		[Parameter(Mandatory = $True, HelpMessage = 'Please supply file name or names!')]
		[ValidateNotNullOrEmpty()]
		[ValidateScript({ Test-Path -Path $_ -PathType Leaf })]
		[String]$FilePath,

		[Int]$DaysOld       = [int]0,
		[Int]$NumberOfFiles = [int]0,
		[Int]$Size          = [int]0,
		[Int]$MaxLogSizeBytes = [int]0,
		[Int]$KeepCopies    = [int]5,

		[String]$PathToLogFile = '',
		[Int]$LogLevel         = [int]0,
		[String]$Encoding      = 'UTF8'
	)

	If ((1 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	if ($Size -gt [int]0)
	{ $Private:Option = 'Size' }
	elseif ($DaysOld -gt [int]0 -and $NumberOfFiles -gt [int]0)
	{ $Private:Option = 'NumberAndDays' }
	elseif ($DaysOld -gt [int]0)
	{ $Private:Option = 'DaysOld' }
	elseif ($NumberOfFiles -gt [int]0)
	{ $Private:Option = 'Number' }
	else
	{
		# Write-Error, NOT a bare string. This emitted the message to the SUCCESS stream, so a
		# caller writing '$Result = Invoke-FileManagement ...' received the ERROR TEXT as the
		# result - truthy, non-empty and indistinguishable from a real answer. Anything testing
		# 'if ($Result)' therefore treated a rejected call as a successful one.
		# The caller now gets $null plus a real error record. Vendored into every consumer, so
		# this shape was replicated everywhere.
		Write-Error 'Invoke-FileManagement: Size, DaysOld, NumberOfFiles, or a combination of DaysOld and NumberOfFiles must be greater than zero.'
		return
	}

	$Private:Dir = Split-Path -Path $FilePath -Parent

	switch ($Private:Option)
	{
		'DaysOld'
		{
			foreach ($Private:File in (Get-Item -Path $FilePath))
			{
				if ($Private:File.LastWriteTime.ToFileTimeUtc() -lt (Get-Date).AddDays(-$DaysOld).ToFileTimeUtc())
				{
					if (Test-Path -LiteralPath $Private:File.FullName)
					{
						if ([Environment]::UserInteractive)
						{ Write-Host ('Deleting: {0}' -f $Private:File.FullName) }
						try
						{ Remove-Item -LiteralPath $Private:File.FullName -ErrorAction Stop }
						catch
						{ Write-Warning ('Invoke-FileManagement: could not delete [{0}]: {1}' -f $Private:File.FullName, $_.Exception.Message)
							Write-MyCatchAudit -Source 'Invoke-FileManagement: delete one expired file (DaysOld rule) - best-effort housekeeping, one locked/undeletable file must not stop the rest' -ErrorRecord $_
						}
					}
				}
			}
		}

		'Number'
		{
			# Newest first by LastWriteTime; everything from index NumberOfFiles onward is excess.
			[Array]$Private:FileNames = @(Get-Item -Path $FilePath | Sort-Object -Property LastWriteTime, Name -Descending).FullName
			$Private:Count = [int]$Private:FileNames.Count - 1
			while ($Private:Count -ge $NumberOfFiles)
			{
				if (Test-Path -LiteralPath $Private:FileNames[$Private:Count])
				{
					if ($LogLevel -gt [int]0)
					{ 'Deleting: {0}' -f $Private:FileNames[$Private:Count] | Write-MyLog -PathToLogFile $PathToLogFile }
					try
					{ Remove-Item -LiteralPath $Private:FileNames[$Private:Count] -ErrorAction Stop }
					catch
					{ Write-Warning ('Invoke-FileManagement: could not delete [{0}]: {1}' -f $Private:FileNames[$Private:Count], $_.Exception.Message)
						Write-MyCatchAudit -Source 'Invoke-FileManagement: delete one excess file (Number rule) - best-effort housekeeping, one locked/undeletable file must not stop the rest' -ErrorRecord $_
					}
				}
				$Private:Count--
			}
		}

		'NumberAndDays'
		{
			# Newest first by LastWriteTime; only files beyond the newest NumberOfFiles AND older than DaysOld go.
			$Private:FileNames = @(Get-Item -Path $FilePath | Sort-Object -Property LastWriteTime, Name -Descending)
			$Private:Count     = [int]$Private:FileNames.Count
			while ($Private:Count -gt $NumberOfFiles)
			{
				$Private:Date    = $Private:FileNames[$Private:Count - 1].LastWriteTime.ToFileTimeUtc()
				$Private:DelFile = Join-Path $Private:Dir $Private:FileNames[$Private:Count - 1].Name
				if ($Private:Date -lt (Get-Date).AddDays(-$DaysOld).ToFileTimeUtc())
				{
					if (Test-Path -LiteralPath $Private:DelFile)
					{
						if ([Environment]::UserInteractive)
						{ Write-Host ('Deleting: {0}' -f $Private:DelFile) }
						try
						{ Remove-Item -LiteralPath $Private:DelFile -ErrorAction Stop }
						catch
						{ Write-Warning ('Invoke-FileManagement: could not delete [{0}]: {1}' -f $Private:DelFile, $_.Exception.Message)
							Write-MyCatchAudit -Source 'Invoke-FileManagement: delete one expired-and-excess file (NumberAndDays rule) - best-effort housekeeping, one locked/undeletable file must not stop the rest' -ErrorRecord $_
						}
					}
				}
				$Private:Count--
			}
		}

		'Size'
		{
			# The size limit is -MaxLogSizeBytes when given, otherwise the -Size value itself.
			$Private:Limit   = if ($MaxLogSizeBytes -gt [int]0) { $MaxLogSizeBytes } else { $Size }
			$Private:Current = Get-Item -LiteralPath $FilePath -ErrorAction SilentlyContinue
			if ($null -eq $Private:Current -or $Private:Current -is [System.IO.DirectoryInfo] -or @($Private:Current).Count -ne 1)
			{
				Write-Warning ('Invoke-FileManagement: the Size rule needs one existing file, not a pattern: [{0}]' -f $FilePath)
			}
			elseif ($Private:Current.Length -gt $Private:Limit)
			{
				$Private:Parent = $Private:Current.DirectoryName
				$Private:Name   = [System.IO.Path]::GetFileNameWithoutExtension($Private:Current.Name)
				$Private:Ext    = [System.IO.Path]::GetExtension($Private:Current.Name)

				# Rotated copies are exactly <name>_<yyyyMMdd_HHmmss>[_n]<ext> - other files that merely start with the name are not copies.
				$Private:CopyPattern = '^' + [regex]::Escape($Private:Name) + '_\d{8}_\d{6}(_\d+)?' + [regex]::Escape($Private:Ext) + '$'
				$Private:Others = @(Get-ChildItem -LiteralPath $Private:Parent -File -Force | Where-Object { $_.Name -match $Private:CopyPattern } | Sort-Object -Property LastWriteTime, Name)

				# Delete the oldest rotated copies (never the current log) until KeepCopies files remain, counting the current log.
				# Each copy is tried once, so a locked file is skipped instead of retried forever.
				$Private:Total  = [int]$Private:Others.Count + 1
				foreach ($Private:Old in $Private:Others)
				{
					if ($Private:Total -le $KeepCopies) { break }
					try
					{
						Out-File -Encoding $Encoding -LiteralPath $FilePath -Append -InputObject (
							(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' Old Log File deleted: [' + $Private:Old.Name + ']')
						if ([Environment]::UserInteractive)
						{ Write-Host $Private:Old.FullName }
						Remove-Item -LiteralPath $Private:Old.FullName -ErrorAction Stop
						$Private:Total--
					}
					catch
					{ Write-Warning ('Invoke-FileManagement: could not delete [{0}]: {1}' -f $Private:Old.FullName, $_.Exception.Message)
						Write-MyCatchAudit -Source 'Invoke-FileManagement: delete one rotated-out log copy (Size rule) - best-effort housekeeping, one locked/undeletable file must not stop rotation' -ErrorRecord $_
					}
				}

				# The rotated name carries the time of this rotation (a re-created log inherits the old file's creation time, so that
				# time cannot name the copy); a name already taken gets a numeric suffix.
				$Private:Stamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
				$Private:NewName = Join-Path -Path $Private:Parent -ChildPath ($Private:Name + '_' + $Private:Stamp + $Private:Ext)
				$Private:Suffix  = 0
				while ((Test-Path -LiteralPath $Private:NewName) -and $Private:Suffix -lt 1000)
				{
					$Private:Suffix++
					$Private:NewName = Join-Path -Path $Private:Parent -ChildPath ($Private:Name + '_' + $Private:Stamp + '_' + $Private:Suffix + $Private:Ext)
				}
				try
				{
					Move-Item -LiteralPath $FilePath -Destination $Private:NewName -ErrorAction Stop
					Out-File -Encoding $Encoding -LiteralPath $FilePath -Append -InputObject (
						(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + (' New log created, old log renamed to: [{0}]' -f $Private:NewName))
				}
				catch
				{ Write-Warning ('Invoke-FileManagement: log rotation failed for [{0}]: {1}' -f $FilePath, $_.Exception.Message)
					Write-MyCatchAudit -Source 'Invoke-FileManagement: rename the current log to its rotated name and start a new one (Size rule) - a failure here leaves the log unrotated but does not lose the existing file' -ErrorRecord $_
				}
			}
		}
	}
}
