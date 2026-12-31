# VENDORED from CommonScripts\0.2\FunctionsWindows\Invoke-MyElevatedScript.ps1 by Sync-SharedUtilities [SHA256 FEC7BE032D98CF8DD45291D1D3A647F199489908BCAF54C764162196CCC5CDC1] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
Function New-MyDirectoryWithAcl
{
	# Creates a directory WITH its security descriptor in one call, so there is no moment when it exists with inherited permissions.
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Internal helper whose only purpose is to create the directory.')]
	[CmdletBinding()]
	Param ([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl)
	try
	{
		$Info = New-Object System.IO.DirectoryInfo ($Path)
		# Windows PowerShell (.NET Framework) has DirectoryInfo.Create(DirectorySecurity); PowerShell 7 has the extension method.
		if ($PSVersionTable.PSEdition -eq 'Core') { $null = [System.IO.FileSystemAclExtensions]::Create($Info, $Acl) }
		else { $Info.Create($Acl) }
		if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw ('the directory [{0}] was not created' -f $Path) }
	}
	catch
	{
		throw ('New-MyDirectoryWithAcl: {0}' -f $_.Exception.Message)
	}
}

Function New-MyLockedWorkFolder
{
	# Creates <Root>\<Prefix>-<guid> with its final ACL in one step, then checks the result:
	#   Administrators, SYSTEM: full control (inherited by what is created inside).
	#   OWNER RIGHTS: read permissions only, so the creating user cannot rewrite the ACL later.
	#   current user: on the folder itself list/read + create files; on files inside only read. A user can therefore
	#   drop a file in (the creating handle may write it) but can no longer open it for writing, replace, delete or
	#   re-permission it, so an elevated process that runs it later runs what was written.
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Internal helper whose only purpose is to create the locked-down work folder.')]
	[CmdletBinding()]
	Param ([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Prefix)
	try
	{
		$Path = Join-Path -Path $Root -ChildPath ('{0}-{1}' -f $Prefix, [Guid]::NewGuid().ToString('N'))
		$Admins = New-Object System.Security.Principal.SecurityIdentifier ([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
		$System = New-Object System.Security.Principal.SecurityIdentifier ([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
		$OwnerRights = New-Object System.Security.Principal.SecurityIdentifier 'S-1-3-4'
		$Me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
		$Acl = New-Object System.Security.AccessControl.DirectorySecurity
		$Acl.SetAccessRuleProtection($true, $false)
		$Both = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
		$None = [System.Security.AccessControl.PropagationFlags]::None
		$InheritOnly = [System.Security.AccessControl.PropagationFlags]::InheritOnly
		foreach ($Sid in $Admins, $System)
		{ $Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule ($Sid, 'FullControl', $Both, $None, 'Allow'))) }
		$Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule ($OwnerRights, 'ReadPermissions', $Both, $None, 'Allow')))
		$Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule ($Me, 'ReadAndExecute, CreateFiles', 'None', $None, 'Allow')))
		$Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule ($Me, 'Read', 'ObjectInherit', $InheritOnly, 'Allow')))
		New-MyDirectoryWithAcl -Path $Path -Acl $Acl
		# Verify: protected, only the expected principals, and nothing that lets the user write, delete or re-permission files.
		$Check = Get-Acl -LiteralPath $Path -ErrorAction Stop
		$Problem = ''
		if (-not $Check.AreAccessRulesProtected) { $Problem = 'the ACL still inherits' }
		$Forbidden = [System.Security.AccessControl.FileSystemRights]'AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
		foreach ($Rule in $Check.Access)
		{
			if ($Rule.AccessControlType -ne 'Allow') { continue }
			$Who = $Rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
			if ($Who -in $Admins, $System, $OwnerRights -and $Who -ne $OwnerRights) { continue }
			if ($Who -eq $OwnerRights)
			{
				if (($Rule.FileSystemRights -band (-bnot [System.Security.AccessControl.FileSystemRights]'ReadPermissions, Synchronize')) -ne 0) { $Problem = 'the OWNER RIGHTS entry grants more than read permissions' }
			}
			elseif ($Who -eq $Me)
			{
				if (($Rule.FileSystemRights -band $Forbidden) -ne 0) { $Problem = 'the user entry grants write, delete or permission rights' }
				if (($Rule.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ObjectInherit) -ne 0 -and ($Rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::WriteData) -ne 0) { $Problem = 'the user entry lets the user write files' }
			}
			else { $Problem = ('unexpected access entry for {0}' -f $Who.Value) }
		}
		if ($Problem)
		{
			$CleanupResult = ''
			try { [System.IO.Directory]::Delete($Path, $true) } catch { $CleanupResult = (' (and it could not be removed: {0})' -f $_.Exception.Message) }
			throw ('the work folder [{0}] could not be locked down: {1}{2}' -f $Path, $Problem, $CleanupResult)
		}
		return $Path
	}
	catch
	{
		throw ('New-MyLockedWorkFolder: {0}' -f $_.Exception.Message)
	}
}

Function Write-MyLockedWorkFile
{
	# Creates a NEW file in a folder made by New-MyLockedWorkFolder (UTF-8 with BOM; never overwrites).
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Internal helper whose only purpose is to write the work file.')]
	[CmdletBinding()]
	Param ([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string[]]$Lines)
	try
	{
		$Stream = New-Object System.IO.FileStream ($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
		try
		{
			$Writer = New-Object System.IO.StreamWriter ($Stream, (New-Object System.Text.UTF8Encoding $true))
			foreach ($Line in $Lines) { $Writer.WriteLine($Line) }
			$Writer.Flush()
		}
		finally { $Stream.Dispose() }
	}
	catch
	{
		throw ('Write-MyLockedWorkFile: {0}' -f $_.Exception.Message)
	}
}

# Traced with -Option 5, 6 or 7 only: helper of the traced Invoke-MyElevatedScript, runs once per launch.
Function Remove-MyStaleWorkFolder
{
	# Removes Invoke-MyElevatedScript work folders older than a day (a declined UAC prompt leaves one that its creator cannot delete).
	# Needs rights on the folders, so it only succeeds in an elevated process; never follows a reparse point.
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Internal housekeeping helper; best-effort by design.')]
	[CmdletBinding()]
	Param ([Parameter(Mandatory)][string]$Root)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	try
	{
		foreach ($Dir in @(Get-ChildItem -LiteralPath $Root -Directory -Force -ErrorAction Stop))
		{
			if ($Dir.Name -notmatch '^Invoke-MyElevatedScript-[0-9a-f]{32}$') { continue }
			if ($Dir.LastWriteTime -gt (Get-Date).AddDays(-1)) { continue }
			if (($Dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
			# SILENT-OK: a left-over folder that cannot be removed now is tried again by the next run.
			try { [System.IO.Directory]::Delete($Dir.FullName, $true) } catch { $null = $_ }
		}
	}
	# SILENT-OK: housekeeping of old folders only; a normal user may not list them, and nothing depends on it.
	catch
	{
		$null = $_
	}
}

Function Invoke-MyElevatedScript
{
	<#
		.SYNOPSIS
		Runs a block of PowerShell script lines elevated and returns its exit code.

		.DESCRIPTION
		Writes the supplied lines to script.ps1 in a freshly created folder under ProgramData. The folder is created
		with its final ACL in one step (only Administrators and SYSTEM can change what is in it) and the ACL is
		verified before the file is written. The script then runs directly when the current session is already
		elevated, otherwise through a single UAC-elevated child process launched with the current host (pwsh or
		Windows PowerShell). That child first compares the SHA-256 of script.ps1 with the value recorded when it was
		written and runs nothing on a mismatch (exit 3). The script must end by calling `exit <code>` (0 = success).

		The folder is removed afterwards (by the elevated process when this session is not elevated). If the UAC
		prompt is declined this session cannot delete the folder by design; the next elevated call removes work
		folders older than a day.

		Generic helper so callers (e.g. New-MyScheduledTask, Remove-MyScheduledTask) do not each repeat the
		in-process-vs-Runas plumbing. The caller is responsible for any error-detail channel (e.g. having the
		script write a message to a file path it baked into the lines).

		.PARAMETER ScriptLines
		The script body, one array element per line. Must finish with `exit <code>`.

		.OUTPUTS
		[int] the script's exit code, or 3 if the elevated process could not be started or the script failed
		the SHA-256 check.
	#>

	[CmdletBinding(PositionalBinding = $False)]
	Param (
		[Parameter(Mandatory = $True)]
		[ValidateNotNull()]
		[String[]]$ScriptLines
	)

	If ((1 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	$Private:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
	$Private:Code = 3
	$Private:WorkFolder = $null
	try
	{
		# The script is written into a folder created with its lock-down ACL (see New-MyLockedWorkFolder): once it
		# exists, no process of the invoking user can alter it while the UAC prompt is open.
		$Private:WorkFolder = New-MyLockedWorkFolder -Root $env:ProgramData -Prefix 'Invoke-MyElevatedScript'
		$Private:TempPs1 = Join-Path $Private:WorkFolder 'script.ps1'
		# UTF-8 WITH BOM: Windows PowerShell 5.1 reads a BOM-less script as ANSI and would mangle non-ASCII text.
		Write-MyLockedWorkFile -Path $Private:TempPs1 -Lines $ScriptLines
		if ($Private:IsAdmin)
		{
			Remove-MyStaleWorkFolder -Root $env:ProgramData
			& $Private:TempPs1
			$Private:Code = $LASTEXITCODE
		}
		else
		{
			Write-Host "`nThis step needs administrator rights - a UAC prompt will appear." -ForegroundColor Yellow
			$Private:PsHost = (Get-Process -Id $PID).Path
			$Private:Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Private:TempPs1 -ErrorAction Stop).Hash
			$Private:Quoted = @($Private:TempPs1, $Private:WorkFolder, $Private:Hash, $env:ProgramData | ForEach-Object { Format-EscapedLiteral -Value $_ -Quote })
			# One readable -Command: check the file's hash, run the locked script, remove its folder (this user cannot), remove
			# stale folders left by declined prompts, and pass the exit code on.
			$Private:Cmd = '$c = 3; try { if ((Get-FileHash -Algorithm SHA256 -LiteralPath ' + $Private:Quoted[0] + ').Hash -eq ' + $Private:Quoted[2] + ') { & ' + $Private:Quoted[0] + '; $c = $LASTEXITCODE; if ($null -eq $c) { $c = 1 } } } catch { $c = 1 } finally { try { [System.IO.Directory]::Delete(' + $Private:Quoted[1] + ', $true) } catch { $null = $_ } }; ' +
			'try { Get-ChildItem -LiteralPath ' + $Private:Quoted[3] + ' -Directory -Force | Where-Object { $_.Name -match ''^Invoke-MyElevatedScript-[0-9a-f]{32}$'' -and $_.LastWriteTime -lt (Get-Date).AddDays(-1) -and -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) } | ForEach-Object { [System.IO.Directory]::Delete($_.FullName, $true) } } catch { $null = $_ }; exit $c'
			$Private:Args = '-NoProfile -ExecutionPolicy RemoteSigned -Command "{0}"' -f $Private:Cmd
			$Private:Proc = Start-Process -FilePath $Private:PsHost -Verb Runas -Wait -PassThru `
				-ArgumentList $Private:Args -ErrorAction Stop
			$Private:Code = $Private:Proc.ExitCode
		}
	}
	catch
	{
		Write-Host ('Could not start the elevated step: {0}' -f $_.Exception.Message) -ForegroundColor Red
		$Private:Code = 3
	}
	finally
	{
		# Works when this session is elevated; otherwise the elevated command above has already removed the folder.
		if ($Private:WorkFolder -and (Test-Path -LiteralPath $Private:WorkFolder))
		{ try { [System.IO.Directory]::Delete($Private:WorkFolder, $true) } catch { $null = $_ } }
	}

	return $Private:Code
}
