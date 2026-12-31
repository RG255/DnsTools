# VENDORED from CommonScripts\0.2\Functions\Protect-MyCatchAuditSpillFolder.ps1 by Sync-SharedUtilities [SHA256 6E8D3BCAE6BD72EACA1C584EC642A7A43BB602D6879CE10742B0A8F4F8C8E3E2] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
Function Protect-MyCatchAuditSpillFolder
{
	<#
		.SYNOPSIS
		Locks down the catch-audit spill folder so any local user can add a spill file but cannot read or change other
		people's - or, with -Check, reports whether it is locked down.

		.DESCRIPTION
		Non-elevated processes whose catch-audit entry cannot be written to the persisted log save it to
		<ProgramData>\CatchAudit\Spill (see Get-MyCatchAuditSpillPath). A folder created there by an ordinary process
		inherits ProgramData's loose defaults, so lock it down once from an ELEVATED prompt (Deploy-Modules does this
		on every deploy). Same pattern as Protect-MyFunctionTraceFolder:

		    SYSTEM, Administrators   full control (inherited by the spill files and the Imported / Rejected folders)
		    Users                    this folder ONLY (not inherited): read+execute (list it) and add a file.
		                             No read of other people's spill files, no subfolders.
		    CREATOR OWNER            modify, inherited by new files - so each writer keeps appending to, and can
		                             remove, its OWN spill file

		An elevated import (Import-MyCatchAuditSpill) runs as an administrator and can read, move and archive every
		file. -Check reports a folder with an inheritable Users allow entry or any Users right wider than list + add a file
		as NOT locked down, and also reports a folder whose Users entry lacks the add-a-file right, because the spill write would
		then silently fail and entries would be lost.

		THE PARENT IS LOCKED TOO (standard ...\CatchAudit\Spill layout only). Only elevated code may write the persisted
		log, so every ordinary process spills:

		    CatchAudit folder   SYSTEM, Administrators full control; Users read + execute (inherited by the persisted
		                        log and its archives, so Get-MyCatchAuditLog and the import-time notice still work);
		                        nothing inherited; Administrators own it, the persisted log and its archives.
		                        Users can neither create the log there nor append to it.

		An ordinary process whose write is then denied (UnauthorizedAccessException) spills as described above.
		The Spill folder keeps its own protected ACL, so the parent's ACL never reaches it. Apply the lock-down only from an
		elevated prompt (Deploy-Modules and the elevated import do): until then the old behaviour stays, where the first
		process to write creates the persisted log.

		The owner of a folder can always rewrite its ACL, so applying also makes Administrators the owner of the spill folder,
		its Imported / Rejected folders, the CatchAudit folder and the files directly in it, and -Check reports a foreign owner.
		An Imported / Rejected folder that is a link (junction or symbolic link) is reported by -Check; applying removes the
		link itself, never its target. A CatchAudit folder or a file in it that is a link is reported and left alone.

		Existing files are reset to inherit the new ACL. Nothing else is deleted or moved.

		.PARAMETER Path
		The spill folder. Default: the folder Get-MyCatchAuditSpillPath resolves.

		.PARAMETER Check
		Report only; change nothing and need no elevation.

		.PARAMETER FolderOnly
		With -Check: inspect just the folders, not each existing file (the spill files and the files in the CatchAudit folder).

		.EXAMPLE
		Protect-MyCatchAuditSpillFolder            # apply, from an elevated prompt

		.EXAMPLE
		Protect-MyCatchAuditSpillFolder -Check     # is it locked down?

		.OUTPUTS
		[PSCustomObject] Path, LockedDown, Applied, Problems (and HiddenFiles: files owned by other accounts that this
		account cannot inspect - the intended protection, counted rather than hidden).
	#>
	[CmdletBinding(SupportsShouldProcess)]
	[OutputType([PSCustomObject])]
	Param (
		[String]$Path,
		[Switch]$Check,
		[Switch]$FolderOnly
	)

	Try
	{
		If (-not $Path) { $Path = Get-MyCatchAuditSpillPath -NoCreate }

		# Well-known SIDs, never account names (locale-proof): SYSTEM, Administrators, Users, CREATOR OWNER.
		$Loose = @('S-1-5-32-545', 'S-1-1-0', 'S-1-5-11')
		# Owners that are acceptable (SYSTEM, Administrators, TrustedInstaller): the owner of a folder can always rewrite its ACL.
		$TrustedOwner = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
		# Rights that change a file or folder, replace it or change who may; nobody outside $TrustedOwner may hold them on the CatchAudit folder.
		$WriteBits = [int]([Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership')
		$CatchAuditFolder = Split-Path -Path $Path -Parent
		$IsStandardLayout = ((Split-Path -Path $Path -Leaf) -eq 'Spill' -and (Split-Path -Path $CatchAuditFolder -Leaf) -eq 'CatchAudit')

		# True when the item itself is a link or junction, including a DANGLING one (Test-Path follows the link and says false for those).
		# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
		Function Test-LinkItem
		{
			Param ([String]$Item)
			$Found = Get-Item -LiteralPath $Item -Force -ErrorAction SilentlyContinue
			Return [Bool]($Found -and ($Found.Attributes -band [IO.FileAttributes]::ReparsePoint))
		}

		# Problems with a folder's owner or with being a link; $Folder must exist.
		# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
		Function Get-OwnerLinkProblem
		{
			Param ([String]$Folder, [String]$Label)
			$Found = New-Object Collections.Generic.List[String]
			If ((Get-Item -LiteralPath $Folder -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)
			{ [void]$Found.Add(('{0} is a link (junction or symbolic link)' -f $Label)) }
			Else
			{
				$OwnerSid = (Get-Acl -LiteralPath $Folder).GetOwner([Security.Principal.SecurityIdentifier]).Value
				If ($TrustedOwner -notcontains $OwnerSid) { [void]$Found.Add(('{0} is owned by {1}, not Administrators/SYSTEM (the owner can always rewrite its permissions)' -f $Label, $OwnerSid)) }
			}
			Return @($Found)
		}

		# Write rights an Allow entry of $Acl gives to anyone outside $TrustedOwner (children count too, so inherit-only entries are included); one text per entry.
		# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
		Function Get-WriteEntryProblem
		{
			Param ($Acl, [String]$Label)
			$Found = New-Object Collections.Generic.List[String]
			ForEach ($Rule in $Acl.Access)
			{
				If ($Rule.AccessControlType -ne 'Allow') { Continue }
				$Sid = $null
				Try { $Sid = $Rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } Catch { [void]$Found.Add(('{0} has an access entry for {1}, which is not a SID' -f $Label, $Rule.IdentityReference.Value)); Continue }
				If ($TrustedOwner -contains $Sid) { Continue }
				If (([int]$Rule.FileSystemRights -band $WriteBits) -ne 0) { [void]$Found.Add(('{0} lets {1} write ({2}): only elevated code may write the persisted log' -f $Label, $Rule.IdentityReference.Value, $Rule.FileSystemRights)) }
			}
			Return @($Found)
		}

		# The CatchAudit folder: not a link, a trusted owner, protected, nobody but SYSTEM / Administrators may write in it, and the
		# same for the files directly in it (the persisted log and its archives).
		# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
		Function Get-ParentProblem
		{
			Param ([String]$Folder, [Bool]$SkipFiles)
			$Found = New-Object Collections.Generic.List[String]
			ForEach ($Item in @(Get-OwnerLinkProblem -Folder $Folder -Label 'the CatchAudit folder')) { [void]$Found.Add($Item) }
			If ((Get-Item -LiteralPath $Folder -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { Return @($Found) }
			$ParentAcl = Get-Acl -LiteralPath $Folder
			If (-not $ParentAcl.AreAccessRulesProtected) { [void]$Found.Add('the CatchAudit folder still inherits its permissions (ordinary users can create the persisted log there)') }
			ForEach ($Item in @(Get-WriteEntryProblem -Acl $ParentAcl -Label 'the CatchAudit folder')) { [void]$Found.Add($Item) }
			If (-not $SkipFiles)
			{
				ForEach ($File in @(Get-ChildItem -LiteralPath $Folder -File -Force))
				{
					If ($File.Attributes -band [IO.FileAttributes]::ReparsePoint) { [void]$Found.Add(('{0} is a link (junction or symbolic link)' -f $File.Name)); Continue }
					$FileAcl = $null
					Try { $FileAcl = Get-Acl -LiteralPath $File.FullName }
					Catch
					{
						If ($_.Exception -is [UnauthorizedAccessException]) { $State.Hidden++; Continue }
						Throw
					}
					$FileOwner = $FileAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
					If ($TrustedOwner -notcontains $FileOwner) { [void]$Found.Add(('{0} is owned by {1}, not Administrators/SYSTEM (the owner can always rewrite its permissions)' -f $File.Name, $FileOwner)) }
					ForEach ($Item in @(Get-WriteEntryProblem -Acl $FileAcl -Label $File.Name)) { [void]$Found.Add($Item) }
				}
			}
			Return @($Found)
		}

		# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
		Function Get-SpillFolderProblem
		{
			Param ([String]$Folder, [Bool]$SkipFiles)
			$Problems = New-Object Collections.Generic.List[String]
			If (-not (Test-Path -LiteralPath $Folder))
			{
				If (Test-LinkItem -Item $Folder) { [void]$Problems.Add('the spill folder is a link whose target does not exist') }
				Else { [void]$Problems.Add('folder does not exist') }
				If ($IsStandardLayout -and (Test-LinkItem -Item $CatchAuditFolder)) { [void]$Problems.Add('the CatchAudit folder is a link (junction or symbolic link)') }
				Return @($Problems)
			}
			$Acl = Get-Acl -LiteralPath $Folder
			If (-not $Acl.AreAccessRulesProtected) { [void]$Problems.Add('inheritance from the parent folder is still enabled') }
			$UsersCanAdd = $false
			# The intended Users right on the folder is exactly list (read+execute) + add a file; anything beyond it is too wide.
			$AllowedBits = [int]([Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::CreateFiles -bor [Security.AccessControl.FileSystemRights]::Synchronize)
			ForEach ($Rule in $Acl.Access)
			{
				$Sid = $null
				Try { $Sid = $Rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } Catch { Continue }
				If ($Loose -notcontains $Sid -or $Rule.AccessControlType -ne 'Allow') { Continue }
				If ($Rule.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit)
				{ [void]$Problems.Add(('{0} has an inheritable (file-level) allow entry: {1}' -f $Rule.IdentityReference.Value, $Rule.FileSystemRights)) }
				ElseIf (([int]$Rule.FileSystemRights -band (-bnot $AllowedBits)) -ne 0)
				{ [void]$Problems.Add(('{0} has a wider allow entry than list + add a file: {1}' -f $Rule.IdentityReference.Value, $Rule.FileSystemRights)) }
				If ($Rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::CreateFiles) { $UsersCanAdd = $true }
			}
			If (-not $UsersCanAdd) { [void]$Problems.Add('Users cannot add a file to the folder (spill writes would fail)') }
			ForEach ($Item in @(Get-OwnerLinkProblem -Folder $Folder -Label 'the spill folder')) { [void]$Problems.Add($Item) }
			ForEach ($SubName in 'Imported', 'Rejected')
			{
				$SubPath = Join-Path -Path $Folder -ChildPath $SubName
				If (Test-Path -LiteralPath $SubPath) { ForEach ($Item in @(Get-OwnerLinkProblem -Folder $SubPath -Label ('the ' + $SubName + ' folder'))) { [void]$Problems.Add($Item) } }
			}
			# The CatchAudit folder is part of the lock-down: only elevated code may write the persisted log.
			If ($IsStandardLayout -and ((Test-Path -LiteralPath $CatchAuditFolder) -or (Test-LinkItem -Item $CatchAuditFolder))) { ForEach ($Item in @(Get-ParentProblem -Folder $CatchAuditFolder -SkipFiles $SkipFiles)) { [void]$Problems.Add($Item) } }
			If (-not $SkipFiles)
			{
				$Exposed = 0
				ForEach ($File in @(Get-ChildItem -LiteralPath $Folder -File -Force))
				{
					$FileAcl = $null
					Try { $FileAcl = Get-Acl -LiteralPath $File.FullName }
					Catch
					{
						# A file whose ACL this account cannot even read is protected from this account - the
						# locked-down state, not a problem. Counted and reported; any other failure is real.
						If ($_.Exception -is [UnauthorizedAccessException]) { $State.Hidden++; Continue }
						Throw
					}
					ForEach ($Rule in $FileAcl.Access)
					{
						$Sid = $null
						Try { $Sid = $Rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } Catch { Continue }
						If ($Loose -contains $Sid -and $Rule.AccessControlType -eq 'Allow') { $Exposed++; Break }
					}
				}
				If ($Exposed -gt 0) { [void]$Problems.Add(('{0} existing file(s) still readable by Users/Everyone/Authenticated Users' -f $Exposed)) }
			}
			Return @($Problems)
		}

		$State = @{ Hidden = 0 }
		If ($Check)
		{
			$Found = @(Get-SpillFolderProblem -Folder $Path -SkipFiles ([Bool]$FolderOnly))
			Return [PSCustomObject]@{ Path = $Path; LockedDown = ($Found.Count -eq 0); Applied = $false; Problems = $Found; HiddenFiles = $State.Hidden }
		}

		$IsAdmin = [Bool](Test-MyCatchAuditElevated)
		If (-not $IsAdmin)
		{
			Write-Error -Message 'Protect-MyCatchAuditSpillFolder needs an elevated PowerShell to change the ACL. Use -Check to only report.'
			Return [PSCustomObject]@{ Path = $Path; LockedDown = $false; Applied = $false; Problems = @('not elevated'); HiddenFiles = 0 }
		}

		If ($PSCmdlet.ShouldProcess($Path, 'Restrict the ACL so users can add but not read each other''s spill files'))
		{
			# Nothing is created or changed before the links are checked: the CatchAudit parent (standard layout only: for another path the
			# parent is the caller's own choice and is not locked down here) and the folder itself, a dangling link included.
			If ($IsStandardLayout -and (Test-LinkItem -Item $CatchAuditFolder))
			{ Throw ('Refusing to create or change {0}: the CatchAudit folder {1} is a link or junction. Remove the link and run again.' -f $Path, $CatchAuditFolder) }
			If (Test-LinkItem -Item $Path)
			{ Throw ('Refusing to change the ACL of {0}: it is a link or junction, and icacls would follow it to its target. Remove the link and run again.' -f $Path) }
			If (-not (Test-Path -LiteralPath $Path)) { $null = New-Item -Path $Path -ItemType Directory -Force }
			& icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(RX,WD)' '*S-1-3-0:(OI)(IO)(M)' | Out-Null
			If ($LASTEXITCODE -ne 0) { Throw ('icacls failed on {0} (exit {1})' -f $Path, $LASTEXITCODE) }
			# The owner can always rewrite the ACL, so a folder created by an ordinary process is handed to Administrators.
			& icacls.exe $Path /setowner '*S-1-5-32-544' /C /Q | Out-Null
			If ($LASTEXITCODE -ne 0) { Throw ('icacls could not set the owner of {0} (exit {1})' -f $Path, $LASTEXITCODE) }
			If (@(Get-ChildItem -LiteralPath $Path -File -Force).Count -gt 0)
			{ & icacls.exe (Join-Path -Path $Path -ChildPath '*') /reset /C /Q | Out-Null }
			# Imported / Rejected: a link here would send moved files elsewhere, so a link is removed (the link only, never its target);
			# a real folder gets the same owner and inherits the ACL again.
			ForEach ($SubName in 'Imported', 'Rejected')
			{
				$SubPath = Join-Path -Path $Path -ChildPath $SubName
				If (-not (Test-Path -LiteralPath $SubPath)) { Continue }
				If ((Get-Item -LiteralPath $SubPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)
				{
					Write-Warning -Message ('Protect-MyCatchAuditSpillFolder: {0} was a link; the link was removed' -f $SubPath)
					[IO.Directory]::Delete($SubPath)
				}
				Else
				{
					& icacls.exe $SubPath /setowner '*S-1-5-32-544' /C /Q | Out-Null
					& icacls.exe $SubPath /reset /C /Q | Out-Null
				}
			}
			# The CatchAudit folder: SYSTEM / Administrators write, Users read + execute only, Administrators own it and the files
			# directly in it. Done after the spill folder exists (ordinary users can no longer create anything here). A link is left alone;
			# -Check reports it. The spill folder has a protected ACL, so none of this reaches it.
			If ($IsStandardLayout -and (Test-Path -LiteralPath $CatchAuditFolder))
			{
				If ((Get-Item -LiteralPath $CatchAuditFolder -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)
				{ Write-Warning -Message ('Protect-MyCatchAuditSpillFolder: {0} is a link; it was not changed' -f $CatchAuditFolder) }
				ElseIf ($PSCmdlet.ShouldProcess($CatchAuditFolder, 'Allow only administrators to write the persisted catch-audit log (users read only)'))
				{
					& icacls.exe $CatchAuditFolder /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
					If ($LASTEXITCODE -ne 0) { Throw ('icacls failed on {0} (exit {1})' -f $CatchAuditFolder, $LASTEXITCODE) }
					& icacls.exe $CatchAuditFolder /setowner '*S-1-5-32-544' /C /Q | Out-Null
					If ($LASTEXITCODE -ne 0) { Throw ('icacls could not set the owner of {0} (exit {1})' -f $CatchAuditFolder, $LASTEXITCODE) }
					# The persisted log and its archives: inherit the new ACL again and belong to Administrators (never touch a link).
					ForEach ($File in @(Get-ChildItem -LiteralPath $CatchAuditFolder -File -Force))
					{
						If ($File.Attributes -band [IO.FileAttributes]::ReparsePoint) { Write-Warning -Message ('Protect-MyCatchAuditSpillFolder: {0} is a link; it was not changed' -f $File.FullName); Continue }
						& icacls.exe $File.FullName /reset /C /Q | Out-Null
						& icacls.exe $File.FullName /setowner '*S-1-5-32-544' /C /Q | Out-Null
					}
				}
			}
			$After = @(Get-SpillFolderProblem -Folder $Path -SkipFiles $false)
			Return [PSCustomObject]@{ Path = $Path; LockedDown = ($After.Count -eq 0); Applied = $true; Problems = $After; HiddenFiles = $State.Hidden }
		}
		Return [PSCustomObject]@{ Path = $Path; LockedDown = $false; Applied = $false; Problems = @('-WhatIf: nothing changed'); HiddenFiles = 0 }
	}
	Catch
	{
		Write-MyCatchAudit -Source 'Protect-MyCatchAuditSpillFolder: locking down the spill folder' -ErrorRecord $_
		Throw
	}
}
