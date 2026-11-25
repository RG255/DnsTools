# VENDORED from CommonScripts\0.2\FunctionsWindows\Get-MyAclPolicy.ps1 by Sync-SharedUtilities [SHA256 7D9317AC6A782EEF7C4832AFE617316F72ECE869335A0FE8CF132CC6B9A413E0] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
Function Get-MyAclPolicy
{
	<#
		.SYNOPSIS
		Returns the named policy table of the admin-only path / ACL checks: which rights count, which scope, which owner rule.

		.DESCRIPTION
		The legitimate differences between the checks are data, not code. Each policy is a hashtable whose keys are
		parameters of Get-MyAclFinding (Mask, Scope, OwnerPolicy, RequireProtected, RequireFullControl, FolderOnlyRight,
		ClosedWorld, OnlySid) and of Get-MyPathAclFinding (AncestorMask, CheckLinks, AllowMissing, CheckSubfolder).

		    AdminOnlyPath    code that will be run elevated: the item and every folder above it
		    AdminOnlyFolder  an install root or module folder; a folder that does not exist yet is judged by its nearest
		                     existing ancestor
		    AdminOnlyModule  AdminOnlyPath plus the immediate sub-folders of the item (a module loader runs every script below)
		    RecoveryFolder   the ACL of one folder whose files must not be changeable; children count (inherit-only entries too)
		    WorkFolder       admin-owned folder where one user may only ADD a file: create-files is allowed on the folder
		                     itself but not inherited to files; the owner is judged by what OWNER RIGHTS leaves it
		    ReadExposure     who can read (confidentiality; the caller warns, it does not fail)

		.PARAMETER Name
		The policy name.

		.OUTPUTS
		[Hashtable] a fresh copy each call (the caller may add or change keys).
	#>
	[CmdletBinding()]
	[OutputType([Hashtable])]
	Param ([Parameter(Mandatory)][ValidateSet('AdminOnlyPath', 'AdminOnlyFolder', 'AdminOnlyModule', 'RecoveryFolder', 'WorkFolder', 'ReadExposure')][String]$Name)

	Try
	{
		$Rights = [System.Security.AccessControl.FileSystemRights]
		# Anything that changes the item, replaces it or changes who may.
		$Write = $Rights::WriteData -bor $Rights::AppendData -bor $Rights::WriteExtendedAttributes -bor $Rights::WriteAttributes -bor $Rights::Delete -bor $Rights::DeleteSubdirectoriesAndFiles -bor $Rights::ChangePermissions -bor $Rights::TakeOwnership
		# A folder above the item can only replace it (delete or re-permission); creating a sibling is harmless.
		$Replace = $Rights::DeleteSubdirectoriesAndFiles -bor $Rights::Delete -bor $Rights::ChangePermissions -bor $Rights::TakeOwnership
		Switch ($Name)
		{
			'AdminOnlyPath' { Return @{ Mask = $Write; AncestorMask = $Replace; Scope = 'Self'; OwnerPolicy = 'Trusted'; CheckLinks = $true; AllowMissing = $false; CheckSubfolder = $false } }
			'AdminOnlyFolder' { Return @{ Mask = $Write; AncestorMask = $Replace; Scope = 'Self'; OwnerPolicy = 'Trusted'; CheckLinks = $true; AllowMissing = $true; CheckSubfolder = $false } }
			'AdminOnlyModule' { Return @{ Mask = $Write; AncestorMask = $Replace; Scope = 'Self'; OwnerPolicy = 'Trusted'; CheckLinks = $true; AllowMissing = $false; CheckSubfolder = $true } }
			'RecoveryFolder' { Return @{ Mask = $Write; Scope = 'SelfAndChildren'; OwnerPolicy = 'Ignore'; CheckLinks = $false } }
			'WorkFolder' { Return @{ Mask = $Write; Scope = 'SelfAndChildren'; OwnerPolicy = 'Effective'; CheckLinks = $false; RequireProtected = $true; FolderOnlyRight = $Rights::WriteData } }
			'ReadExposure' { Return @{ Mask = $Rights::ReadData; Scope = 'Self'; OwnerPolicy = 'Ignore'; CheckLinks = $false } }
		}
	}
	Catch { Throw ('Get-MyAclPolicy: {0}' -f $_.Exception.Message) }
}
