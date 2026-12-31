# VENDORED from CommonScripts\0.2\FunctionsWindows\Get-MyAclFinding.ps1 by Sync-SharedUtilities [SHA256 D9212B42C5B70BB01D31335455A653683D47A7C581AB3424416A52599D176972] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
Function Get-MyAclFinding
{
	<#
		.SYNOPSIS
		The core of the admin-only checks: returns the entries of one ACL that grant a set of rights to anyone outside a trusted set.

		.DESCRIPTION
		Pure: it reads the security object it is given and touches no file. An empty result means the ACL is clean.
		It never throws and fails closed: an ACL that is $null, cannot be read, or holds an identity that is not a SID
		is reported as a finding of Kind 'Error'.

		For every Allow entry whose SID is not trusted (and is not in -Allow) the rights in -Mask that the entry grants
		are a finding. Rules behind that:
		  - Scope 'Self' ignores inherit-only entries (they never apply to the item itself); 'SelfAndChildren' counts them
		    (the folder's future content matters).
		  - A Deny entry of the SAME SID removes its rights from that SID's Allow entries, but only when it is EXPLICIT (not inherited) and applies to the item itself (not inherit-only), because Windows applies an explicit Allow before an inherited Deny; a Deny of another SID never does.
		  - Generic rights are expanded first (Expand-MyFileRight).
		  - The owner can always rewrite the ACL. OwnerPolicy 'Trusted' demands a trusted owner; 'Effective' treats the owner
		    as a principal whose rights are the OWNER RIGHTS entry (S-1-3-4), or ReadControl + WriteDac when there is none;
		    'Ignore' does not look at the owner (an in-memory ACL has none). OWNER RIGHTS entries are judged against -Mask
		    unless the owner is known to be trusted.
		  - -Allow maps a SID to the most rights it may hold, as a rights value or @{ Rights = ...; FolderOnlyRights = ... }
		    (FolderOnlyRights are allowed on the folder itself but not when the entry is inherited by files).
		    -ClosedWorld makes every right a finding for a SID that is neither trusted nor in -Allow.

		.PARAMETER Acl
		A FileSystemSecurity / DirectorySecurity (or any object with GetAccessRules, GetOwner and AreAccessRulesProtected).

		.PARAMETER Mask
		The rights that count. Default none (use -ClosedWorld or a policy mask).

		.PARAMETER Trusted
		SIDs that may hold any right. Default: Get-MyTrustedSid.

		.PARAMETER Allow
		SID -> allowed rights table (see above).

		.PARAMETER Scope
		'Self' (default) or 'SelfAndChildren'.

		.PARAMETER OwnerPolicy
		'Ignore' (default), 'Trusted' or 'Effective'.

		.PARAMETER RequireProtected
		A finding of Kind 'Inheritance' when the ACL still inherits.

		.PARAMETER RequireFullControl
		SIDs that must hold FullControl (Kind 'Missing' otherwise).

		.PARAMETER FolderOnlyRight
		Rights every untrusted entry may hold on the folder itself but not inherited by files.

		.PARAMETER ClosedWorld
		Any right for an unlisted SID is a finding.

		.PARAMETER OnlySid
		Report only these SIDs (confidentiality use); the owner is then not judged.

		.PARAMETER Label
		Copied into the Path property of every finding.

		.OUTPUTS
		[PSCustomObject[]] Kind (Access, OwnerRights, Owner, Inheritance, Missing, Error), Sid, Rights, Detail, Path.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Allow, FolderOnlyRight and Label are read inside the nested script blocks that judge each entry and build each finding.')]
	[CmdletBinding()]
	[OutputType([PSCustomObject[]])]
	Param (
		[Parameter(Mandatory)][AllowNull()]$Acl,
		[System.Security.AccessControl.FileSystemRights]$Mask = 0,
		[String[]]$Trusted = @(),
		[Hashtable]$Allow = @{},
		[ValidateSet('Self', 'SelfAndChildren')][String]$Scope = 'Self',
		[ValidateSet('Ignore', 'Trusted', 'Effective')][String]$OwnerPolicy = 'Ignore',
		[Switch]$RequireProtected,
		[String[]]$RequireFullControl = @(),
		[System.Security.AccessControl.FileSystemRights]$FolderOnlyRight = 0,
		[Switch]$ClosedWorld,
		[String[]]$OnlySid = @(),
		[String]$Label = ''
	)

	$Found = New-Object -TypeName 'System.Collections.Generic.List[Object]'
	$RightsType = [System.Security.AccessControl.FileSystemRights]
	$Add = {
		Param ([String]$Kind, [String]$Sid, [Int64]$Rights, [String]$Detail)
		$Found.Add([PSCustomObject]@{ Kind = $Kind; Sid = $Sid; Rights = [Enum]::ToObject($RightsType, [Int32]$Rights); Detail = $Detail; Path = $Label })
	}
	# A rights table value (enum, number or text such as 'ReadAndExecute, CreateFiles') as a number.
	$ToBits = {
		Param ($Value)
		If ($Value -is [String]) { Return [Int64][Int32][Enum]::Parse($RightsType, $Value) }
		Return [Int64][Int32]$Value
	}
	Try
	{
		If ($null -eq $Acl) { & $Add 'Error' '' 0 'there is no ACL to check'; Return $Found.ToArray() }
		$TrustedSet = @($Trusted | Where-Object { $_ })
		If ($TrustedSet.Count -eq 0) { $TrustedSet = @(Get-MyTrustedSid) }
		$SidType = [System.Security.Principal.SecurityIdentifier]
		$MaskBits = [Int64][Int32]$Mask
		$AllBits = 2097151
		$Implicit = 1179648
		$FullBits = 2032127
		$ChangeBits = 262144

		$OwnerSid = $null
		# SILENT-OK: an owner that cannot be read is treated as unknown (not trusted); the OwnerPolicy branch below reports it.
		Try { $OwnerObject = $Acl.GetOwner($SidType); If ($OwnerObject) { $OwnerSid = [String]$OwnerObject.Value } } Catch { $OwnerSid = $null }
		$OwnerTrusted = ($null -ne $OwnerSid) -and ($TrustedSet -contains $OwnerSid)

		If ($RequireProtected -and -not $Acl.AreAccessRulesProtected) { & $Add 'Inheritance' '' 0 'the ACL still inherits from its parent' }

		# Collect the rules that apply in this scope; Deny entries are summed per SID.
		$Rows = New-Object -TypeName 'System.Collections.Generic.List[Object]'
		$Deny = @{}
		ForEach ($Rule in $Acl.GetAccessRules($true, $true, $SidType))
		{
			$SidText = [String]$Rule.IdentityReference.Value
			If ($SidText -notmatch '^S-1-\d+(-\d+)*$') { & $Add 'Error' $SidText 0 ('an access entry names {0}, which is not a SID' -f $SidText); Continue }
			$InheritOnly = [Bool]($Rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)
			If ($Scope -eq 'Self' -and $InheritOnly) { Continue }
			$Bits = [Int64](Expand-MyFileRight -Value ([Int64][Int32]$Rule.FileSystemRights))
			If ($Rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Deny) { If (-not [Bool]$Rule.IsInherited -and -not $InheritOnly) { $Deny[$SidText] = ([Int64]$Deny[$SidText]) -bor $Bits }; Continue }   # Windows applies an explicit Allow before an inherited Deny: only an explicit Deny on the item itself cancels rights
			$Rows.Add([PSCustomObject]@{ Sid = $SidText; Rights = $Bits; ObjectInherit = [Bool]($Rule.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ObjectInherit) })
		}

		# One entry against the mask. $FromOwnerRights marks an OWNER RIGHTS entry (reported as its own Kind).
		$Judge = {
			Param ($Row, [Bool]$FromOwnerRights)
			If ($OnlySid.Count -gt 0 -and $OnlySid -notcontains $Row.Sid) { Return }
			$Effective = $Row.Rights
			If ($Deny.ContainsKey($Row.Sid)) { $Effective = $Effective -band (-bnot ([Int64]$Deny[$Row.Sid])) }
			$AllowedBits = 0
			$FolderOnlyBits = [Int64][Int32]$FolderOnlyRight
			If ($Allow.ContainsKey($Row.Sid))
			{
				$Entry = $Allow[$Row.Sid]
				If ($Entry -is [Hashtable])
				{
					$AllowedBits = & $ToBits $Entry['Rights']
					If ($Entry.ContainsKey('FolderOnlyRights')) { $FolderOnlyBits = $FolderOnlyBits -bor (& $ToBits $Entry['FolderOnlyRights']) }
				}
				Else { $AllowedBits = & $ToBits $Entry }
				$AllowedBits = $AllowedBits -bor $Implicit
			}
			$Counted = $MaskBits
			If ($ClosedWorld) { $Counted = $AllBits }
			If ($Row.ObjectInherit) { $Counted = $Counted -band (-bnot ($AllowedBits -band (-bnot $FolderOnlyBits))) }
			Else { $Counted = $Counted -band (-bnot $AllowedBits) -band (-bnot $FolderOnlyBits) }
			$Bad = $Effective -band $Counted
			If ($Bad -ne 0)
			{
				$Kind = 'Access'
				If ($FromOwnerRights) { $Kind = 'OwnerRights' }
				& $Add $Kind $Row.Sid $Bad ('{0} holds a right that is not allowed here ({1})' -f $Row.Sid, [Enum]::ToObject($RightsType, [Int32]$Bad))
			}
		}

		$FullControlSeen = @{}
		$OwnerRightsRows = New-Object -TypeName 'System.Collections.Generic.List[Object]'
		ForEach ($Row in $Rows)
		{
			If (($Row.Rights -band $FullBits) -eq $FullBits) { $FullControlSeen[$Row.Sid] = $true }
			If ($Row.Sid -eq 'S-1-3-4') { $OwnerRightsRows.Add($Row); Continue }
			If ($TrustedSet -contains $Row.Sid) { Continue }
			& $Judge $Row $false
		}

		If (-not $OwnerTrusted) { ForEach ($Row in $OwnerRightsRows) { & $Judge $Row $true } }

		If ($OnlySid.Count -eq 0)
		{
			If ($OwnerPolicy -eq 'Trusted')
			{
				If ($null -eq $OwnerSid) { & $Add 'Owner' '' 0 'the owner could not be read' }
				ElseIf (-not $OwnerTrusted) { & $Add 'Owner' $OwnerSid 0 ('the owner is {0}, not Administrators, SYSTEM or TrustedInstaller (the owner can always rewrite the ACL)' -f $OwnerSid) }
			}
			ElseIf ($OwnerPolicy -eq 'Effective' -and $null -ne $OwnerSid -and -not $OwnerTrusted -and $OwnerRightsRows.Count -eq 0)
			{
				$Counted = $MaskBits
				If ($ClosedWorld) { $Counted = $AllBits }
				If ($Counted -band $ChangeBits) { & $Add 'Owner' $OwnerSid $ChangeBits ('the owner {0} can rewrite the ACL; no OWNER RIGHTS entry limits it' -f $OwnerSid) }
			}
		}

		ForEach ($Needed in $RequireFullControl)
		{
			If (-not $FullControlSeen.ContainsKey($Needed)) { & $Add 'Missing' $Needed 0 ('{0} does not have full control' -f $Needed) }
		}
		Return $Found.ToArray()
	}
	Catch
	{
		& $Add 'Error' '' 0 ('could not evaluate the ACL: {0}' -f $_.Exception.Message)
		Return $Found.ToArray()
	}
}
