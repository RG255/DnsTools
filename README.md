# DnsTools

A PowerShell module for iterative DNS resolution and DNSSEC validation. Unlike standard
DNS utilities that rely on recursive resolvers, DnsTools queries DNS servers directly -
starting from the root servers and following the delegation chain to authoritative servers.

## Key Features

- Iterative DNS resolution (root -> TLD -> authoritative)
- DNSSEC validation anchored to the IANA root trust anchor (DNSKEY, DS, RRSIG), including authenticated denial of existence (NSEC, NSEC3) and signature algorithms 8, 10, 13, 14 and 15 (SHA-1 based algorithms and DS digests are not accepted; RSA keys below a configurable minimum, 1024 bits by default, are not used)
- DNS over TLS (DoT) and DNS over HTTPS (DoH) transport (DoH endpoints that require HTTP/2, such as Quad9, need PowerShell 7+; on Windows PowerShell 5.1 use DoT for those)
- Support for A, AAAA, MX, NS, TXT, CNAME, SRV, CAA, DNAME, NAPTR, PTR, SOA, SSHFP, TLSA, RP, IPSECKEY, OPENPGPKEY record types
- DNSSEC trust anchor management

## Requirements

- Windows PowerShell 5.1 (Desktop edition) or PowerShell 7+ (Core edition). PowerShell 5.0 is not supported, and Linux and
  macOS have not been tested.
- Tested on Windows 11 with Windows PowerShell 5.1, PowerShell 7.6.11 and PowerShell 7.7.1 (release 0.9.9)

## Installation

Open PowerShell with **Run as administrator** and paste this. It installs the module for PowerShell 7 and Windows PowerShell 5.1; for
PowerShell 7 only, leave the second folder out of the `foreach` line.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $name = 'DnsTools'; $release = '0.9.9'; $version = '0.9'
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Warning 'Nothing was installed. Open PowerShell with "Run as administrator" and paste this again.'
        return
    }
    foreach ($root in 'C:\Program Files\PowerShell\Modules', 'C:\Program Files\WindowsPowerShell\Modules') {
        $dest = "$root\$name\$version"; $new = "$root\$name-new"; $old = "$root\$name-old"
        if ((Test-Path "$dest\$name.psd1") -and (Select-String "$dest\$name.psd1" -Pattern "^\s*Release\s*=\s*'$release'" -Quiet)) {
            "$dest already has release $release"; continue
        }
        foreach ($left in $new, $old) { if (Test-Path $left) { Remove-Item $left -Recurse -Force } }
        New-Item -ItemType Directory -Force $new, "$root\$name" | Out-Null
        Invoke-WebRequest "https://github.com/RG255/$name/archive/refs/tags/v$release.zip" -OutFile "$new\$name.zip" -UseBasicParsing
        Expand-Archive "$new\$name.zip" $new
        if (-not (Test-Path "$new\$name-$release\$name.psd1")) { throw "The download does not contain $name $release. Nothing was changed." }
        if (Test-Path $dest) { Move-Item $dest $old }
        Move-Item "$new\$name-$release" $dest
        foreach ($left in $new, $old) { if (Test-Path $left) { Remove-Item $left -Recurse -Force } }
        "$dest now has release $release"
    }
}
```

With git, clone into the same place instead: `git clone https://github.com/RG255/DnsTools "C:\Program Files\PowerShell\Modules\DnsTools\0.9"`.

Then import:

```powershell
Import-Module DnsTools -RequiredVersion 0.9
```

**Which release is installed:** the folder is named after the module version (0.9), so ask for the release:

```powershell
Get-Module DnsTools -ListAvailable | Select-Object Name, Version, @{ n = 'Release'; e = { $_.PrivateData.Release } }, ModuleBase
```

**Updating:** run the same command with the new release number. Release 0.9.10 replaces 0.9.9 in the `0.9` folder, so any changes you made to
files in that folder are lost. Open a new PowerShell window afterwards. A new main version, such as 0.10, is installed beside 0.9 and does not
replace it. The update also puts back
the trust anchors and root server list that come with the release: if you refreshed them yourself, run `Update-DnssecTrustAnchorFile` and
`Update-DnsRootHintsFile` again.

**Windows PowerShell 5.1** on a new PC blocks scripts ("running scripts is disabled on this system"). Run this once, as the user who will use the
module and not as administrator:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

### Why install it this way?

DnsTools keeps its DNSSEC trust anchors and root server list in its own folder. Anyone who can change those files could make a false DNS answer look valid. In Program Files, only administrators can change them. You don't need administrator rights for lookups.

## Quick Start

```powershell
# Iterative resolution
Resolve-DnsIterative -Name 'example.com' -Type A

# Only the addresses
(Resolve-DnsIterative -Name 'example.com' -Type A).Answers | Where-Object Address | Select-Object Name, Address, TTL

# DNSSEC validation (Valid is $true only for a fully authenticated answer)
Resolve-Dnssec -Name 'example.com' -Type A
Resolve-DnsIterative -Name 'example.com' -Type A -ValidateDnssec

# Reverse lookup
Resolve-DnsIterative -IPAddr '1.1.1.1'

# DNS over TLS
Resolve-DnsIterative -Name 'example.com' -Type A -DoT '1.1.1.1'
```

## Security notes

- Install the module where only administrators can write (for example under Program Files): it keeps its trust anchors
  and root-hints baseline in its own folder, and `Update-DnssecTrustAnchorFile` / `Update-DnsRootHintsFile` refuse or
  need elevation for that reason.
- A `-DoT` or `-DoH` lookup is answered by the recursive resolver you name; the checks on referrals and answers apply
  to iterative lookups only. Add `-ValidateDnssec` to authenticate the answer yourself.
- Server certificates for DoT / DoH are always checked against the platform trust store and the server name, and
  revoked certificates are refused; there is no option to skip the check.

## Running the tests

The tests need [Pester](https://www.powershellgallery.com/packages/Pester) 5 (tested with 5.7.1). Windows comes with Pester 3.4.0, which cannot run them.
You don't need Pester to use the module. PSScriptAnalyzer is not needed.

Install it once in each PowerShell you test with (Windows PowerShell 5.1 and PowerShell 7 have separate folders):

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -Force -SkipPublisherCheck
```

`-SkipPublisherCheck` is needed because the Pester that comes with Windows is signed by a different publisher.

Then, in a new window, from the module's version folder:

```powershell
Import-Module Pester -MinimumVersion 5.0
.\Tests\Run-Tests.ps1
```

Use `Run-Tests.ps1` rather than `Invoke-Pester`: it makes the module's internal functions visible to the tests.

## Documentation

See [UserManual.md](UserManual.md) for full usage and function reference.
