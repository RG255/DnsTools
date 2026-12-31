# DnsTools User Manual

## Overview

DnsTools is a PowerShell module for performing iterative DNS resolution and DNSSEC validation. Unlike standard DNS utilities that rely on recursive resolvers, DnsTools queries DNS servers directly, starting from the root servers and following the delegation chain to authoritative servers.

## Installation

Requires Windows PowerShell 5.1 or PowerShell 7+ (the manifest declares `PowerShellVersion = '5.1'` and both the Desktop and
Core editions). Both hosts are tested on Windows; PowerShell 5.0 is not supported, and Linux and macOS have not been tested.

The module lives in a folder named after its version, inside a module folder on your
`$env:PSModulePath` (see the README for install commands), for example:
```
C:\Program Files\PowerShell\Modules\DnsTools\0.9\
```

The module takes its name from its module file (`DnsTools.psm1`), not from the folder it sits in, so a copy in a
differently named folder imports correctly.

To load the module:
```powershell
Import-Module DnsTools
```

## Primary Function: Resolve-DnsIterative

The main function for DNS resolution.

### Basic Syntax

```powershell
# Forward DNS lookup
Resolve-DnsIterative -Name <domain> -Type <record_type> [options]

# Reverse DNS lookup (PTR)
Resolve-DnsIterative -IPAddr <ip_address>

# Dual-stack lookup (A + AAAA)
Resolve-DnsIterative -Name <domain> -DualStack
```

### Parameters

| Parameter | Description |
|-----------|-------------|
| `-Name` | The domain name to resolve (validated for correct DNS syntax) |
| `-IPAddr` | IP address for reverse DNS (PTR) lookup (IPv4 or IPv6) |
| `-Type` | Record type: A, AAAA, MX, NS, TXT, CNAME, SOA, SRV, CAA, etc. |
| `-DualStack` | Query for both A and AAAA records simultaneously |
| `-RootServers` | Root server addresses to start from (default: the module's root hints, see "Root hints" below) |
| `-ValidateDnssec` | Perform DNSSEC validation on the response |
| `-Trace` | Enable trace output for debugging resolution steps |
| `-DoT` | DNS-over-TLS server address (e.g., "1.1.1.1", "dns.google:853") |
| `-DoH` | DNS-over-HTTPS endpoint URL (e.g., "https://dns.google/dns-query") |
| `-DoHTimeoutSeconds` | DoH only: seconds each request may take (1-300, default 10). Applied to every request separately |
| `-RequireRevocationStatus` | DoT / DoH: also refuse a server certificate whose revocation status cannot be determined (a revoked certificate is always refused) |

**Note**: Use `-Name` for forward lookups and `-Type` to specify the record type. Use `-IPAddr` for reverse (PTR) lookups - the type is automatically set to PTR.

**Note**: `-DoT` and `-DoH` are mutually exclusive. When either is specified, the resolver delegates iteration to the specified encrypted DNS server instead of performing iterative resolution from root servers.

### Supported Record Types

**Core Types**: A, NS, CNAME, SOA, MX, TXT, AAAA, SRV, NAPTR, DNAME, CAA

**DNSSEC Types**: DS, RRSIG, NSEC, DNSKEY, NSEC3, NSEC3PARAM, CDS, CDNSKEY

**Security / Keying Types**: SSHFP, TLSA, IPSECKEY, OPENPGPKEY, SMIMEA

**Service Types**: SVCB, HTTPS, URI

**Other**: HINFO, LOC, RP, AFSDB, WKS, SPF, TKEY, TSIG, ANY

**Note**: PTR is only available via the `-IPAddr` parameter, not `-Type`. `-IPAddr` reads a short IPv4 form such as `10.1` as the address it means (`10.0.0.1`); `-Verbose` says so.

**Note**: A record with no display code of its own (for example HTTPS, SVCB, CDS, CDNSKEY, NSEC3PARAM, HINFO or an unknown type number) shows `RDataLength` and `RData` (the bytes as hex). TXT, URI and CAA text is shown as is when it is ASCII or valid UTF-8; control characters, other bytes and the backslash are shown as `\DDD` (decimal).

**Note**: Types with full structured RDATA decoding (named fields in the result, not just raw
bytes) include the core and DNSSEC types plus SSHFP, TLSA, RP, IPSECKEY, and OPENPGPKEY. RP,
IPSECKEY, and OPENPGPKEY were added in 0.5: RP exposes `MailBox`/`TxtDomain`; IPSECKEY exposes
`Precedence`/`GatewayType`/`Algorithm`/`Gateway`/`PublicKey` (gateway types 0=none, 1=IPv4,
2=IPv6, 3=domain name); OPENPGPKEY exposes the base64 `PublicKey`.

### Root hints and offline resolution

The iterative resolver bootstraps from the root servers. **Importing the module makes no network request**:
the root list is loaded the first time a query needs it (iterative lookups and DNSSEC validation; a `-DoT` or
`-DoH` lookup without `-ValidateDnssec` never loads it). At that point DnsTools fetches the current
`named.root` from internic over HTTPS (TLS-authenticated, 10 second timeout) and uses it directly, for the rest of
the session. A download that is too short (fewer than 10 servers or addresses) or holds an invalid address counts as a failed fetch: nothing from it is used or saved. When that fetch fails (offline / blocked) it falls back, in order, to:

1. the **shipped baseline** `Helpers\RootHints-Cache.xml` - admin-only, the trusted offline anchor, and
2. a writable per-user runtime cache at `%LOCALAPPDATA%\DnsTools\RootHints-Cache.xml`, whose addresses are
   **filtered against the trusted baseline** before use, so a tampered cache cannot inject forged root IPs.

The baseline is refreshed automatically **at deploy time** (a pre-deploy hook re-fetches `named.root`), so a
freshly deployed module always ships a current root list.

If, during a session, the verified live fetch differs from the saved baseline (a genuine root change), the
module offers to persist it:

- In an interactive console you get a 5-second `Y`-to-save prompt (Enter / any other key / timeout = skip).
- Elsewhere (VS Code console, scheduled tasks, redirected input) you get a one-line notice instead.

Saving updates the admin-only baseline, so it elevates once (UAC). The elevated step is a script shipped in
the module folder (`Helpers\Update-RootHintsBaseline.ps1`): it downloads `named.root` over HTTPS itself,
checks every name and address, and writes the baseline only if all checks pass. **Declining or skipping is
never an error** - the session simply keeps using the root hints it already loaded. To update on demand at
any time:

```powershell
Update-DnsRootHintsFile            # download, check and save the current root list (one UAC)
```

This only works from a deployed copy of the module (under Program Files), because the elevated script must
be changeable by administrators alone. If the module is loaded from a folder that standard users can write
to, the command explains this and changes nothing; deploy the module (its pre-deploy step refreshes the
baseline) and run the command from the deployed copy. `-Refresh` is still accepted but has no effect, since
the script always downloads a fresh list.

The change-detection compares only the root names and IP addresses; the cache timestamp is ignored, so an
unchanged root list never triggers a save prompt.

## Usage Examples

### Basic Queries
```powershell
# Query A records
Resolve-DnsIterative -Name cloudflare.com -Type A

# Query MX records
Resolve-DnsIterative -Name google.com -Type MX

# Query NS records
Resolve-DnsIterative -Name microsoft.com -Type NS

# Query TXT records (e.g., SPF)
Resolve-DnsIterative -Name google.com -Type TXT
```

### Reverse DNS Lookup (PTR)
```powershell
# IPv4 reverse lookup
Resolve-DnsIterative -IPAddr 1.1.1.1
# Returns: one.one.one.one

# IPv6 reverse lookup
Resolve-DnsIterative -IPAddr 2606:4700:4700::1111
# Returns: one.one.one.one
```

### Dual-Stack Query (A + AAAA)
```powershell
# Get both IPv4 and IPv6 addresses in a single call
Resolve-DnsIterative -Name cloudflare.com -DualStack
```

### DNSSEC Validation

Validation is anchored: a signature only counts if the key that made it can be traced, link by link, back to the
IANA root trust anchor (root DNSKEY -> DS in the parent -> zone DNSKEY -> RRSIG over the data). A DNSKEY fetched
from the same untrusted answer is never trusted on its own.

```powershell
# Validate the answer as part of a normal lookup
Resolve-DnsIterative -Name cloudflare.com -Type A -ValidateDnssec

# Check DNSSEC status
$result = Resolve-DnsIterative -Name cloudflare.com -Type A -ValidateDnssec
$result.DnssecStatus   # Secure, Insecure, Unsigned, Indeterminate or Bogus
$result.DnssecDetails  # one line per RRset: what was checked and why it passed or failed

# Resolve and validate in one step; Valid is $true only for a fully authenticated answer
# (Resolve-DnssecName is a short wrapper: Resolve-DnssecName -Name cloudflare.com, -Type is the numeric type code, default 1 = A)
Resolve-Dnssec -Name cloudflare.com -Type A
Resolve-Dnssec -Name nothere.example.com -Type A   # a signed NXDOMAIN / NODATA is authenticated too

# Same, plus the authenticated DNSKEYs of every signing zone (Chain)
Resolve-DnssecChain -Name cloudflare.com -Type A

# A step-by-step report of the whole chain, root downwards
Test-DnssecValidation -Name www.cloudflare.com
```

`Test-DnssecValidation` ends with one verdict, also returned as the `Verdict` property: `PASSED` (everything secure), `FAILED - Chain of trust is broken` (a signature or link failed: `Bogus`), `NOT SIGNED` (the name itself is proven not protected by DNSSEC: `Insecure`, not an attack signal; given only when no lookup in the chain failed) or `INCONCLUSIVE` (the result could not be established, for example a failed DS lookup, a zone whose parent is not known because the lookup of the name above it failed, or a missing DS that the parent does not prove absent). `Format-DnssecResult` labels a result the same way and calls only a `Bogus` result BOGUS.

`Resolve-Dnssec` returns an object with these properties:

| Property | Description |
|----------|-------------|
| `Valid` | `$true` only when the answer is fully authenticated (`Status` is `Secure`) |
| `Status` | Secure, Insecure, Unsigned, Indeterminate or Bogus (see below) |
| `Reason` / `Details` | A one-line summary, and one line per RRset checked |
| `Answer`, `Rrsigs`, `Dnskeys` | The answer records, their signatures and the authenticated keys |
| `Chain` | The authenticated DNSKEYs per signing zone |
| `Negative` | `NXDOMAIN` or `NODATA` when the answer is a denial of existence (present only then) |

If the lookup itself fails (no server answered, bad name), the object has `Valid` `$false` and a `Reason`, and no `Status`.

What each status means:

| Status | Meaning |
|--------|---------|
| `Secure` | Every RRset in the answer has a valid signature from a key authenticated to the root trust anchor. |
| `Insecure` | Part of the answer is provably unsigned: the parent proves, with signed NSEC/NSEC3 records, that the delegation has no DS. This is normal for unsigned domains, not an attack signal. |
| `Unsigned` | The answer carries no signatures at all, and every name in it is provably in an unsigned zone. |
| `Indeterminate` | Nothing failed outright, but it could not be proven (an answer without signatures whose zone is not proven unsigned, a lookup in the chain failed, no trust anchor is configured, or a "no DS" answer was not backed by a signed proof). |
| `Bogus` | A signature or link in the chain failed, or a signed zone's answer was stripped of its signatures or its denial-of-existence proof. Treat the data as untrustworthy. |

Authenticated denial of existence: for a name or type that does not exist, `Resolve-Dnssec` checks the signed SOA plus the NSEC or NSEC3
records (including the NSEC3 closest-encloser proof for NXDOMAIN) and reports `Negative` as `NXDOMAIN` or `NODATA`. Wildcard-synthesised NODATA answers are reported `Indeterminate` rather than guessed, and an NXDOMAIN proved only by an NSEC3 opt-out span is `Insecure` (an unsigned delegation could exist there).

Wildcard-expanded positive answers are accepted only with the signed proof that the exact name does not exist.

Unsupported algorithms: a zone is treated as unsigned (`Insecure`) for this reason only when its authenticated keys (the ones the
DS names, where there is a DS) offer no supported algorithm and key size, or its DS uses only an unsupported algorithm or digest
type. When the zone does have a usable key, a signature that names an unsupported algorithm or an undersized key cannot lower the
result: without a valid signature the answer is `Bogus` (RFC 4035 section 5.2, RFC 6840 sections 5.2 and 5.11). An undersized key
of such a zone that really did sign the data gives `Insecure`. For a zone's own keys the DS records decide: undersized keys give
`Insecure` only when every DS record names a key the zone publishes and none of those keys is large enough.

An answer with no signature is `Unsigned` only when every owner name is proven to be in an unsigned zone; it is `Bogus` when one is in a signed zone and `Indeterminate` when that cannot be established. A
signature whose Labels field is larger than the owner name's label count is rejected (RFC 4035 section 5.3.1).

Supported signature algorithms: RSA/SHA-256 (8), RSA/SHA-512 (10), ECDSA P-256 (13), ECDSA P-384 (14) and Ed25519 (15).
Ed448 (16) is not supported; a zone signed only with it is reported as not validated.

**SHA-1 is not accepted.** RSA/SHA-1 signatures (algorithms 5 and 7) and DS records with digest type 1 (SHA-1) are treated
like any other unsupported value: they never make an answer `Secure`. A delegation whose only usable DS is SHA-1, or whose
key signs only with algorithm 5 or 7, is reported `Insecure` (as for an unsupported algorithm); when a zone publishes both a
SHA-1 and a SHA-256 DS, the SHA-256 one decides. (The NSEC3 hash function is also SHA-1, but that is the fixed hash of the
NSEC3 specification, not a signature, and is unaffected.)

#### DNSSEC policy settings

These module variables can be changed after import (for example `$DnssecMinRsaBits = 2048`, or inside the module scope with
`& (Get-Module DnsTools) { $script:DnssecMinRsaBits = 2048 }`):

| Variable | Default | Meaning |
|----------|---------|---------|
| `DnssecMinRsaBits` | `1024` | Smallest RSA modulus (bits) accepted when verifying a signature. A smaller key never makes an answer `Secure` (see "Unsupported algorithms" above for `Insecure` or `Bogus`). 1024 is the default because many real zones, including some TLD zone-signing keys, still use it; set 2048 for a stricter policy. |
| `DnssecClockSkewSeconds` | `30` | Seconds of clock difference tolerated at both ends of a signature's validity period (a signature that starts up to 30 seconds in the future, or ended up to 30 seconds ago, is accepted). |
| `DnssecMaxNsec3Iterations` | `2500` | Largest NSEC3 iteration count that is hashed; a higher count is not computed and the proof is not accepted. |

Trust anchors read from IANA's `root-anchors.xml` (or a JSON file with `validFrom` / `validUntil` entries) are used only
inside their validity window: an anchor that is not valid yet (allowing the same clock tolerance) or has expired is skipped.

### What is accepted from a server
The iterative resolver checks what each nameserver sends:
- A referral is followed only when it leads further down towards the name asked for.
- Answer records are used only for that name, or for a CNAME target inside the zone the answering server is responsible for.
  Any other target is looked up separately.
- Glue addresses are used for nameservers under the parent of the referring zone (for a `.com` referral that is any name,
  `.net` nameservers included), and only as the next servers to ask. Other nameserver names are resolved separately; glue
  offered for them is used only when none of them resolves.
- When nameserver names have to be resolved, lookups stop once two of them have given an address, at most six are tried per
  delegation, and one resolution spends at most 100 queries on them. If the servers chosen all fail to answer, the remaining names
  are tried within the same limits.
- A name may use at most 127 compression pointers.

`-DoT` and `-DoH` lookups are answered by the recursive resolver you name, and these checks do not apply to them.

### CNAME Chain Resolution
The resolver automatically follows CNAME chains:
```powershell
# Follows: www.microsoft.com -> various CDN CNAMEs -> final A record
Resolve-DnsIterative -Name www.microsoft.com -Type A
```

### Debugging with Trace
```powershell
# See each step of the resolution
Resolve-DnsIterative -Name cloudflare.com -Type A -Trace
```

### Encrypted DNS Transport (DoT/DoH)

DNS-over-TLS (DoT) and DNS-over-HTTPS (DoH) provide encrypted DNS resolution. When using these parameters, the specified resolver performs recursive resolution on your behalf.

#### DNS-over-TLS (DoT)
```powershell
# Using Cloudflare's DoT server
Resolve-DnsIterative -Name cloudflare.com -Type A -DoT "1.1.1.1"

# Using Google's DoT server with explicit port
Resolve-DnsIterative -Name google.com -Type MX -DoT "dns.google:853"

# Using Quad9's DoT server
Resolve-DnsIterative -Name example.com -Type NS -DoT "dns.quad9.net"

# IPv6 DoT server with port
Resolve-DnsIterative -Name example.com -Type A -DoT "[2606:4700:4700::1111]:853"
```

#### DNS-over-HTTPS (DoH)
```powershell
# Using Google's DoH endpoint
Resolve-DnsIterative -Name cloudflare.com -Type A -DoH "https://dns.google/dns-query"

# Using Cloudflare's DoH endpoint
Resolve-DnsIterative -Name google.com -Type MX -DoH "https://1.1.1.1/dns-query"

# Quad9's DoH endpoint (needs PowerShell 7 or higher, see the note below)
Resolve-DnsIterative -Name cloudflare.com -Type A -DoH "https://dns.quad9.net/dns-query"
```

> **Quad9 over DoH needs PowerShell 7+:** Quad9 answers only HTTP/2. On PowerShell 7 and higher the module asks for HTTP/2
> (and falls back to HTTP/1.1 for servers that do not offer it), so Quad9 DoH works. Windows PowerShell 5.1 can only speak
> HTTP/1.1; there the query ends with `Status = BailOut` / `Transport error: DoH query failed: this DoH endpoint requires
> HTTP/2, which needs PowerShell 7 or higher; use DoT (-DoT) or run under pwsh`. On 5.1 use Quad9 over DoT
> (`-DoT "dns.quad9.net"`), or Cloudflare/Google for DoH.

#### Combining with Other Options
```powershell
# DoT with DualStack
Resolve-DnsIterative -Name cloudflare.com -DualStack -DoT "1.1.1.1"

# DoH with DNSSEC validation
Resolve-DnsIterative -Name cloudflare.com -Type A -DoH "https://dns.google/dns-query" -ValidateDnssec

# DoT with trace for debugging
Resolve-DnsIterative -Name example.com -Type A -DoT "dns.google" -Trace
```

#### Common DoT/DoH Servers

| Provider | DoT Server | DoH Endpoint |
|----------|------------|--------------|
| Cloudflare | `1.1.1.1` or `1.0.0.1` | `https://1.1.1.1/dns-query` |
| Google | `dns.google` or `8.8.8.8` | `https://dns.google/dns-query` |
| Quad9 | `dns.quad9.net` or `9.9.9.9` | `https://dns.quad9.net/dns-query` (PowerShell 7+ only: HTTP/2 required) |

## Output Format

### Encrypted transport: certificate details

A DoT or DoH answer carries a `Tls` property (also present when the connection was refused after the certificate was seen):

| `Tls` property | Description |
|----------------|-------------|
| `Subject` / `Issuer` | Who the server certificate was issued to, and by which authority (shown in the `-Verbose` output too) |
| `NotAfter` | When the certificate expires |
| `Protocol` | Negotiated TLS version (DoT; empty for DoH) |
| `RevocationStatus` | `Good`, `Unknown` (could not be determined) or `Revoked` / `Rejected` (the connection failed) |
| `RevocationNote` | Plain-language explanation when the status is not `Good` |

TLS 1.2 is used, and TLS 1.3 where the platform has it (PowerShell 7); SSL 3.0, TLS 1.0 and 1.1 are never used. The server
certificate is checked for revocation online. A revoked certificate always fails the connection. If the revocation status cannot be
determined (revocation server unreachable), the connection is allowed, `Tls.RevocationStatus` is `Unknown` and one warning line is
written; add `-RequireRevocationStatus` to refuse such connections instead (it also fails a DoH query, with an "unsupported platform" error, where the module cannot attach its certificate check to the connection). On Windows PowerShell 5.1 the module checks revocation
itself for the DoH connection (the process-wide .NET `ServicePointManager.CheckCertificateRevocationList` setting is left alone,
because it would change every other HTTPS request in the session); on PowerShell 7 the same check runs through the HTTP handler's
certificate callback. If a platform's HTTP handler cannot take a certificate callback, DoH still validates the certificate normally but
does not check revocation, and the module says so in the catch audit (with `-RequireRevocationStatus` the DoH query fails instead).
A certificate that is refused for another reason (untrusted, wrong name, expired) is recorded as `Rejected`, not `Revoked`.

An optional manual check of the revoked-certificate path is shipped as `Tests\Live\Test-RevokedCertificate.ps1` (run it by hand with
`powershell.exe` or `pwsh.exe`; it needs outbound HTTPS and is not part of the automated tests). It reports PASS, FAIL or SKIPPED for
each check and exits 0, 1 or 2. It depends on public test sites that serve a revoked certificate (several by default; use `-RevokedHost` to name
others); while a site's own certificate is expired the checks for that site report SKIPPED (the connection is still refused, as `Rejected`).

### Standard Output Properties

| Property | Description |
|----------|-------------|
| `QueryName` | The domain that was queried |
| `QueryType` | Record type with code, e.g., "A(1)", "AAAA(28)" |
| `Status` | Success, BailOut, Partial, or InvalidArgument |
| `Server` | The server that provided the answer: the authoritative server for an iterative lookup, or `Answer from <server>` for a `-DoT` / `-DoH` lookup |
| `Flags` | DNS header flags, e.g., "0x8500 (QR, AA, RD)" |
| `OpCode` | Query operation type (usually QUERY) |
| `RCode` | Response code, e.g., "NOERROR(0)", "NXDOMAIN(3)" |
| `AnswerCount` | Number of answer records |
| `Answers` | Array of formatted answer records |
| `EDNS` | EDNS/OPT information if the reply carried an OPT record: `Version`, `UdpPayloadSize`, `Flags`, `ExtendedRCode` and `ExtendedErrors` (the Extended DNS Errors of RFC 8914: `InfoCode` and `ExtraText`, shown with control characters escaped as `\DDD`) |

Names read from DNS answers are shown in master-file presentation format (RFC 4343): a dot inside a label is written `\.`, a
backslash `\\`, and any byte outside 0x21-0x7E as `\DDD` (decimal), so two different labels never render as the same text.
Ordinary host names look the same as before.

### DNS Header Flags

| Flag | Meaning |
|------|---------|
| QR | Query/Response (1 = response) |
| AA | Authoritative Answer |
| TC | Truncated |
| RD | Recursion Desired |
| RA | Recursion Available |
| AD | Authenticated Data (DNSSEC) |
| CD | Checking Disabled (DNSSEC) |

### DNSSEC Validation Output

When using `-ValidateDnssec`:

| Property | Description |
|----------|-------------|
| `DnssecStatus` | Secure, Insecure, Unsigned, Indeterminate, or Bogus |
| `DnssecDetails` | Array of validation steps performed |
| `DnskeyRecords` | DNSKEY records with decoded flags |
| `DsRecords` | DS records with algorithm/digest info |

## Record-Specific Output

### A/AAAA Records
```
Address: 104.16.132.229
```

### PTR Records
```
PtrName: one.one.one.one
```

### MX Records
```
Priority: Priority(10)
Exchange: mail.example.com
```

### DNSKEY Records
```
Flags: 257 (ZONE, SEP)
KeyType: KSK
Algorithm: ECDSAP256SHA256(13)
KeyTag: 12345
```

### DS Records
```
KeyTag: 12345
Algorithm: ECDSAP256SHA256(13)
DigestType: SHA-256(2)
Digest: E06D44B80B8F...
```

### RRSIG Records
```
TypeCovered: A(1)
Algorithm: ECDSAP256SHA256(13)
SignerName: cloudflare.com
Expiration: 2026-02-15 00:00:00 UTC
Inception: 2026-01-15 00:00:00 UTC
```

## Status Codes

| Status | Meaning |
|--------|---------|
| `Success` | The query got an answer. This includes a definitive negative answer: NXDOMAIN or NODATA comes back as `Success` with `AnswerCount` 0 and the response code in `RCode` |
| `BailOut` | Resolution failed (no server answered, a CNAME or nameserver loop was cut off, or the servers returned errors) |
| `Partial` | DualStack: one query succeeded, one failed, or the two response codes differ |
| `InvalidArgument` | A usage mistake, such as an invalid name, an invalid `-DoT`/`-DoH` value, or no `-Type` |

## Response Codes (RCode)

| Code | Name | Meaning |
|------|------|---------|
| 0 | NOERROR | No error |
| 1 | FORMERR | Format error |
| 2 | SERVFAIL | Server failure |
| 3 | NXDOMAIN | Domain does not exist |
| 4 | NOTIMP | Not implemented |
| 5 | REFUSED | Query refused |

## Trust Anchor Management

DNSSEC validation requires trust anchors. The module includes the current IANA root trust anchors. A zone can have more than one
(the root publishes several key-signing keys, and two are listed while the key is being replaced), and any one of them anchors the root
DNSKEY set. If validation reports that no root DNSKEY matches a trust anchor, refresh the anchors with the command below. The download is checked against IANA's detached signature (root-anchors.p7s) and the signing chain must end at the ICANN Root CA; `-SkipSignatureCheck` disables this and leaves you trusting the HTTPS download alone. `-WhatIf` is honoured, including with `-Force`. The file lives inside the module folder, so that only an administrator can change what the module trusts: updating an installed copy under Program Files needs an elevated session, and without one the command stops with "NOT saved". Installing or updating the module replaces the file with the copy shipped in that release. The shipped anchors are always loaded and merged with anchors you add or import in the session (an imported file cannot remove them): `Add-DnssecTrustAnchor` accepts only the root zone (`-Zone '.'`), because every other zone is authenticated from the root through its DS records, so an anchor for another zone would be ignored and the command stops with an error. An update from IANA keeps each anchor's `validFrom` / `validUntil` in the file.

### Update Trust Anchors
```powershell
# Fetch the current trust anchors from IANA, verify them, and ask before overwriting the file
Update-DnssecTrustAnchorFile

# Same, without the confirmation prompt (-WhatIf still shows what would happen without writing)
Update-DnssecTrustAnchorFile -Force
```

## Troubleshooting

### BailOut: Server-set cycle detected
This occurs when the resolver visits the same set of nameservers twice without getting an answer, indicating:
- DNS delegation is broken (for example a lame delegation)
- Every server in the set returned an error or timed out
- Network issues preventing resolution

A name or record type that simply does not exist is NOT a failure: it is returned as `Success` with no answers and `RCode`
NXDOMAIN(3) or NOERROR(0) (NODATA).

### BailOut: CNAME chain longer than 8
A CNAME loop (a -> b -> a) or an unusually long chain. The resolver stops at 8 links.

### Invalid DNS name syntax
The `-Name` parameter validates DNS name syntax. Ensure:
- Labels are 1-63 characters
- Only letters, digits, underscore and slash in a label (for example `_dmarc` or `0/25.2.0.192.in-addr.arpa`), with hyphens only inside the label
- No consecutive dots

Names that DnsTools reads from replies (alias targets, zone names) are checked only against the limits of DNS itself (labels 1-63 bytes, 255 bytes in all).

### Invalid IP address syntax
The `-IPAddr` parameter validates IP address format:
- IPv4: dotted decimal (e.g., 1.1.1.1)
- IPv6: standard or compressed notation (e.g., 2001:db8::1)

### DNSSEC Status: Bogus
Indicates DNSSEC validation failed:
- Invalid signature
- No DNSKEY that the parent's DS record authenticates
- Expired signatures
- Chain of trust broken
- A zone that is signed returned an answer without signatures or without its denial-of-existence proof

Read `DnssecDetails` (or the `Reason` of `Resolve-Dnssec`) for the RRset and the step that failed.

### DNSSEC Status: Indeterminate
The chain could not be completed. Common causes: no trust anchor is configured (run `Update-DnssecTrustAnchorFile`), a nameserver
did not answer for a DNSKEY or DS lookup, or a delegation has no DS record but the parent did not return a signed proof of that.

### DNSSEC Status: Insecure or Unsigned
Not an error. `Insecure` means the domain (or part of the answer) is provably in an unsigned zone; `Unsigned` means the answer had no
signatures and its zone is provably unsigned. An answer without signatures that cannot be proven either way is `Indeterminate`.

### No EDNS in output
Not all servers respond with EDNS/OPT records. The `EDNS` property appears only when the reply carries an OPT record. When it does, `RCode` is the full response code (extended code * 16 + header code, for example `BADVERS(16)`); a server that answers with an extended error code is treated as faulty and the next server is tried.

### DoT/DoH Transport Errors
If using `-DoT` or `-DoH` fails with "Transport error":
- **Connection refused**: The server may not support DoT/DoH or the port is blocked
- **SSL/TLS error**: Certificate validation issues (DoT). The server's certificate must chain to a trusted root and match the name
  or IP address you gave; there is no option to skip the check. A certificate reported as revoked is refused (and so is one whose
  revocation status is unknown when `-RequireRevocationStatus` is used); the message says which. Connect, read and write time out after
  5 seconds for DoT; each DoH request times out after 10 seconds unless `-DoHTimeoutSeconds` says otherwise. The underlying error text
  (not just "one or more errors occurred") is shown
- **HTTP error**: Invalid endpoint URL or server error (DoH). "requires HTTP/2" on Windows PowerShell 5.1 means the endpoint
  (for example Quad9) only speaks HTTP/2: run under PowerShell 7+ or use DoT
- Verify the server address/URL is correct
- Ensure network connectivity to the DoT port (853) or HTTPS port (443)

### Invalid DoT server format
The `-DoT` parameter accepts:
- IPv4 address: `1.1.1.1`
- IPv4 with port: `8.8.8.8:853`
- Hostname: `dns.google`
- Hostname with port: `dns.google:853`
- IPv6 in brackets: `[2606:4700::1]`
- IPv6 with port: `[2606:4700::1]:853`

### Invalid DoH endpoint
The `-DoH` parameter requires an HTTPS URL:
- Must start with `https://`
- Example: `https://dns.google/dns-query`
- HTTP URLs are not accepted for security

## Diagnostics: function trace and catch audit

Two optional diagnostics are built in (both shared across modules):

```powershell
Enable-MyFunctionTrace -Option 1    # log function calls for this process (-Option is mandatory)
Enable-MyFunctionTrace -Option 5 -Filter '*Dnssec*'    # include helper functions, matching names only
Disable-MyFunctionTrace             # turns tracing off and clears the filter
Enable-MyCatchAudit                 # also echo caught errors live (they are always recorded)
Get-MyCatchAuditLog                 # list the recorded caught errors
Show-MyCatchAuditSummary            # grouped summary
```

`-Option` 5, 6 and 7 are 1, 2 and 3 plus the helper functions (converters, formatters, per-record helpers); they can write a very large log.

`-Option` 2 (and 3, 6, 7) adds `Detail:[...]` lines that show what was asked and answered:

| Detail | Meaning |
|---|---|
| `Query:[name type] Server:[address] Reply:[rcode, record counts]` | One query and the reply |
| `Query:[name type] Server:[address] Failed:[message]` | A server that could not be used; the next one is tried |
| `NameserverQuery:[...]` | The same, while finding a nameserver's address |
| `Trust:[zone] Status:[...] Reason:[...]` | DNSSEC chain of trust, one zone |
| `Result:[name type] Status:[...] Reason:[...]` | How a lookup ended |
| `Dnssec:[name type] Status:[...] Details:[...]` | The DNSSEC verdict |

These lines hold the names you looked up and the server addresses, so treat the log accordingly.

Caught errors a non-elevated session cannot save are kept in a spill folder under `%ProgramData%\CatchAudit` and imported by an elevated `Get-MyCatchAuditLog` or a module deploy.

```powershell
Get-MyCatchAuditLog -Persisted     # saved entries plus the spilled entries this account can read (ImportState = 'pending import')
Get-MyCatchAuditLog -ImportSpill   # asks once, in an interactive console only, whether to import the spilled entries now
Show-MyCatchAuditSummary -ImportSpill
```

`-ImportSpill` never runs on its own: nothing prompts or elevates on module import or in a non-interactive run. On a yes it starts one elevated PowerShell (a Windows administrator approval prompt appears) that imports the entries into the saved log. The module must be installed in an admin-only location (for example under Program Files) for this to run; from a user-writable folder the import is refused with a message.

The trace log is `%ProgramData%\FunctionTrace\FunctionTrace.log`. Use `Get-Help <command> -Full` for the options.

## Version History

- **0.9.9**: fixes from an outside review. Record types with no display code (HTTPS, SVCB, CDS, ...) show their data as hex instead of failing; names from replies and typed names with an underscore or slash are accepted; an NSEC that points below a name no longer counts as denying it; TCP and DoT to IPv6 work in Windows PowerShell 5.1; an unusable downloaded root list is refused; `-IPAddr 10.1` is read as 10.0.0.1; the `EDNS` property is shown with Extended DNS Errors; TXT, URI and CAA text keeps its bytes.
- **0.9.8**: fixes from an external review of 0.9.7. `Test-DnssecValidation` says NOT SIGNED only when the name itself is proven unsigned and every lookup in the chain worked; a failed lookup or an unproven missing DS is INCONCLUSIVE. Signed wildcard aliases validate through `Resolve-Dnssec` too, the signature budget covers the whole trust chain, and the DoT handshake obeys the overall timeout.
- **0.9.7**: fixes from an external review of 0.9.6. A forged NSEC / NSEC3 record can no longer inherit the signature result of a genuine record with the same owner (two different records at one owner are now `Bogus`), and a signed wildcard NSEC can no longer be renamed to prove a denial for another name; CNAME chains keep the denial records of every hop; an unsigned CNAME that is exactly the substitution of a validated DNAME is accepted; DoH never follows redirects; one signature-check budget and a per-RRset limit apply to a whole validation; TCP and DoT lookups have one overall deadline; the shipped trust anchors are always loaded and merged with added ones, and only root anchors are accepted; `Test-DnssecValidation` reports the real verdict (broken, not signed or inconclusive); queries advertise an EDNS size of 1232 and iterative queries clear Recursion Desired. See CHANGELOG.md.
- **0.9.6**: test-only: the optional revoked-certificate live check reports a refused connection to an expired certificate as SKIPPED, and the NXDOMAIN mismatch tests gained a salt case. See CHANGELOG.md.
- **0.9.5**: the optional `Tests\Live\Test-RevokedCertificate.ps1` check now covers several public revoked-certificate test sites and reports a refused connection to an expired certificate as SKIPPED. See CHANGELOG.md.
- **0.9.4**: NSEC3 helper functions answer "not proven" for malformed input entries, NXDOMAIN parameter-mismatch tests completed, and the optional `Tests\Live\Test-RevokedCertificate.ps1` check was added. See CHANGELOG.md.
- **0.9.3**: standalone NSEC3 NODATA / NXDOMAIN helpers refuse records whose hash parameters differ from the ones passed in; more tests (malformed NSEC3 data, certificate-check outcomes). See CHANGELOG.md.
- **0.9.2**: NSEC3 proofs for DS absence and wildcards no longer mix records from different hash-parameter sets, strict DoH (`-RequireRevocationStatus`) fails closed if the certificate check cannot be attached, and malformed NSEC3 records (reserved flags, wrong hash length, bad type bitmap) are rejected. See CHANGELOG.md.
- **0.9.1**: DoH certificate revocation checking, `-RequireRevocationStatus` and the DoH `Tls` details now work (in 0.9.0 the certificate callback could not be attached, so DoH checked no revocation). See CHANGELOG.md.
- **0.9**: security hardening. A forged signature of an unsupported algorithm or key size can no longer turn a signed zone's answer into `Insecure`; referrals, answer records and glue are checked against the zone of the server that sent them; record data is parsed strictly within its declared length; the trust anchor file is replaced only after the new one is checked; DoH certificate policy and results are kept per request; DoT / DoH lookups no longer load the root server list; denial proofs reject delegation and DNAME closest enclosers, unsigned answers are checked for every owner name, and compression pointers and nameserver lookups are bounded (further nameserver names are tried when the first servers all fail); an answer without signatures is `Unsigned` only when proven, otherwise `Indeterminate`. See CHANGELOG.md.
- **0.8**: DNSSEC validation rebuilt on a real chain of trust (keys authenticated from the root trust anchor; an invalid signature is now
  actually rejected); authenticated NXDOMAIN/NODATA and insecure-delegation proofs (NSEC and NSEC3); algorithms 5, 7, 10, 14 and 15 added;
  several trust anchors per zone; NXDOMAIN/NODATA returned as answers; CNAME and nameserver loop limits; glue accepted only for named
  nameservers; UDP replies matched to the query, cryptographic query IDs and TCP retry on truncation; IPv6 servers work; DoT certificate
  validation, timeouts and EOF handling; DoH timeout; DualStack merges more reliably. See CHANGELOG.md.
- **0.8 amended 2026-11-24**: SHA-1 (algorithms 5 and 7, DS digest type 1) no longer accepted, minimum RSA key size (1024 bits by default), 30 seconds of clock skew, revocation checking and TLS 1.2/1.3 only for DoT and DoH, per-request DoH timeout, no network request at import. See CHANGELOG.md.
- **0.7**: Cleaned-up function names (see CHANGELOG.md), function tracing, catch-audit log.
- **0.4**: Iterative resolution, DNSSEC validation, DualStack support, CNAME chain following, PTR support with -IPAddr, DNS-over-TLS (DoT) and DNS-over-HTTPS (DoH).

## Support

For issues or feature requests, open an issue on the project page: https://github.com/RG255/DnsTools
