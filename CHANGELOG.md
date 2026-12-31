# DnsTools Changelog

## v0.9.9

Patch release inside the 0.9 folder (the manifest version stays `0.9`; the tag is v0.9.9). Fixes from an outside code review of 0.9 (findings 62 to 68 and four smaller points); each item was checked against the code first.

### Fixes
- Import: nothing is written to the module folder any more. A copy downloaded from GitHub has no empty folders, and importing it as a standard user gave two "Access denied" errors.
- The manifest names the GitHub release (`PrivateData.Release`), because the folder keeps the module version.
- README: says what to install to run the tests: Pester 5, because the Pester 3.4.0 that comes with Windows cannot run them.
- README: one command installs or updates the module from the release zip, for PowerShell 7 and Windows PowerShell 5.1, and the reasons for installing it this way. `Tests\60-ReadmeInstall.Tests.ps1` runs that command on scratch folders. The PowerShell versions it was tested on are listed.
- Zone check (406): after a failed lookup for a zone in the middle of the path, `Test-DnssecValidation` reports the zones below it as inconclusive instead of a broken chain.
- Zone check (317): an unsigned domain is no longer reported as Bogus after a failed lookup.
- DoH and DoT (318): a good certificate is accepted when the server leaves out an intermediate that Windows can find.
- Answers (319): a DNS error code without a text no longer makes the whole answer fail.
- DNSSEC (320, 321): a zone that uses only SHA-1 is reported as treated as unsigned, not as broken; a failed DNSKEY lookup is reported as "could not be checked", not as a broken chain of trust.
- Root hints (322): saving works when the file arrives as bytes.
- Nameservers (323): the IPv4 address is kept when the IPv6 query fails.
- Deploy step (324): "refreshed" is shown only when the download succeeded.
- Display (62): a record type with no display code of its own (HTTPS, SVCB, CDS, CDNSKEY, NSEC3PARAM, SMIMEA, HINFO, LOC, AFSDB, WKS, SPF, TKEY, TSIG and unknown numbers) threw in the formatter on a property that does not exist, and the per-server catch turned that into "Server-set cycle detected". It now shows `RDataLength` and `RData` (hex). A formatter fault is reported as `BailOut` ("The answer was received but could not be formatted") and no longer looks like a failed server. The unused `Format-DnsResponse` was removed.
- Names (63): `Resolve-DnsIterative` has an internal `-FromReply` switch, set by every internal caller whose name comes from a reply (alias targets, zone names in `Test-DnsZoneApex`, the DS and DNSKEY lookups of the trust chain). Such a name is checked only against the limits of DNS (labels 1 to 63 bytes, 255 in all, counted on the split labels). A typed name may now also use an underscore anywhere in a label and a slash (`0/25.2.0.192.in-addr.arpa`). Every result object has both `Reason` and `Message`. Nameserver names from referrals do not go through the name check at all (`Resolve-NameserverAddress` queries directly), so only the alias and zone-name callers were affected.
- Denial proofs (64): an NSEC whose next name is below the tested name proves that the name exists (an empty non-terminal) and no longer counts as covering it, for the query name, the wildcard name and the next closer name. `Test-DnssecNegativeResponse` now uses `Test-DnssecNsecSpan` instead of its own copy. `Test-DnssecDsAbsence` is unchanged: such an NSEC still proves that no DS exists at that name.
- IPv6 (65): the TCP fallback and DoT now create the socket through the new internal `New-DnsTcpClient`: the family of an IP address is used; for a host name PowerShell 7 keeps its dual-mode default and Windows PowerShell 5.1 resolves the name and uses an IPv6 socket only when the name has no IPv4 address.
- Root hints (66): a downloaded list with fewer than 10 servers or addresses, or with an invalid address, counts as a failed download (warning, shipped list used, user cache not written, "differs" flag not set). The download limit is 10 seconds.
- Reverse names (67): `-IPAddr 10.1` gives `1.0.0.10.in-addr.arpa` (built from the parsed address); `-Verbose` says how the address was read.
- EDNS (68): the `EDNS` property is now filled from the reply's OPT record (it never was), with Extended DNS Errors (RFC 8914: `InfoCode`, `ExtraText` with control characters escaped). `RCode` shows the full code (extended * 16 + header). An extended error code (BADVERS and others) makes the resolver treat the server as faulty and try the next one.
- TXT, URI and CAA text is shown as text when it is ASCII or valid UTF-8; control characters, other bytes and the backslash are shown as `\DDD`, and `ToWire()` gives back the original bytes (new internal class `DnsText`).
- An NSEC3 record with unknown flag bits no longer fails the whole reply: it is kept as raw data with no typed object (RFC 5155), so no proof can use it; a proof that needed it fails (`Bogus`, "n NSEC3 record(s) were ignored").
- `Test-DnsZoneApex` keeps its settled answers in the cache of the validation in progress; a failed lookup is not kept.
- `Test-DnssecChain` (returned Valid with no signatures; used only by tests) was removed together with its tests.

### Tests
- `Tests\59-ImportWritesNothing.Tests.ps1` imports a copy without the empty folders.
- `Tests\57-ReviewFindings62To68.Tests.ps1` covers each of the above. The root-hints test in `35-AmendedReviewFixes.Tests.ps1` now uses a ten-server list; the reserved-flags test in `52-AuditNsec3AndStrictDoh.Tests.ps1` now expects the record to be ignored.
## v0.9.8

Patch release inside the 0.9 folder (the manifest version stays `0.9`; the tag is v0.9.8). Fixes from an external code review of v0.9.7; each item was checked against the code first.

### Fixes
- The denial records carried on a CNAME-chain response (`CarriedAuthority`) are now merged inside `Test-DnssecResponseSignature`, so `Resolve-Dnssec` and every other caller validate a signed wildcard alias, not only `Resolve-DnsIterative`.
- Verdicts: NOT SIGNED is given only when the target itself is proven Insecure or Unsigned and no zone in the chain could not be examined. A failed DS lookup, a "no DS" that the parent does not prove, or a parent that is not authenticated now marks the zone `ERROR` and the verdict is INCONCLUSIVE. A zone below a zone proven unsigned is `UNSIGNED`.
- The 256-signature budget of one validation now also covers the wildcard proof, the DS-absence proof and the trust chain (`Get-DnssecTrustedKey`), not only the answer RRsets.
- DoT: the TLS handshake obeys the overall deadline; when it runs out the connection is closed.
- The unsigned-target issue text reads "Target record is not signed (not validated)" instead of "validation failed".
- Help of `Initialize-DnssecTrustAnchorFile` and `Import-DnssecTrustAnchorFile`: the shipped anchors are always merged back, an imported file cannot remove them. No "only my file" mode was added.

### Tests
- `Tests\56-ReviewV097Fixes.Tests.ps1`: final verdicts of `Test-DnssecValidation` (failed DS lookup, unproven and proven absence, Bogus, all secure), a signed wildcard alias through `Resolve-Dnssec`, the shared budget, and TCP and DoT deadline tests on loopback. The "cache per record" test in `55-ReviewV096Fixes.Tests.ps1` now goes through the negative-response check.
## v0.9.7

Patch release inside the 0.9 folder (the manifest version stays `0.9`; the tag is v0.9.7). Fixes from an external code review of v0.9.6; each item was checked against the code first.

### Fixes
- Denial proofs (`Test-DnssecNegativeResponse`): the signature result was cached per owner and type, so a forged NSEC/NSEC3 record with the same owner as a genuine one inherited "valid" and could produce a Secure NXDOMAIN or NODATA. The cache is now keyed on the record's full content, and two different NSEC (or NSEC3) records at one owner make the answer `Bogus`.
- New internal `Test-DnssecDenialRecordSignature`, used by the negative-response check, the wildcard proof and the DS-absence proof: an RRSIG whose Labels field is lower than the owner's label count is ignored for an NSEC/NSEC3 record, so a signed wildcard NSEC (`*.example.com`) cannot be renamed to deny another name (CVE-2017-15107 class).
- DoH: the HTTP handler no longer follows redirects (Windows PowerShell 5.1 followed HTTPS to HTTP).
- CNAME chains across zones keep each earlier hop's NSEC/NSEC3 and RRSIG records (on the response as `CarriedAuthority`) so a wildcard CNAME proof is validated; the wildcard proof only looks at records inside the signing zone.
- An unsigned CNAME that is exactly the substitution of a validated DNAME is accepted (RFC 6672).
- Trust anchors: the shipped file is always loaded and merged with anchors added in the session (an anchor added first no longer stops the shipped ones loading and is no longer lost on reload). `Add-DnssecTrustAnchor` accepts only the root zone and stops with an error for another zone (such an anchor was never used); the importer skips non-root entries with a warning. `Update-DnssecTrustAnchorFile` saves `validFrom` / `validUntil`.
- Limits: one signature-check budget (256) is shared by a whole validation and at most 8 RRSIGs are tried per RRset. The TCP fallback of `Invoke-DnsUdpQuery` and the DoT client use one overall deadline instead of restarting the timeout on every read.
- `Test-DnssecValidation`: the verdict names what was found (broken chain, not signed, inconclusive) instead of always "Chain of trust is broken"; the result has a `Verdict` property; the KSK label is correct. `Format-DnssecResult` labels by status and tolerates a result without an `Answer` property.
- `-DualStack` lookups report the DNSSEC details and keys of the lookup whose (worse) status is shown.
- `DnsNsecRecord` writes the next name in the same escaped form as `ReadName`; `DnsNaptrRecord` keeps non-ASCII text octets, so a signed NAPTR set verifies.
- Queries advertise an EDNS UDP size of 1232 (was 4096); `New-DnsQueryPacket -NoRecursion` clears Recursion Desired, used by every iterative query (root, authoritative servers, nameserver lookups); stub queries over DoT/DoH keep it.

### Not changed
- The comment about assigning an array to the packet's answer list was wrong (the assignment works on 5.1 and 7); the comment was corrected, the code stays.
- The vendored trace and audit writers are fixed in the shared master, not here.

### Tests
- `Tests\55-ReviewV096Fixes.Tests.ps1`: forged twin records, renamed wildcard NSEC, redirects, CNAME authority, DNAME substitution, budget, trust anchors, record round-trips, query flags and verdict labels.
## v0.9.6

### Tests
- `Tests\Live\Test-RevokedCertificate.ps1`: a refused connection to a site whose certificate has expired is SKIPPED even when recorded Revoked (previously PASS). `Tests\54`: the NXDOMAIN closest-encloser mismatch matrix gained a salt case and asserts the 'different hash parameters' reason.

## v0.9.5

### Tests
- `Tests\Live\Test-RevokedCertificate.ps1`: `-RevokedHost` now takes several hosts (default: `revoked.badssl.com`, the DigiCert G5 chain-demo revoked host and `revoked.grc.com`); each is checked in strict and lenient mode. An expired or unreachable site is still SKIPPED. Run against the first two on 2026-12-18, both Windows PowerShell 5.1 and PowerShell 7 recorded Revoked and refused the connection in both modes (the GRC site's certificate had expired).

## v0.9.4

Patch release inside the 0.9 folder (the manifest version stays `0.9`; the tag is v0.9.4). Follow-up to a third external static review of v0.9.3.

### Fixes
- `Test-DnssecNsec3Nodata` and `Test-DnssecNsec3Nxdomain` answer "not proven" with a reason when the record list holds a null entry or anything that is not an NSEC3 record, instead of failing on a missing property. `Test-DnssecNsec3Span` covers nothing for an object that is not an NSEC3 resource record. The closest-encloser and next-closer finders already ignored such entries. None of these helpers is reachable with such input from the resolver.

### Tests
- The NXDOMAIN parameter-mismatch matrix now has algorithm, iteration-count and salt cases (covering record and closest-encloser record), each with a positive control, matching the NODATA matrix.
- Opt-in manual live check `Tests\Live\Test-RevokedCertificate.ps1` (not a Pester test; run it by hand with `powershell.exe` or `pwsh.exe`). It requests the public revoked-certificate test site through DnsTools' certificate check in strict and lenient mode, expects a refusal recorded as Revoked, and runs a positive control against a good public host. Unreachable hosts or an inconclusive refusal are reported SKIPPED (exit 2), never PASS. The Unknown outcome stays covered by the classifier tests only.
- Null, wrong-type and property-less entries are tested for the NSEC3 helpers, DS absence and the wildcard proof.

## v0.9.3

Patch release inside the 0.9 folder (the manifest version stays `0.9`; the tag is v0.9.3). Follow-up to a second external static review of v0.9.2.

### Fixes
- `Test-DnssecNsec3Nodata` and `Test-DnssecNsec3Nxdomain` (the standalone helpers) now refuse NSEC3 records whose hash algorithm, iterations or salt differ from the parameters passed in ("not proven"), instead of passing every record to the closest-encloser and span helpers. The resolver paths never used these helpers; the other proof paths already had this rule.

### Tests
- Malformed NSEC3 wire data (salt length past the data, missing or truncated hash, truncated bitmap header or data) is covered by explicit rejection tests; an unsupported hash algorithm parses and is refused by the validators.
- The strict-DoH fail-closed test now runs on Windows PowerShell 5.1 too (the DoH client has an internal test seam for the certificate-check factory; production behaviour is unchanged).
- The certificate check's Good / Revoked / Unknown / Rejected outcomes are tested without a network by driving its classifier with hand-built chain status lists (a real revoked chain needs a CRL or OCSP responder).

## v0.9.2

Patch release inside the 0.9 folder (the manifest version stays `0.9`; the tag is v0.9.2). Three findings of an external static review of v0.9.1, each checked against the code and confirmed.

### Fixes
- **NSEC3 records from different hash-parameter sets are no longer combined (DS absence, wildcard proof).** `Test-DnssecDsAbsence` and `Test-DnssecWildcardProof` took the hash algorithm, iterations and salt from the first NSEC3 record but tested every NSEC3 record in the response, so records from different NSEC3 chains could be mixed in one proof. They now refuse a response whose NSEC3 records do not all share one parameter set (the same rule `Test-DnssecNegativeResponse` already applied): the result is "not proven", never a proof across chains.
- **`-RequireRevocationStatus` over DoH fails closed.** If the certificate callback cannot be attached to the HTTP handler (an unsupported platform), a strict DoH query used to continue without any revocation check. It now disposes the handler, sends no request, caches no client and fails with an "unsupported platform" error naming `-RequireRevocationStatus`. Without `-RequireRevocationStatus` nothing changes: the catch-audit entry is written and the query continues without a revocation check.
- **Stricter NSEC3 wire validation.** A record is rejected when reserved flag bits are set, when an algorithm-1 (SHA-1) owner or next hash is not 20 octets, when type-bitmap windows are not strictly increasing, or when a window ends in a zero octet. `Test-DnssecNsec3Span` (and the NSEC3 span test in the negative-response validator) treat a span whose hashes differ in length from the tested hash as covering nothing.

### Not changed
- `DnsPacket.Parse` still ignores octets after the declared sections (tolerant of real-world servers; not a validation gap, because nothing beyond the declared records is ever read).

## v0.9.1

Patch release inside the 0.9 folder (the manifest version stays `0.9`; the tag is v0.9.1).

### Fixes
- **DoH certificate revocation checking is now actually active.** The certificate callback was bound to the HTTP handler by method name, which fails on both Windows PowerShell 5.1 and PowerShell 7; the DoH client caught that and carried on without the callback, so in 0.9.0 and earlier a DoH connection checked no revocation, did not honour `-RequireRevocationStatus` and returned no `Tls` details from the handshake. The failure was recorded in the catch audit ("this platform cannot take a certificate callback on the HTTP handler"). The callback is now bound through its method object. Normal certificate validation (trusted chain, name, dates) was never affected.
- A new test attaches the callback to a real handler and invokes it (no network).

## v0.9

The manifest version is `0.9` (the version folder name).

### Security fixes
- **A signed zone can no longer be downgraded to `Insecure` by an unverifiable signature.** A signature naming an unknown algorithm or an undersized RSA key now gives `Insecure` only when the zone's authenticated keys (matched against the DS) offer no supported algorithm and key size, or when an undersized key of the zone really made the signature. Otherwise the result is `Bogus` (RFC 4035 section 5.2, RFC 6840 sections 5.2 and 5.11). This applies to answer RRsets and to the DS and DNSKEY sets of the chain walk, the root included. A DS set naming two algorithms is matched only on the usable entries.
- **Referrals, answer records and glue are checked against the server that sent them.** A referral is followed only when it leads down towards the query name; answer records are taken only for the query name or a CNAME target inside that server's zone (others are resolved separately); glue is used directly only for nameservers under the parent of the referring zone (in-domain and sibling glue, RFC 9471, RFC 2181 section 5.4.1); only class IN is accepted.
- **Nameserver lookups are bounded:** they stop once two names have given an address, try at most six names per delegation and spend at most 100 queries per resolution; when the chosen servers all fail, further names are tried within those limits.
- **Nameserver address lookups query the delegated servers for the target.** When a nameserver's own address had to be resolved through a delegation, the address of the delegated nameserver could be returned as the address of the target.
- **A delegation or DNAME record can no longer serve as a closest encloser or deny names below it** (RFC 5155 section 8.3, RFC 6840 section 4.1). An opt-out "no DS" proof accepted a delegation as closest encloser, which let replies make a name in a signed zone look unsigned. The same rule now applies to NSEC and NSEC3 name errors and wildcard proofs.
- **A DS set naming a strong and an undersized key can no longer be downgraded** by removing the strong key or its signature: undersized keys give `Insecure` only when every DS record names a published key and none of them is large enough.
- **An answer with no RRSIG is checked for every owner name**, not only the first, and where a CNAME chain ends. A signed name behind an unsigned CNAME is `Bogus`, not `Unsigned`.
- **`Unsigned` is reported only when proven.** An answer without signatures whose zone is not proven unsigned is `Indeterminate`.
- **An RRSIG whose Labels exceed the owner name's label count is rejected** (RFC 4035 section 5.3.1).
- **A name may use at most 127 compression pointers**, so a long pointer chain cannot make a reply take minutes to parse.
- **Record data is parsed within its declared length.** An RDLENGTH running past the packet is rejected; a type parser cannot read past its record (compression pointers may still lead back to earlier data) and a known type must use all of it; a compression pointer must point to earlier data; A and AAAA lengths, NSEC label lengths and the OPT length are checked.

### Fixes
- `Update-DnssecTrustAnchorFile` writes a temporary file in the same folder, checks that it parses, and only then replaces the old file; a failed write leaves the old file as it was.
- DoH: the certificate policy (`-RequireRevocationStatus`) and the certificate details no longer live in one object changed by every query; each policy has its own client and a result reports only its own handshake. Connections are still reused.
- RRsets are grouped by name, type and class; a signature covers only records of its own class.
- A `-DoT` or `-DoH` lookup without `-ValidateDnssec`, and a call that fails argument checks, no longer loads the root server list.
- A successful `-DoT` / `-DoH` result carries its `Tls` details again: a local variable in `Format-DnsIterativeResult` shared its name with the `-Result` parameter (PowerShell names ignore case), so the details were dropped from the formatted result. `-Raw` and failed lookups were not affected.
- Help text: `Resolve-DnsIterative` documents `-IPAddr`, `-RootServers`, `-DoHTimeoutSeconds` and `-RequireRevocationStatus` (it named a `-Address` parameter that does not exist) and lists its real `Status` values; `Update-DnssecTrustAnchorFile` documents `-SkipSignatureCheck`, the signature check and the confirmation prompt; the `Invoke-DnsUdpQuery` and `ConvertFrom-DnsPacket` examples use `.Answers`.

### Behaviour changes
- Some answers reported `Insecure` before are now `Bogus` (see the first item).
- Malformed packets that were partly parsed before are now rejected.
- Some delegations need more queries, because nameserver names outside the referring zone's parent are resolved rather than taken from the additional section.
- A delegation whose nameserver names need resolving is followed through two of them at a time; further names are resolved only when those fail.

### Tests
- Conformance tests from the published examples of RFC 4034, 4035, 5155, 5702, 6605 and 8080. The RSA/SHA-1 signatures of 4035 and 5155 cannot be verified (SHA-1 is not accepted), so their denial records are re-signed in the test and only the proof logic is checked; Ed448 is not supported; NODATA synthesised from a wildcard is reported `Indeterminate`.
- A seeded mutation run over the packet parser (`Tests\Invoke-ParserFuzz.ps1`), with a short fixed-seed run in the suite.
- NSEC next names keep their case in the canonical form (RFC 6840 section 5.1).

## v0.8

### Amended 2026-11-24

- Amended 2026-12-13: DNSSEC zone, signer and NSEC-owner checks compare whole labels. A label containing an escaped dot (`x\.example.com`) was treated as if it were inside `example.com`.
- Amended 2026-12-13: `Update-DnssecTrustAnchorFile` stops with "NOT saved" when it cannot write the file; before, it reported the file as written.
- Amended 2026-12-13: examples added to the help of `Resolve-Dnssec`, `Resolve-DnssecChain`, `Resolve-DnssecName`, `Test-DnssecName`, the trust-anchor commands, `Invoke-DnsUdpQuery`, `New-DnsQueryPacket` and `ConvertFrom-DnsPacket`.
- Amended 2026-12-01: removed the unused `Debug\` and `Other\` scratch folders (never part of the module's public surface; they were being deployed). No behaviour change.
- Amended 2026-12-01: servers of an address family this host cannot use (for example IPv6 without an IPv6 route) are now tried last instead of failing first; trace bit 2 records each query, reply or failure, the DNSSEC chain of trust and every result (`Detail:` lines).
- Amended 2026-12-01 (vendored files): function-trace `-Detail` text is kept on one line (control characters become a space).
- Amended 2026-12-01 (vendored files): re-vendored the shared functions: function trace: `-Option` 5, 6 and 7 also trace helper functions, new `Enable-MyFunctionTrace -Filter` (wildcards; cleared by `Disable-MyFunctionTrace`; a plain name also matches a function traced from a `begin` block, which the log shows as `Name<Begin>`), `-Option` values offered on Tab; loading the module no longer leaves VariableNotFound records in `$Error`; output-type declarations added.
- Amended 2026-12-01: cleared the code-analysis findings (named parameters, unused variables, output-type declarations); no behaviour change.
- Amended 2026-11-30 (vendored files): re-vendored the catch-audit functions: they no longer leave VariableNotFound records in `$Error` when they create their globals (the first caught error in a process used to show eight of them in the error report).
- Amended 2026-11-30 (vendored files): re-vendored the shared CommonScripts set; the shared functions carry the guarded function-trace stamp or a `never traced` comment. No behaviour change while tracing is off.
- Amended 2026-11-30: function trace added to `Add-DnssecTrustAnchor`, `Update-DnsRootHintsFile`, `Update-DnssecTrustAnchorFile` and the root-hints baseline offer; converters, formatters and helper scripts carry a comment saying why they are not traced.
- Amended 2026-11-26: added `LiveVersion.psd1` (states the live version; read only when no copy sits beside the version folders); the help of `Clear-MyFunctionTraceLog` shows in `Get-Help` again.
- Amended 2026-11-26: when `Update-DnsRootHintsFile` refuses to elevate, the warning now names the files or folders that failed the admin-only check and why (first three, then a count); a deployed copy is told to correct those permissions instead of "deploy the module".
- Amended 2026-11-24: catch-audit set is safe under strict mode (the vendored catch-audit functions no longer throw on a global variable that was never set, so a module running under `Set-StrictMode -Version Latest` records and reads back entries; behaviour with strict mode off is unchanged).
- Amended 2026-11-24: under strict mode (Windows PowerShell 5.1, and PowerShell 7 for an empty result) `Resolve-DnsIterative`, `Resolve-NameserverAddress` and `Format-DnsIterativeResult` read `.Count` on a single object or an empty pipeline result and threw, so a referral with exactly one NS record or one resolved address, or one with no NS records, made the resolver skip a good server; the counts are now taken on `@(...)` so a single-record result resolves normally.

DNSSEC validation behaviour that changes (zones that validated before may now be reported `Insecure`):
- **SHA-1 is no longer accepted.** RSA/SHA-1 signatures (algorithms 5 and 7) and DS records with digest type 1 are treated like any other unsupported value: a delegation whose only usable DS is SHA-1 (or whose DS names algorithm 5 or 7) is reported `Insecure`, never `Secure`, and a signature made with algorithm 5 or 7 cannot validate an answer. When a SHA-256 DS is published beside a SHA-1 one, the SHA-256 DS decides. The older `Test-DnssecDsForDnskey` helper (used by `Test-DnssecValidation`) no longer throws for an unsupported digest type and applies the same key rules as the trust walk (zone key, protocol 3, not revoked).
- **Minimum RSA key size.** An RSA key smaller than the new `DnssecMinRsaBits` setting (default 1024 bits) is not used; the answer is `Insecure`, never `Secure`. 1024 is the default because many real zones still use 1024-bit keys (some TLD zone-signing keys among them); set `$DnssecMinRsaBits = 2048` for a stricter policy.
- **30 seconds of clock skew** are accepted at both ends of an RRSIG validity window (`DnssecClockSkewSeconds`, default 30; exactly 30 s is accepted, 31 s is not).
- Trust anchors are used only inside their validity window: `Update-DnssecTrustAnchorFile` (and `Import-DnssecTrustAnchorFile`, for an entry with `validFrom` / `validUntil`) skips an anchor that is not valid yet (allowing the same 30 s) or has expired.
- One NSEC3 iteration ceiling (`DnssecMaxNsec3Iterations`, default 2500) is shared by every NSEC3 path, including the hash function and the standalone NXDOMAIN / NODATA proofs, which had none. The key-tag collision loop is bounded (8 same-tag keys per signature, 64 signature checks per RRset).
- Duplicate records (same owner, class, type and RDATA) are counted once when the signed data of an RRset is built (RFC 4034 section 6.3).
- A wire-format name longer than 255 octets is refused (also when assembled through compression pointers).

Other behaviour changes:
- **Importing the module makes no network request** and is instant. The root server list is loaded the first time a query needs it (live fetch of `named.root`, else the shipped baseline, as before); the "root hints differ from the baseline" notice or prompt now appears at that first use instead of at import. If nothing usable can be loaded the session stays without root servers and lookups fail; the load is not retried in the same session.
- **DoT and DoH**: TLS 1.2 (and 1.3 where the platform has it) only, never SSL 3.0, TLS 1.0 or 1.1. The server certificate is checked for revocation online; a revoked certificate fails the connection, and when the revocation status cannot be determined the connection is allowed with a warning line. New switch `-RequireRevocationStatus` on `Resolve-DnsIterative` makes an undetermined status fail too. DoT and DoH results carry a `Tls` property (subject, issuer, not-after, protocol, revocation status and note); `-Verbose` shows the issuer. On Windows PowerShell 5.1 the process-wide `ServicePointManager` revocation switch is not touched; the module checks revocation in its own certificate callback (both editions). A platform whose HTTP handler cannot take a callback still validates the certificate but does not check revocation for DoH.
- **DoH timeout** is now per request: new parameter `-DoHTimeoutSeconds` (default 10) on `Resolve-DnsIterative`; the shared HTTP client no longer keeps the first value used. The real error text is shown instead of "One or more errors occurred".
- `Update-RootHintsBaseline.ps1` judges links by reparse tag, so an OneDrive cloud placeholder is no longer mistaken for a link (anything that is not tag 0 or a cloud-files tag still counts as a link).
- `Test-AdminOnlyPath` is now a thin adapter over the shared `Test-MyAdminOnlyPath` (vendored, with five helper functions); a file reached through a junction or symbolic link at any level is refused. Deny entries and attribute-write rights are now honoured.
- Re-vendored the shared utilities (catch-audit spill functions and `Invoke-FileManagement`), now including the opt-in `-ImportSpill` switch on `Get-MyCatchAuditLog` and `Show-MyCatchAuditSummary`: from a non-elevated, interactive console it shows how many spilled entries are waiting, asks once ("Import N pending entries now? ... [y/N]", default No) and, on yes, imports them through an elevated child process. Nothing prompts or elevates without the switch, on module import or in a non-interactive run; the module must be installed in an admin-only location for the import to run. `Get-MyCatchAuditLog -Persisted` also lists the spill entries the current account can read, marked `ImportState = 'pending import'`. A caught error that is saved to the spill folder no longer prints a warning (one warning per process only when the spill itself fails).
- **Names read from the wire use master-file presentation format (RFC 4343).** A dot inside a label is shown as `\.`, a backslash as `\\`, and any byte outside 0x21-0x7E as `\DDD` (decimal), so two different labels can no longer render as the same text and names round-trip exactly; the canonical wire form used for signing and NSEC3 hashing is unchanged. Ordinary host names are unaffected. The 63-octet label limit now also applies when a name is written.
- The canonical RDATA order of an RRset is an ordinal comparison, independent of the current culture.
- The module name is taken from the module file (`DnsTools.psm1`), not from the folder it sits in, so a clone in a differently named folder, or without a version folder, imports correctly.
- Settings (`DnssecMinRsaBits`, `DnssecClockSkewSeconds`, `DnssecMaxNsec3Iterations`) are module variables: change them after import.
- Housekeeping: three stray test files (`m1.bin`, `m2.bin`, `m3.bin`) removed from the module folder; `/*.bin` is git-ignored in the module root.

### Fixed (2026-11-12, module loader)
- A variable that cannot be created at import now stops the import with a clear error (naming the module, the variable and the reason) instead of leaving the module half-loaded.
- The optional per-variable info message at import now prints when enabled (it was unreachable).
- The Windows, Linux and macOS function-loading loops each test their own information flag (`FWInfoOn`, `FLInfoOn`, `FMInfoOn`); all three used the common-function flag before. All flags default to off, so normal output is unchanged.

### Changed (2026-11-11, root hints update)
- `Update-DnsRootHintsFile` no longer stages any files. It now runs the new `Helpers\Update-RootHintsBaseline.ps1` from the deployed module folder with one elevation (UAC) and a short fixed command; that script downloads `named.root` over HTTPS itself, checks every name and address, and writes the baseline only if everything passes. The command is only run when the module folder and the script can be changed by administrators alone; a copy in a folder that standard users can write to (for example a source tree) is not elevated, and the command says so. `-Refresh` is still accepted and changes nothing, because the script always downloads a fresh list.

### Fixed (2026-11-08, shared utilities)
- Catch-audit log: errors raised from string-compiled code (no script name) are no longer silently dropped; the triage no longer deletes entries that arrive while it is prompting; clearing the log twice in one second no longer overwrites the first archive.
- `Invoke-FileManagement` (log retention): the keep-N rule no longer keeps one too many and now picks the oldest by date, and the size rule can no longer loop forever on a locked old file.

### Fixed (2026-11-08)
- DoH over HTTP/2: on PowerShell 7+ the DoH client now requests HTTP/2 with fallback to HTTP/1.1 (`HttpRequestMessage` Version 2.0, policy
  RequestVersionOrLower), so Quad9 (`https://dns.quad9.net/dns-query`, HTTP/2 only) works; Cloudflare and Google are unchanged. Windows
  PowerShell 5.1 is HTTP/1.1 only: an HTTP 505 now gives "this DoH endpoint requires HTTP/2, which needs PowerShell 7 or higher; use DoT
  (-DoT) or run under pwsh". Why: Quad9 answered 505 to every HTTP/1.1 request, so DoH to it never worked in 0.8.
- Root DNSKEY fetch on hosts without working IPv6: `Get-DnssecRootTrust` picked 6 random root servers from 13 IPv4 + 13 IPv6 addresses,
  so on an IPv4-only host about 1 validation in 130 had only IPv6 candidates and reported `Indeterminate`. It now tries servers of the
  address family the host can use first (`Get-HostIpFamily`: an up interface with a non-link-local, non-unique-local address), then a
  second group (other family first). Still fail-closed: the DNSKEY RRset is verified against the trust anchors whichever server answers,
  and if every server fails the result stays `Indeterminate`, never `Secure`.
- The generated `DnsTools.psm1` now starts with `#requires -Version 5.1` (was 5.0), matching the manifest.

### Changed (2026-11-08, manifest and docs only)
- The manifest now declares `PowerShellVersion = '5.1'` (was `'5.0'`, which could not be tested) and `CompatiblePSEditions = @('Desktop', 'Core')`,
  matching what the README always said and what is tested (Windows PowerShell 5.1 and PowerShell 7). Linux/macOS remain untested.
- UserManual: Quad9's DoH endpoint was documented as unusable (superseded by the DoH over HTTP/2 fix above).

### Added (2026-11-08)
- Catch-audit spill file: entries a non-elevated session cannot persist are saved to `C:\ProgramData\CatchAudit\Spill` and imported by an elevated reader or deploy (Origin=Spill).
- 2026-11-08: Fixed: `Protect-MyFunctionTraceFolder -Check` wrongly reported the function-trace folder as locked down when Users had an inheritable allow (or any allow wider than list + add a file); it now reports it as NOT locked down. Applying it was never affected.

### Changed (2026-11-03, vendored utilities only - no DnsTools code change)
- Re-vendored the shared catch-audit functions (`Write-MyCatchAudit`, `Get-MyCatchAuditLog`, `Show-MyCatchAuditSummary`) from the
  shared master. The queue of catch-audit entries that could not be persisted stays capped at 500 but now counts the overflow and warns
  once instead of dropping silently; the in-memory audit log is capped at 1000 entries (oldest dropped, counted); the summary prints a
  NOTE with both dropped counts.

### Fixed (DNSSEC validation failed open or failed valid answers)
- `Resolve-Dnssec` and `Test-DnssecChain` tested the object returned by `Test-DnssecRrsig` (always truthy) instead of its
  `.Valid`, so an invalid signature was never rejected.
- `Resolve-DnsIterative -ValidateDnssec` reported `Secure` after checking RRSIGs against a DNSKEY fetched from the same
  untrusted resolution. Validation now authenticates keys up the DS chain to a configured trust anchor
  (new internal `Get-DnssecTrustedKey` / `Test-DnssecResponseSignature` / `Test-DnssecRrsetSignature` / `Get-DnssecDsMatchedKey`);
  every answer RRset must verify, the signer must be the owner name or an ancestor, an unsigned RRset is reported as
  `Indeterminate` rather than `Secure`.
- `Test-DnssecValidation`: a DNSKEY RRset with no RRSIG was reported SECURE; the root was declared trusted without matching the
  trust anchor; the DS RRset signature was never checked; any key in the unauthenticated DNSKEY set could sign it.
- `Resolve-Dnssec` / `Resolve-DnssecChain` / `Resolve-DnssecZone` rewritten on the same trust walk (the walk is driven by RRSIG
  signer names, so a host name that is not a zone apex no longer breaks it).
- Signed data used the packet's raw RDATA, so valid signatures on NS, CNAME, MX, SOA, PTR, SRV, NAPTR, RP and DNAME failed
  whenever the server compressed names: `DnsResourceRecord.GetCanonicalRData()` rebuilds them uncompressed and lower-cased
  (`DnsNsRecord` gained `ToWire`). Wildcard-expanded answers are now verified against the wildcard owner (RRSIG Labels).
- The root name was encoded as two zero bytes (`Get-DnssecCanonicalNameWire`), breaking every digest/signature over the root.
- Trust anchors were one per zone, so the root's second KSK overwrote the first. A zone now holds a list. The shipped
  `Helpers\trust-anchors.json` was refreshed from IANA (now KSK 20326 and 38696; the root DNSKEY RRset is signed only by 38696 since the rollover).
- `Update-DnssecTrustAnchorFile` threw under StrictMode on the absent `validUntil` attribute and never completed.
- `DnsBinaryReader.ReadBytes(0)` and zero-length RDATA returned two bytes (descending range); now empty.
- `Invoke-DnsUdpQuery` now retries over TCP when the UDP answer is truncated (TC), which signed zones such as .org need for DNSKEY.

### Fixed (resolver)
- NXDOMAIN and NODATA are returned as Final answers (raw results carry `Negative`), not as a "Server-set cycle detected" BailOut;
  SERVFAIL/REFUSED/FORMERR/NOTIMP make the resolver try the next server.
- Formatting any signed negative answer threw (NSEC/NSEC3 used non-existent property names `NextName`/`TypeBitMaps`).
- UDP socket now matches the server's address family (IPv6 roots/glue always failed before).
- UDP replies must match the query ID, QR bit and question; others are discarded until the deadline. Query IDs now come from the OS
  cryptographic RNG.
- Glue is accepted only for nameservers the referral names; `Resolve-NameserverAddress` accepts addresses only for the asked name or its CNAME chain.
- CNAME following is capped at 8; nameserver-name resolution shares its visited set down the recursion and is capped at depth 6.
- `Test-DnssecValidation` builds its zone path from real zone apexes (a name with its own SOA), so host names validate; a missing DS is UNSIGNED.
- DoT validates the server certificate (the callback that accepted everything is gone), has connect/read/write timeouts, no longer spins when
  the peer closes the connection, checks the response ID and disposes its sockets. DoH sets a timeout and an Accept header, checks the ID, disposes.

### Added / fixed (denial of existence, algorithms, DualStack)
- **Insecure delegations are now proven, not assumed.** A missing DS is accepted as "unsigned delegation" only when the parent's signed NSEC or
  NSEC3 (matching record, or an opt-out proof) shows it (`Test-DnssecDsAbsence`); an unproven missing DS stays `Indeterminate`, since it could be
  a stripped DS. New trust status `Insecure`. An answer with no RRSIG is judged by walking the zone cuts (`Get-DnssecInsecureProof`): provably in an
  unsigned zone -> `Unsigned`/`Insecure`; zone is signed -> `Bogus` (signature stripped). Verified live: microsoft.com and amazon.com are
  "provably unsigned" via the .com NSEC3 opt-out proof.
- `Find-DnssecNsec3NextCloser` hashed the query name; it now hashes the name one label below the closest encloser (RFC 5155), and compares
  ordinally. The NSEC3 helpers accept an empty salt.
- NSEC3 `Salt`, RRSIG `Signature`, zero-length `RawRData`, IPSECKEY and OPENPGPKEY keys were `$null` when empty (an `$x = if (...) {...} else {[byte[]]@()}`
  result is unrolled); now empty arrays.
- Signature algorithms 5 and 7 (RSA/SHA-1), 10 (RSA/SHA-512) and 14 (ECDSA P-384) are verified in addition to 8 and 13; RSA key lengths are validated;
  crypto objects are disposed. Ed25519 (15) was added afterwards (below); Ed448 (16) remains unsupported and throws, which callers count as a failed verification.
- DualStack now merges when the two response codes agree (it required the same random server). The merged `DnssecStatus` is the worse of the two.

- Signed NXDOMAIN and NODATA answers are authenticated (`Test-DnssecNegativeResponse`): SOA signed by the zone, then NSEC (name covered plus
  wildcard covered, or a matching NSEC listing neither the type nor a CNAME) or NSEC3 (RFC 5155 section 8.4 closest-encloser proof, or a matching
  record). `Resolve-Dnssec` and `-ValidateDnssec` use it; a stripped proof from a signed zone is `Bogus`, a provably unsigned zone is `Insecure`.
  Verified live on example.com, ietf.org, iana.org (NSEC3 NXDOMAIN) and microsoft.com (Insecure). New `Compare-DnsCanonicalName` (RFC 4034 section 6.1).
- Ed25519 (algorithm 15) is verified by a small managed RFC 8032 verifier (`Test-DnssecEd25519Signature`, compiled on first use): neither .NET
  Framework nor the .NET versions PowerShell 7 ships on have the primitive. Checked against RFC 8032 vectors and OpenSSL-made signatures under both hosts.
  Algorithm 14 verified live on fedoraproject.org.

### Fixed (second code review)
- A negative answer is only accepted as a proof when its SOA zone contains the query name; a delegation NSEC/NSEC3 (NS, no SOA) proves only
  the absence of DS, and a covering delegation record above the name, or a delegation closest encloser, is rejected. Mixed NSEC3 parameters in one
  response are Indeterminate. An NSEC3 opt-out span reports `Insecure` (an unsigned delegation may exist), not `Secure`. Stops a signed root/parent
  NSEC being replayed as an NXDOMAIN or NODATA proof for another name.
- Wildcard-expanded answers (RRSIG Labels fewer than the owner's labels) need the signed NSEC/NSEC3 proof that the exact name does not exist
  (`Test-DnssecWildcardProof`, RFC 4035 section 5.3.4); without it the answer is Bogus (Indeterminate if no authority section was supplied).
- One failing RRSIG no longer marks an RRset Bogus when another RRSIG on it verifies (key and algorithm rollovers publish several).
- A signature made with an algorithm this module cannot verify, or a DS using only an unsupported algorithm or digest type, now makes the data
  `Insecure` (RFC 4035 section 5.2, RFC 6840 section 5.2) instead of `Bogus`.
- `Test-DnssecValidation`: PASSED now also requires the target record to validate.
- The parent of a zone is its enclosing zone (first ancestor with an SOA), not the name with one label removed.
- `Update-DnssecTrustAnchorFile`: `-Force` no longer overrides `-WhatIf`; IANA's detached signature (root-anchors.p7s) is verified, with the signing chain
  required to end at the pinned ICANN Root CA, before the anchors are used (`-SkipSignatureCheck` is the explicit opt-out).
- The TCP retry after a truncated UDP reply checks the reply ID, QR bit and question like a UDP reply (`Test-DnsReplyMatch`).
- DoH works on Windows PowerShell 5.1 (it never loaded System.Net.Http there); `-DoT '[ipv6]'` without a port and IPv6-literal DoH URLs are accepted.
### Fixed (third code review)
- **Anchor-signing chain could be forged.** Only `NotTimeValid` was inspected, so a leaf signed by an attacker's own key, naming the ICANN root as
  its issuer and shipped beside the genuine public root certificate, passed the pinned-thumbprint check. Now every chain status except `UntrustedRoot`
  is fatal and the chain must be built (`Test-DnssecAnchorSignerChain`, with a forged-leaf test).
- **A CNAME chain cut short was accepted as Secure.** Validation now follows the CNAME chain from the query name; the name it ends at needs data of
  the queried type or an authenticated NXDOMAIN/NODATA, otherwise the answer is not Secure. Resolve-DnsIterative now follows a CNAME for every type
  except CNAME and the DNSSEC types (it used to for A/AAAA only).
- **NSEC wildcard proof** covers the NEXT CLOSER name (RFC 4035 section 5.3.4), as the NSEC3 branch already did; and a queried literal `*.example.com`
  owner (RRSIG Labels excludes the `*`) is no longer mistaken for an expansion.
- **DS denial from the child zone** (the child's own SOA/apex NSEC) is rejected: only the parent can prove a DS absent. A single SOA RRset is used.
- A parent signature on the DS, or a DNSKEY signature, made with an unsupported algorithm is `Insecure` (the root: `Indeterminate`), not `Bogus`.
- `Test-DnsReplyMatch` accepts a REFUSED/FORMERR/... reply with an empty question section (it used to look like a full timeout) but not one claiming
  success, and rejects replies with more than one question. DoT and DoH replies now go through it (ID, QR and question), not just the ID.
- The root DNSKEY RRset only includes records owned by the root.
- DoH: one shared `HttpClient` (no new TLS handshake per query) and a non-`https://` endpoint is refused.
### Known, not yet fixed
- Ed448 (algorithm 16) is not supported (no SHAKE256 / curve448 in .NET) and throws "Unsupported DNSSEC algorithm", which counts as a failed
  verification. NSEC3 opt-out and Wildcard-synthesised NODATA denials (other than the DS case) are reported `Indeterminate` rather than proven.

## v0.7

### Breaking changes
PSScriptAnalyzer cleanup pass.
Zero external usage confirmed (public repo, 0 stars/forks/subscribers/releases) - hard renames, no
back-compat aliases:

- `Update-DnsRootHints` -> `Update-DnsRootHintsFile`
- `Get-DnssecTrustAnchors` -> `Get-DnssecTrustAnchorStore`
- `Import-DnssecTrustAnchors` -> `Import-DnssecTrustAnchorFile`
- `Update-DnssecTrustAnchors` -> `Update-DnssecTrustAnchorFile`
- `Initialize-DnssecTrustAnchors` -> `Initialize-DnssecTrustAnchorFile`
- `ConvertFrom-DnsWireBytes` -> `ConvertFrom-DnsWireBuffer`
- `ConvertTo-DnsWireBytes` -> `ConvertTo-DnsWireBuffer`
- `Get-DnsToolsTypes` -> `Get-DnsToolsType`
- Internal-only: `Initialize-Folders` -> `Initialize-Folder`, `Publish-Variables` -> `Publish-Variable`

### Removed
- `Helpers\TestClassinFunc.ps1` (dead scratch content - hardcoded wrong path, self-commented-out call
  site, zero references).

### Added
- Function-trace facility (`Enable-MyFunctionTrace -Option 1-3`, `Disable-MyFunctionTrace`,
  `Clear-MyFunctionTraceLog`, `Clear-MyFunctionTraceArchive`), vendored, replacing the module's own
  `Write-Trace`. Per-window trace files (`FunctionTrace-Session-<Id>.log` under
  `C:\ProgramData\FunctionTrace`); `-Option` is required.
- Catch-audit housekeeping (`Clear-MyCatchAuditArchive`).
- `Protect-MyFunctionTraceFolder` (2026-09-21): locks the trace-log folder so other local users cannot read your
  logs (`-Check` reports without elevation). `Enable-MyFunctionTrace` warns once when the folder is not locked
  down; `$env:MyFunctionTraceNoAclWarning = '1'` silences it.

### Fixed
- `Resolve-Dnssec` and `Test-DnssecValidation` called `Resolve-DnsIterative` without `-Raw`, so they
  received the formatted result instead of the raw shape they expect and never validated a zone
  correctly. Added `-Raw` at all five call sites.
- `Resolve-DnssecChain` called three functions that did not exist. Implemented them:
  `Get-DnssecZonePath`, `Get-RootTrustAnchor`, `Resolve-DnssecZone` (all internal).
- Added `PSAvoidTrailingWhitespace` stripping to every file via the shared formatter (48 files).
- Added a `PSScriptAnalyzerSettings.psd1` excluding parser-noise rules (`TypeNotFound`,
  `MemberAlreadyDefined`, `AmbiguousTypeReference`) and the deliberate `PSAvoidUsingWriteHost` choice.
- Added/corrected `[OutputType(...)]` on `Get-Psd1Data`, `ConvertTo-ReverseDnsName`,
  `Resolve-NameserverAddress`.
- Added inline `SuppressMessageAttribute` justifications for `PSAvoidUsingEmptyCatchBlock`
  (`Write-Trace`), `PSUseShouldProcessForStateChangingFunctions` (`New-DnsQueryPacket`,
  `Update-DnsRootHintsFile`, and the fixture builders in `Helpers\Generate-Fixtures.ps1`), and two
  rule false positives (`PSUseSingularNouns` on `Test-DnssecNsec3Nodata`, `PSUseOutputTypeCorrectly`
  on `Resolve-NameserverAddress`).

## v0.6

### Changes
- Added explicit `FunctionsToExport` to the manifest so the module autoloads on first command use (no manual `Import-Module`).
- Added a 30-second timeout to the IANA trust-anchor and root-hints web requests (`Update-DnssecTrustAnchorFile`, `Get-RootHintsObject`) so a hung download cannot block import/refresh indefinitely.
- Declared `PowerShellVersion = '5.0'` in the manifest to match the module's `#requires`.

### Fixed
- `Invoke-RootHintsBaselineOffer` (an internal module-init helper, auto-invoked at import) is no longer exported as a public command; it is marked internal in the export table so it cannot be re-triggered by hand.
- Reconciled the manifest `FunctionsToExport` with the runtime export table (`Update-DnsRootHintsFile` and `Invoke-RootHintsBaselineOffer` now have explicit table entries).
- Fixed the placeholder `ProjectUri` (now points at the real repository) and stray trailing whitespace in the `Tags` array.

## v0.5.2

### New Record Types
- RP (Responsible Person) - `MailBox` and `TxtDomain` fields
- IPSECKEY - `Precedence`, `GatewayType`, `Algorithm`, `Gateway` (none / IPv4 / IPv6 / domain-name) and `PublicKey`
- OPENPGPKEY - base64 `PublicKey`

### Changes
- `Resolve-DnsIterative`, `Format-DnsIterativeResult`, `DnsResourceRecord` and the QtypeMap now handle RP, IPSECKEY and OPENPGPKEY (query + parse + format + round-trip encode)
- Root hints hardening: the runtime cache now lives at `%LOCALAPPDATA%\DnsTools\RootHints-Cache.xml` and is validated against the trusted (admin-only) baseline before use, so a tampered cache cannot redirect resolution to forged root servers
- Root hints stay current: the baseline is refreshed at deploy time, and when a live verified fetch differs from the baseline the module offers to persist it (a timed prompt in an interactive console, a one-line notice otherwise) - declining or non-interactive use is never an error

### New Commands
- `Update-DnsRootHintsFile` - persist the verified root hints to the protected baseline (elevates once; `-Refresh` re-fetches `named.root` first)

---

## v0.5

### New Record Types
- URI record type - priority, weight and target URI fields

### Changes
- Updated `Resolve-DnsIterative` and `Format-DnsIterativeResult` to support URI records
- Updated `DnsResourceRecord` to handle URI RDATA parsing

---

## v0.4

### Features
- Iterative DNS resolution from root servers - bypasses recursive resolvers to query authoritative servers directly
- DNS-over-TLS (DoT) and DNS-over-HTTPS (DoH) transport support
- DNSSEC validation - full chain-of-trust verification including RRSIG, DS, DNSKEY, NSEC and NSEC3
- Dual-stack resolution - simultaneous A and AAAA queries
- Reverse DNS (PTR) lookups via `-IPAddr` parameter
- Comprehensive record type support: A, AAAA, NS, MX, TXT, CNAME, SOA, SRV, NAPTR, DNAME, CAA, SSHFP, TLSA and all DNSSEC types
- NSEC3 closest encloser proof and authenticated denial of existence
- Trace mode for step-by-step resolution debugging

### Record Types Added in v0.4
- CAA, DNAME, NAPTR, PTR, SOA, SSHFP, TLSA class implementations
- ConvertFrom-Dns* parsing functions replacing earlier Parse-* functions

### Testing
- Pester test suite covering classes, RDATA parsing, wire format compression, canonical wire encoding, DoT/DoH transport, DNSSEC canonicalization, cryptography, chain validation and resolver edge cases
