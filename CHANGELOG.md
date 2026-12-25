# Changelog

All notable changes to DelphiSBOM are recorded here, newest first.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Until 2026-10-28 this file was `CHANGES.md`, in a format of its own; those sections are kept as written below the
`[Unreleased]` section.

## [Unreleased]

### Added

- (2026-10-28) **The creators BSI TR-03183-2 v2.1.0 requires.**  `metadata.manufacturer` (the SBOM's creator) and the application's `manufacturer` come from the manifest's `supplier` (new `supplier.email`, else `supplier.url`); each library's `manufacturer` from the new `creator_email` / `creator_url`, else from `vendor_email` / `vendor_url`.  An email wins over a URL, as the TR asks.  **Why:** TR 3.2.9 separates the creator from the vendor, and CycloneDX 1.6's `manufacturer` is where its mapping puts the creator — `uSBOMBuilder.pas`, `uManifestLoader.pas`, `uTypes.pas`
- (2026-10-28) **The deployable binary.**  The parser locates the Release output (`DCC_ExeOutput`, or `DCC_BplOutput` for a package; `DllPrefix` / `DllSuffix` for a package or library; the `AppType`'s extension, or the main source's `{$E}`); `--binary=<file>` (or `"binary"` in the config) names it instead.  An existing binary gives the application its SHA-512, in `hashes` and in a `distribution` external reference named by the file, and the `bsi:component:filename`, `executable`, `archive` and `structured` properties of an unstructured executable.  No binary, an empty one, or one another program holds: a warning, and none of these is written; a file version that differs from the stated version is warned about as a possibly stale build — `uProjectParser.pas`, `uSBOMEngine.pas`, `uSBOMBuilder.pas`, `uCommandLine.pas`, `DelphiSBOMCLI.dpr`
- (2026-10-28) **Licences for every component.**  Each licence is acknowledged `concluded` (the TR's distribution licence); the application gets the manifest's new `application_licence`; the RTL gets `LicenseRef-DelphiSBOM-Embarcadero-RAD-Studio-EULA` (neither SPDX nor ScanCode LicenseDB has an identifier for it) and Embarcadero's web page as its creator — `uSBOMBuilder.pas`, `uTypes.pas`
- (2026-10-28) **The BSI TR-03183-2 check.**  `CheckTR03183` reports each requirement an SBOM does not meet, led by a rule ID (`TR-5.2.2-CREATOR`, `TR-6.1-LICENCE`, ...), for the application and every top-level component; file fields apply to the application and to a component that names a file, not to a statically linked library (a logical component, TR 3.2.1); an expression must have SPDX syntax.  The run logs the findings as warnings; `--fail-on-tr` (or `"failOnTr"`) turns them into exit 3 — `uSBOMValidator.pas`, `uSBOMEngine.pas`, `uCommandLine.pas`
- (2026-10-28) Tests: 64 new (268 in all), among them the TR fixture (one rule broken per case in a conforming document), the builder's TR output conforming with and without a binary, SHA-512 checked against the FIPS 180-2 vector for "abc", and empty, locked and other-version binaries; eight mutations of the new code each turned the tests meant for it red — `TestSBOMValidator.pas`, `TestSBOMBuilder.pas`, `TestSBOMEngine.pas`, `TestProjectParser.pas`, `TestManifestLoader.pas`, `TestCommandLine.pas`, `TestTypes.pas`
- (2026-10-28) The gap analysis and design against TR-03183-2 v2.1.0, measured field by field — `TR-03183-2-v2.1-GAP.md`

### Changed

- (2026-12-26) **Range and overflow checks on in Release** (1.0.2) — `DelphiSBOM.dproj`, `DelphiSBOMCLI.dproj`, `uTypes.pas`.  A Release build now raises `ERangeError` / `EIntOverflow` where an out-of-range index or an integer overflow used to give a silently wrong value ( only Debug had them ).  **Why:** Ian, 2026-12-10: fail fast on our own bugs.  The source was searched for code that wraps round on purpose; none was found.
- (2026-10-28) **The application's version is the built binary's own** (its version resource) unless one is given explicitly (`--product-version`, `--version-from-git-tag`, the Version Override field); the `.dproj` version is the fallback without a binary.  **Why:** with build-number auto-increment the `.dproj` is one build ahead of the exe a Release build has just written, so the SBOM named a build that did not exist beside the hash of the one that does; BSI TR-03183-2 asks for the creator's version identifier unchanged.  An explicit version that differs from the binary's is still warned about as a possibly stale build, and so is a binary named with `--binary` whose version differs from the `.dproj`'s; the git-tag warning names the new fallback order — `uSBOMEngine.pas`, `uCommandLine.pas`, `uTypes.pas`, `TestCommandLine.pas`, `CYCLONEDX-NOTES.md`, `Help.md`, `UsersGuide.md`, `CI-INTEGRATION.md`, `TR-03183-2-v2.1-GAP.md`, `PROGRESS.md`
- (2026-10-28) **The change log is `CHANGELOG.md` in Keep a Changelog form** (was `CHANGES.md`), as the repository's other projects keep theirs; the earlier sections are kept as written — `CHANGES.md`, `CLAUDE.md`, `PROGRESS.md`
- (2026-10-28) **The output is CycloneDX 1.6** (was 1.5).  BSI TR-03183-2 v2.1.0 (2025-08-20) raised its minimum to 1.6, so every SBOM written until now failed it before any field was looked at.  The post-write check moved to the 1.6 enums: the `cryptographic-asset` component type, the `source-distribution`, `electronic-signature`, `digital-signature` and `rfc-9116` external reference types, licence `acknowledgement`, `manufacturer` objects, and an expression as the only item of `licenses` — `uSBOMBuilder.pas`, `uSBOMValidator.pas`
- (2026-10-28) **Every component is in the dependency graph**, with an empty `dependsOn` when nothing is known of its uses, and the `incomplete` composition names every component rather than the application alone.  **Why:** CycloneDX 1.6 and the TR require each component in the graph and its completeness stated; the composition, not an absent entry, now says the graph is incomplete — `uSBOMBuilder.pas`
- (2026-10-28) **A `LicenseRef-` licence is written as an expression**, not as a licence name: it is an SPDX identifier of its own (SPDX Annex B), and TR 6.1 counts a name as unidentified — `uTypes.pas`
- (2026-10-28) The header line of every unit, and the help text and report, name CycloneDX 1.6 — `uDelphiInstall.pas`, `uEvidenceMerger.pas`, `uGit.pas`, `uLibraryDiscovery.pas`, `uLibraryEditor.pas`, `uMainForm.pas`, `uMapFile.pas`, `uOnlineCheck.pas`, `uOnlineCheckForm.pas`, `uRTLScanner.pas`, `uReportWriter.pas`, `uSettings.pas`, `uTextFiles.pas`, `uUnitClassifier.pas`, `TestDelphiInstall.pas`, `TestEvidenceMerger.pas`, `TestLibraryDiscovery.pas`, `TestMapFile.pas`, `TestOnlineCheck.pas`, `TestReportWriter.pas`, `TestSupport.pas`, `TestTextFiles.pas`, `TestUnitClassifier.pas`
- (2026-10-28) Docs for CycloneDX 1.6 and the TR: the new manifest keys, LicenseRef- identifiers instead of `Commercial` / `Proprietary` for a TR-conformant SBOM, the binary, the new options and warnings — `README.md`, `CLAUDE.md`, `PROGRESS.md`, `SCHEMA.md`, `CYCLONEDX-NOTES.md`, `Help.md`, `UsersGuide.md`, `CI-INTEGRATION.md`, `components.sample.json`, `delphisbom.sample.json`

### Fixed

- (2026-11-28) **DelphiSBOM's own SBOM named no licence for the application** — `Source/components.json`.  The manifest had no `application_licence`, so the SBOM generated for DelphiSBOM itself failed BSI TR-03183-2 rule TR-5.2.2-LICENCE.  It now says `MIT` (the `LICENCE` file); the regenerated SBOM passes that rule.
- (2026-11-18) **A failed read of git's output passed a cut-short answer off as complete** — `Source/uGit.pas`, `Tests/TestCommandLine.pas`.  `RunGit`'s read loop took any `ReadFile` failure for the end of the output.  The new `ReadPipeToEnd` treats only no bytes, `ERROR_BROKEN_PIPE` and `ERROR_HANDLE_EOF` as the end; any other failure makes `RunGit` return False, as for any other failed git run.  Tests `ClosedPipeGivesAllDataThenTheEnd` and `FailedReadIsReportedNotTakenForTheEnd`.  **Why:** Ian, 2026-11-18, hardening from the RTL exposure scan.
- (2026-10-28) From an adversarial review before commit: a binary that is empty or held exclusively by a linker or scanner failed the whole run or would have given a meaningless hash (now a warning); an output folder or affix naming a macro the parser cannot resolve (`$(Auto)`, an IDE-only environment variable) gave a path with the macro dropped (now no binary); free text written as an expression ("Apache License 2.0 or later") passed TR 6.1; a composition's `assemblies` counted as stating dependency completeness; spec versions such as `1.6.1` or `2` were reported as too old, and `vulnerabilities` given as an object was not reported; an invalid `creator_email` with no `creator_url` left the component with no creator instead of falling back to the vendor; a binary name with a space or `#` made the distribution reference an invalid IRI-reference — `uSBOMEngine.pas`, `uProjectParser.pas`, `uSBOMValidator.pas`, `uSBOMBuilder.pas`

### Security

- (2026-11-28) **The online check could send the user's Windows logon to any host that asked** (1.0.1) — `Source/uOnlineCheck.pas`, `Source/uTypes.pas`, `Source/DelphiSBOM.dproj`, `CLI/DelphiSBOMCLI.dproj`, `Tests/TestOnlineCheckLogon.pas`, `Tests/DelphiSBOMTests.dpr`, `Tests/DelphiSBOMTests.dproj`.  `DefaultHttpGet`'s THTTPClient kept the default `UseDefaultCredentials = True`, which sets WinHTTP's automatic logon policy to LOW: a host answering 401 NTLM or Negotiate was given the user's Windows logon, whatever host it was.  It now sets it False; GitHub authenticates with the token, so nothing the check needs changes.  Red first: `TOnlineCheckLogonTests` (a local server on 127.0.0.2 challenging NTLM, then Negotiate) saw an `Authorization` header on the stock setting and none after.  Trade-off, not measured (no proxy here): the RTL's only other setting is WinHTTP's HIGH policy, no automatic logon at all, which as documented also covers a proxy's challenge, so a user behind a proxy that requires Windows logon would now get a 407 where the request used to pass.  `AppVersion` and the version resource move to 1.0.1.  Environment caveat: tested on Delphi 13, Win64 only.
- (2026-11-18) **The online check's GitHub token could follow a redirect to another host** — `Source/uOnlineCheck.pas`, `Tests/TestOnlineCheck.pas`.  `DefaultHttpGet` sent `Authorization: Bearer <token>` with THTTPClient's redirect handling on, and Delphi 13's THTTPClient replays custom headers to whatever host a redirect names; the API base can also be pointed elsewhere with `DELPHISBOM_GITHUB_API` while `GITHUB_TOKEN` is set.  With a token, redirects are now followed by `DefaultHttpGet` itself (at most five), and only to the same scheme, host and port: the new pure `TokenRedirectTarget` decides, resolving a bare-path Location against the request.  A redirect anywhere else is not followed, and its status is reported as the answer.  Requests without a token keep THTTPClient's own redirect handling.  Following same-origin redirects (rather than reporting every redirect as an error) keeps GitHub's 301 for a renamed or transferred repository working.  Test `RedirectCarriesTheTokenOnlyToTheSameOrigin` (red against a stub before the fix; mutation-proved: dropping the scheme, host, port or protocol-relative check each fails it); the redirect loop itself has no test (no HTTP seam below `THttpGet`).  **Why:** Ian, 2026-11-18, hardening from the RTL exposure scan.

## 2026-10-15 — Library Uses Edges, --version-from-git-tag, DX.Comply v2 Names [Added, Fixed]

From a check of DX.Comply upstream (v2.0.0/v2.0.1, PRs #61, #65, #71).

- **Added: library-to-library edges in the dependency graph.** For each manifest library's units in the
  project, the `.pas` file is looked up on the compiler's paths (project folder, search path, IDE library
  path; no drive scan), or for a unit compiled from a DCU folder, under that folder's library root, as library
  discovery already does; its `uses` clauses are read; a unit used there that belongs to another library in
  the SBOM, or to the RTL, becomes an edge in that library's own `dependencies` entry. A library whose source
  was not read, or that uses nothing else, still has no entry, so nothing is claimed that was not seen; the
  graph stays declared `incomplete`. The log says how many sources were read. **Why:** a library's own
  dependencies were the graph's main gap (on the Future list); DX.Comply #61 records the same edges by the
  same rule — `Source/uSBOMEngine.pas` (`ResolveLibraryDependencies`), `Source/uProjectParser.pas`
  (`ExtractUsedUnits`), `Source/uLibraryDiscovery.pas` (`FindCompilerSources`), `Source/uSBOMBuilder.pas`,
  `Source/uTypes.pas` (`TLibraryDependency`, `RTLComponentIndex`)
- **Added: `--version-from-git-tag`** (and `"versionFromGitTag": true` in `.delphisbom.json`): the application
  version from the newest git tag reachable in the project folder (`git describe --tags --abbrev=0`; `v2.1.0`
  gives `2.1.0`). `--product-version` wins; the tag wins over a config `productVersion`; no tag gives a warning
  and the usual version. Same precedence as DX.Comply #71 — `Source/uCommandLine.pas`, `Source/uGit.pas`
- **Fixed: DX.Comply library-mode names never matched a unit.** DX.Comply v2's library mode names a file
  component by its path in the release (`src\Otl\OtlTask.pas`); the merger now drops the folder before
  matching — `Source/uEvidenceMerger.pas`
- The post-write check reports a `dependsOn` value listed twice (the schema requires unique items), and the
  builder never writes one — `Source/uSBOMValidator.pas`, `Source/uSBOMBuilder.pas`
- Refactored: the process code that ran `git credential fill` is now `uGit.RunGit`, shared with the git tag
  lookup; the search-path collection in library discovery is shared and cached per run, so its warnings are
  not repeated — `Source/uGit.pas`, `Source/uOnlineCheck.pas`, `Source/uLibraryDiscovery.pas`; `uGit` added to
  `Source/DelphiSBOM.dpr`/`.dproj`, `CLI/DelphiSBOMCLI.dpr`/`.dproj`, `Tests/DelphiSBOMTests.dpr`/`.dproj`
- Real-data run (CLI, uses-clause mode, a copy of the manifest) over a large internal project: the source
  of 16 of 16 third-party units was read (12 of 16 without the DCU-folder lookup) and four libraries got
  edges, among them FastMM5 → RTL and EurekaLog 7 → RTL + FastMM5, each checked against the source; the
  post-write check passed
- Tests: 7 new (204 in all); 12 reintroduced defects, all caught — `Tests/TestEvidenceMerger.pas`,
  `Tests/TestCommandLine.pas` (incl. `TGitTests`, which runs the real git), `Tests/TestProjectParser.pas`,
  `Tests/TestSBOMBuilder.pas`, `Tests/TestSBOMValidator.pas`, `Tests/TestSBOMEngine.pas`
- Docs: `Docs/CYCLONEDX-NOTES.md`, `Docs/UsersGuide.md`, `Docs/Help.md`, `Docs/CI-INTEGRATION.md` (the GitHub and
  GitLab examples fetch tags and pass `--version-from-git-tag`), `README.md`, `Samples/delphisbom.sample.json`,
  `THIRD-PARTY-NOTICES.md`, `CLAUDE.md`

## 2026-10-08 — Every Evidence Hash, Graph Completeness, Vendor Email [Added, Fixed]

- **Fixed: only one hash per unit survived a DX.Comply merge.** The merger kept SHA-256 (else the first
  algorithm) and dropped the rest, so the SHA-512 that DX.Comply's draft PR #60 adds for BSI TR-03183-2
  would have been lost. Every hash in the CycloneDX 1.5 enum is now kept, in DX.Comply's order, one per
  algorithm; `TUnitEvidence.Hashes` replaces `Algorithm`/`HashValue` — `Source/uTypes.pas`,
  `Source/uEvidenceMerger.pas`, `Source/uSBOMBuilder.pas`
- **Added: `compositions` declaring the dependency graph incomplete** (`aggregate` `incomplete`, naming the
  application), the shape DX.Comply writes. **Why:** libraries' own dependencies are not resolved and
  unclassified units are not listed; TR-03183-2 asks for completeness to be stated — `Source/uSBOMBuilder.pas`
- **Added: optional `vendor_email` per manifest component**, written as `supplier.contact[0].email`.
  Validate Manifest warns about a value that is not an email address, and the builder leaves it out
  (CycloneDX `email` is `idn-email`). **Why:** TR-03183-2 asks for the component creator's email or URL; a
  separate field rather than DX.Comply's reading of `vendor` as an email when it looks like one —
  `Source/uTypes.pas` (`IsEmailAddress`), `Source/uManifestLoader.pas`, `Source/uSBOMBuilder.pas`
- The post-write check now checks `compositions` (aggregate enum, refs) and that `supplier.contact` is an
  array — `Source/uSBOMValidator.pas`
- Tests: 17 new (197 in all); every new rule was mutation-checked (9 reintroduced defects, all caught) —
  `Tests/TestEvidenceMerger.pas`, `Tests/TestSBOMBuilder.pas`, `Tests/TestSBOMValidator.pas`,
  `Tests/TestManifestLoader.pas`, `Tests/TestTypes.pas`, `Tests/TestSupport.pas`
- Docs: `Docs/SCHEMA.md` (`vendor_email`), `Docs/CYCLONEDX-NOTES.md`

## 2026-10-07 — Manifest purl Override; BSD-3 Detection [Added, Fixed]

- **Added: optional `purl` per component.** It replaces the generated `pkg:delphi/<name>@<version>` as the
  purl and the `bom-ref`, so a library can carry a registered package type (`pkg:github/owner/repo@tag`).
  Written as given; Validate Manifest warns when it is not a package URL. **Why:** promised to the DX.Comply
  author, whose manifest support (PR #56) already reads it — `Source/uTypes.pas`, `Source/uManifestLoader.pas`,
  `Source/uSBOMBuilder.pas`, `Samples/components.sample.json`
- **Fixed: BSD-3-Clause read as BSD-2-Clause** when the non-endorsement clause is worded "The name of X may
  not be used to endorse or promote" rather than "Neither the name of X". Found while verifying
  OmniThreadLibrary's licence for the sample; that library's checkout now reads BSD-3-Clause —
  `Source/uLibraryDiscovery.pas`
- Tests: 3 new (180 in all), each red before its fix — `Tests/TestSBOMBuilder.pas`, `Tests/TestManifestLoader.pas`,
  `Tests/TestLibraryDiscovery.pas`
- Docs: `Docs/SCHEMA.md` (the `purl` field), `Docs/CYCLONEDX-NOTES.md`

## 2026-10-07 — Online Check Uses the Stored GitHub Credential [Changed]

- Without `GITHUB_TOKEN` the online check was anonymous, and GitHub's 60-requests-an-hour limit ran out
  after a few manifests (seen on a real run). It now falls back to the github.com credential in Git
  Credential Manager — the one `git push` uses — read by `git credential fill` with no window and no
  prompt (`GCM_INTERACTIVE=never`, `GIT_TERMINAL_PROMPT=0`, a 10-second limit). **Why not a permanent
  `GITHUB_TOKEN`:** that would leave a broad token in plain text in every process's environment. The
  stored credential is resolved only when requests go to `https://api.github.com`, never for another
  API address. The log names the token's source, never the token — `Source/uOnlineCheck.pas`
- Tests: 4 new (177 in all); the host rule was mutation-checked — `Tests/TestOnlineCheck.pas`
- Docs: User's Guide (online check, privacy), README, CI guide, `CLAUDE.md` —
  `Docs/UsersGuide.md`, `README.md`, `Docs/CI-INTEGRATION.md`, `CLAUDE.md`

## 2026-10-07 — "Proprietary" Is a Standard Licence Name [Fixed]

- Validate Manifest warned that "Proprietary" is not a recognised SPDX identifier, although it is as
  standard a name for a licence without one as "Commercial", which it accepted. Both are now accepted
  in any casing; other unrecognised values are still warned about — `Source/uManifestLoader.pas`
- Test: 1 new (173 in all), red before the fix — `Tests/TestManifestLoader.pas`
- `Docs/SCHEMA.md` describes when to use `Proprietary`

## 2026-10-07 — Opt-In Online Check [Added]

- **Online check.** Compares each `components.json` component whose `vendor_url` is a GitHub
  repository with GitHub's API: licence (licence-file detection), latest release or newest tag, and
  archived status; the `pkg:github` purl is shown for information. Findings are advice: a missing
  licence or version gets a suggestion, a different licence is flagged with GitHub's as the suggestion,
  an older version is flagged without one (the manifest keeps the version used), and a repository with
  no licence file is reported as such rather than guessed. After a rate-limit refusal or no connection,
  the check stops asking. `GITHUB_TOKEN` is sent when set. **Why:** licences and versions recorded by
  hand drift, and checking them by hand found nothing wrong only because it was done — `Source/uOnlineCheck.pas`
- **GUI.** A Check Online button, run off the UI thread; the findings open in a list where only
  suggestions can be ticked and none are to begin with; Apply Ticked writes them —
  `Source/uMainForm.pas`, `Source/uOnlineCheckForm.pas`, `Source/DelphiSBOM.dpr`, `Source/DelphiSBOM.dproj`
- **Command line.** `--check-online` and the `checkOnline` config key print the findings after the run,
  or after `--validate-manifest`; the exit code is unchanged — `Source/uCommandLine.pas`,
  `CLI/DelphiSBOMCLI.dpr`, `CLI/DelphiSBOMCLI.dproj`, `Samples/delphisbom.sample.json`
- `TManifestLoader.SetComponentFields` sets fields of one component and keeps everything else —
  `Source/uManifestLoader.pas`
- No request is made unless asked. Tests use an injected fetch, the `OnlineHttpOverride` seam, and (in
  the GUI checks) a fake API on loopback through `DELPHISBOM_GITHUB_API`. Tests: 17 new (172), GUI
  checks 40 → 45 — `Tests/TestOnlineCheck.pas`, `Tests/TestCommandLine.pas`, `Tests/TestManifestLoader.pas`,
  `Tests/DelphiSBOMTests.dpr`, `Tests/DelphiSBOMTests.dproj`, `Tests/GuiChecks.ps1`
- Docs: README, Help, User's Guide ("Online Check", privacy), CI guide, `CLAUDE.md` network rule —
  `README.md`, `Docs/Help.md`, `Docs/UsersGuide.md`, `Docs/CI-INTEGRATION.md`, `CLAUDE.md`

## 2026-10-07 — Vendor Is What Most Files Say [Fixed]

- A library's vendor came from the first file naming anyone, so one contributor's header named the
  whole library (ReportBuilder: "Willo van der Merwe"; a fork's maintainer instead of the author). Up to
  200 of the library's files now vote, and the most common holder wins; a company name on an ASCII-art
  banner (ReportBuilder's "Digital Metaphors Corporation") counts when the copyright line has only years,
  and a holder written before the word ("Pierre le Riche, copyright 2004 - 2026") is read before any
  banner, so a sponsor line does not win. One letter repeated (banner lettering) is never a name. On the
  41-project run this corrected the vendors of ReportBuilder, FastMM5, OmniThreadLibrary, InfoPower and
  TestInsight, and changed no other — `Source/uLibraryDiscovery.pas`
- Tests: 3 new (157 in all), each red before its fix or mutation-checked — `Tests/TestLibraryDiscovery.pas`

## 2026-10-07 — Discovery Fixes From a 41-Project Run [Fixed]

Found by running the command line over a suite of 41 real projects (applications, services,
tools and DUnitX test projects); each fix has a test that was red before it.

- A library installed inside the Delphi folder was never found: the DCU index skipped the whole
  installation, so ReportBuilder (`$(BDS)\RBuilder\Lib\Win64`, 408 units in one project) stayed
  unresolved. Only the installation's own `lib` folder (the RTL's) is skipped now — `Source/uLibraryDiscovery.pas`
- A stray copy of a unit in a junk folder on a scanned drive (`D:\USB Temp\daSQL.pas`) became a
  library of its own. A `.pas` found only by the drive scan now gives way to the unit's `.dcu` on the
  search or library path, which is what the compiler reads; the scanned roots are a `ScanRoots`
  property, so tests no longer scan the real drive for this — `Source/uLibraryDiscovery.pas`
- Vendor detection read "copyright" inside an identifier (`FlblCopyRight : TLabel;` gave "TLabel"),
  in revision history ("Updated copyright to say 2003" gave "to say 2003"), and in ASCII-art headers
  (`Copyright (c) 1996-2011        BBBBB` gave "BBBBB"). The word must now open the comment or be
  followed by (c), ©, a year or a colon; the holder ends at a wide gap; after a bare `Copyright:` the
  holder is read from the next line (Indy); a trailing dash is dropped — `Source/uLibraryDiscovery.pas`
- A library was named after its design-only package (`{$DESIGNONLY}`, whatever its name) or after a
  platform folder ("windows"). Design-only packages are passed over; `windows`, `win32`, `win64`,
  `vcl`, `fmx` and `sources` are generic folder names — `Source/uLibraryDiscovery.pas`
- A DCU folder under `packages\Delphi 13 Florence\...` or `Library\Delphi13\...` was taken for the
  library root, so the library was reported as DCU-only. `packages`, `package`, `library` and compiler
  folders with a release name are build-output folders now — `Source/uLibraryDiscovery.pas`
- A manifest with a JSON syntax error failed with only "Invalid JSON in manifest file". The message now
  names the file and the parser's path, line and position — `Source/uManifestLoader.pas`
- Tests: 12 new (154 in all) — `Tests/TestLibraryDiscovery.pas`, `Tests/TestManifestLoader.pas`

## 2026-10-07 — Discovery Finds Project-Folder and Library-Path Units [Fixed]

- A unit in the project folder but not named with an `in` clause stayed unclassified:
  discovery searched the project's search paths but not the project folder itself, which the
  compiler always searches. Found by the MAP-file input, which lists such units. Units in a
  project subfolder are now own code too, unless the subfolder looks like a vendored library
  (licence file or package) — `Source/uLibraryDiscovery.pas`
- A FastMM5 checkout was never discovered: its folder holds the `.dpr` that builds its DCU, so the rule that skips
  "another project's folder" hid it, although the IDE library path points at its DCUs. A unit
  whose `.dcu` is on the search or library path is now never skipped that way, however its
  source was found — `Source/uLibraryDiscovery.pas`
- Tests for both, each red before its fix — `Tests/TestMapFile.pas`, `Tests/TestLibraryDiscovery.pas`

## 2026-10-07 — MAP Files, DCU-Only Libraries, Command Line, Checks and Reports [Added]

- **Libraries used as DCUs only.** A unit with no `.pas` on the search tree is looked up as a
  `.dcu` in the project search paths and the IDE library path; the folder above the
  build-output folders (`37.0\Win64\Release`, `Lib\D13\Win64`, ...) is the library, and the
  unit's source is used if it is anywhere under it. Otherwise the library is reported as "DCUs
  only" with the licence, name and version at its folder. **Why:** many libraries are installed
  with the library path pointing at their compiled units, and were left unresolved —
  `Source/uLibraryDiscovery.pas`, `Source/uTypes.pas`
- **MAP-file unit list.** An optional detailed `.map` file replaces the uses-clause list with the
  units the linker used: indirect uses are added, `{$IFDEF}`-excluded units dropped. Warns when the
  map is older than the `.dpr` (not the `.dproj`, which build-number auto-increment rewrites) —
  `Source/uMapFile.pas`, `Source/uSBOMEngine.pas`
- **Dependency graph.** Every component has a unique `bom-ref`; `dependencies` links the
  application to the RTL and each library, and declares the RTL with none — `Source/uSBOMBuilder.pas`
- **Post-write check.** The written SBOM is read back and checked against the schema rules the
  output could break (serial number, types, names, SPDX ids, hashes, purls, unique `bom-ref`s,
  dependency references); problems are logged with their JSON path and the file is kept —
  `Source/uSBOMValidator.pas`
- **Reports.** Optional `<Project>.sbom-report.html` / `.md` beside the SBOM: run details,
  counts, components with supplier and licence, units per library, own code, unclassified units
  with the libraries found for them, and the check result — `Source/uReportWriter.pas`
- **Command line.** `DelphiSBOMCLI.exe` runs the pipeline with exit codes 0/1/2/3, a
  `.delphisbom.json` project config whose values never override options given explicitly,
  `--fail-on-unclassified` and `--validate-manifest` — `Source/uCommandLine.pas`,
  `CLI/DelphiSBOMCLI.dpr`, `CLI/DelphiSBOMCLI.dproj`, `CLI/DelphiSBOMCLI.res`,
  `Samples/delphisbom.sample.json`, `Docs/CI-INTEGRATION.md`
- **GUI.** A MAP File row and a "Write HTML and Markdown reports" checkbox, both remembered per
  project; the summary shows the unit source, check result and reports; discovery marks
  DCU-only libraries — `Source/uMainForm.pas`, `Source/uSettings.pas`, `Source/DelphiSBOM.dpr`,
  `Source/DelphiSBOM.dproj`
- Tests: 68 new (142 in all), each feature's red before its implementation or mutation-checked —
  `Tests/TestMapFile.pas`, `Tests/TestSBOMValidator.pas`, `Tests/TestReportWriter.pas`,
  `Tests/TestCommandLine.pas`, `Tests/TestLibraryDiscovery.pas`, `Tests/TestSBOMBuilder.pas`,
  `Tests/TestSBOMEngine.pas`, `Tests/DelphiSBOMTests.dpr`, `Tests/DelphiSBOMTests.dproj`;
  GUI checks 30 → 40 — `Tests/GuiChecks.ps1`
- **Attribution.** The MAP reading, config precedence, dependency graph, check, reports and CI
  guide follow approaches DX.Comply takes (Olaf Monien, MIT); credited in each unit header,
  README "Acknowledgements" and `THIRD-PARTY-NOTICES.md`, which also lists SynEdit (optional)
  and DUnitX (tests). No DX.Comply code is included — `THIRD-PARTY-NOTICES.md`, `README.md`
- Docs: README, Help, User's Guide (MAP Files, Reports, CI), CycloneDX notes (bom-refs,
  dependency graph, check), `CLAUDE.md` architecture and rules; `.gitignore` ignores the reports —
  `README.md`, `Docs/Help.md`, `Docs/UsersGuide.md`, `Docs/CYCLONEDX-NOTES.md`, `CLAUDE.md`, `.gitignore`

## 2026-10-07 — Library Name and Vendor Detection [Fixed]

- A library directly under a drive or share root took its name from an unrelated package: the
  parent searched for a `.dpk` was the root itself, whose subfolders are other checkouts, so
  `E:\EurekaLog` was named "rbEDB" (from `E:\ElevateDB\rbEDB2337.dpk`). The parent is no longer
  searched when it is a root, for the name or for "looks like a library" — `Source/uLibraryDiscovery.pas`
- A vendor whose name ends in a bracket lost the bracket: "Jane Doe (Acme Software). All rights
  reserved." gave "Jane Doe (Acme Software". A trailing `)` is now stripped only when unmatched —
  `Source/uLibraryDiscovery.pas`
- 10 tests for both (`LibraryParentDirectory`, `CleanCopyrightHolder`, now in the unit's interface);
  5 were red before the fix. Found by running the Release exe over a real 83-unit project —
  `Tests/TestLibraryDiscovery.pas`, `Tests/DelphiSBOMTests.dpr`, `Tests/DelphiSBOMTests.dproj`
- Help and User's Guide describe how a library is named and the drive-root exception —
  `Docs/Help.md`, `Docs/UsersGuide.md`

## 2026-10-06 — Scripted GUI Checks [Added]

- `Tests/GuiChecks.ps1`: 30 PASS/FAIL checks against the Release exe, driven by window messages
  to its controls (no coordinates, no forced focus). Covers project switching, the recent-projects
  list (including a Cyrillic path across a restart), result buttons during a run, the library
  editor (Space toggle, missing-name warning, discard prompt) and Save & Regenerate. All 30 pass.
  It backs up and restores the user's INI and removes its scratch projects.
- Docs: README "GUI checks" section with its environment caveat; `CLAUDE.md` testing rules for the
  script; Help and User's Guide now explain that discovery searches only the project search paths,
  the IDE library path and the fixed roots, so a library beside the project is found only through a
  search path — `README.md`, `CLAUDE.md`, `Docs/Help.md`, `Docs/UsersGuide.md`

## 2026-10-06 — DUnitX Test Suite [Added]

- DUnitX console suite over the non-VCL units: 64 tests in 9 fixtures, ported from the
  audit's scratch harness and extended — `Tests/DelphiSBOMTests.dpr`, `Tests/DelphiSBOMTests.dproj`,
  `Tests/TestSupport.pas`, `Tests/TestTypes.pas`, `Tests/TestTextFiles.pas`, `Tests/TestProjectParser.pas`,
  `Tests/TestManifestLoader.pas`, `Tests/TestUnitClassifier.pas`, `Tests/TestSBOMBuilder.pas`,
  `Tests/TestEvidenceMerger.pas`, `Tests/TestSBOMEngine.pas`, `Tests/TestDelphiInstall.pas`
- The runner makes string assertions case-sensitive and fails any test that asserts nothing. Each
  test works in its own `%TEMP%` folder. Eight of the audit fixes were mutation-checked: re-introducing
  the defect turns the matching test red.
- `Samples/components.sample.json` now shows every field and licence form: an SPDX expression, a
  `Commercial` licence, `own_code_units` and `own_code_prefixes`. **Why:** the DX.Comply author asked
  for a sample to check his manifest import against.
- `.gitignore` ignores `dunitx-results.xml`; README and `CLAUDE.md` describe running the suite and its
  environment caveat (built and run on Delphi 13 Win64 only).

## 2026-10-06 — Audit Fixes [Fixed / Changed / Added]

Fixes from the full code audit recorded in `Docs/AUDIT-2026-10-06.md` (item IDs in brackets).
Verified by clean Debug and Release Win64 builds (no hints or warnings) and a 52-check
scratch harness driving the real units.

**Data loss and cross-project contamination**
- Saving into a `components.json` that does not parse now raises and leaves the file untouched,
  instead of replacing it with an empty object [H2]; a non-array `components`/`own_code_units` is
  refused rather than duplicated [L2] — `uManifestLoader.pas`, `uMainForm.pas`
- Switching projects resets the Manifest, Output Dir, Version Override and DX.Comply fields to the new
  project's defaults and its MRU entry, and clears the previous results; a hand-typed path does the
  same on leaving the box [H3]. Save & Regenerate / Mark as Own Code write to the manifest the
  results came from [M11] — `uMainForm.pas`, `uTypes.pas`
- A sibling of the project directory is auto-marked as own code only when it does not look like a
  library (no licence file, no `.dpk`); a library checked out beside the project stays
  third-party, and a project directly under a drive root never applies the rule [H1] —
  `uLibraryDiscovery.pas`
- Auto-detected own-code units count as own code in the same run and are saved only after the
  SBOM has been written [M12]; selecting a project no longer creates `components.json` in the
  user's repository, the file is created on first save from a full skeleton [M13] —
  `uSBOMEngine.pas`, `uManifestLoader.pas`, `uMainForm.pas`

**SBOM correctness**
- Licences: recognised SPDX identifiers emit `license.id`, expressions emit `expression`,
  anything else `license.name` — previously every value went to `id`, a schema enum [H4];
  component `type` lower-cased with a `library` fallback [M8] — `uSBOMBuilder.pas`, `uTypes.pas`
- purl name/version percent-encoded per the purl spec (space = `%20`, not `+`); no purl for a
  nameless component [M5] — `uSBOMBuilder.pas`
- ProjectVersion maps to the right BDS version (20.1–20.3 is Delphi 12 = 23.0, not 37.0; 19.x is
  10.4/11, and so on) [H6] — `uProjectParser.pas`
- The `.dproj` is evaluated like MSBuild for Release on the active platform (Win64 preferred from
  `<Platforms>`), with a Condition evaluator, so platform, auto-incremented build number and
  search paths are correct [M14] — `uProjectParser.pas`
- The SBOM, manifest and settings are written as UTF-8 without a BOM, atomically [M3]; the
  timestamp no longer depends on the locale's time separator [M4] — `uTextFiles.pas`,
  `uSBOMBuilder.pas`, `uManifestLoader.pas`
- DX.Comply evidence matches scope-stripped names, prefers SHA-256, normalises algorithm names
  and drops ones outside the CycloneDX enum, dedupes `.pas`/`.dcu` entries, and emits the origin
  as a `dxcomply:origin` property [M9, L12] — `uEvidenceMerger.pas`, `uSBOMBuilder.pas`, `uSBOMEngine.pas`

**Robustness**
- Files are decoded BOM → UTF-8 → ANSI; an ANSI `.dpr` or `.pas` with one non-ASCII byte no
  longer reads as empty [H5] — new `uTextFiles.pas`, all readers
- The generate thread initialises COM for MSXML [M1]; `SyncComplete` always re-enables the form
  [M2]; result buttons are disabled while a run is in progress [M10] — `uMainForm.pas`
- The Delphi installation is chosen from the project's version (HKCU, then the installer's HKLM
  key; versions whose folder is gone are ignored) instead of the highest installed [M17]; the Delphi
  Path field is blank by default — new `uDelphiInstall.pas`, `uSBOMEngine.pas`, `uRTLScanner.pas`, `uMainForm.pas`
- `$(BDS)`, `$(BDSCOMMONDIR)`, `$(BDSCatalogRepository)`, IDE environment variables and Windows
  environment variables are expanded in IDE and `.dproj` search paths [M15]; discovery builds one
  `.pas` index per run instead of rescanning every root per unit [M16] — `uLibraryDiscovery.pas`
- Empty/non-string prefixes are ignored (an empty prefix matched every unit); short
  `own_code_prefixes` are warned about; numeric/null field values are read safely [M6, L9];
  `schema_version` other than `1.0` is warned about [L8] — `uManifestLoader.pas`, `uUnitClassifier.pas`
- `own_code_units` now beats `units_prefix`; own-code matching also tries the scope-stripped
  name; more scope prefixes (`Web.`, `Soap.`, `Bde.`, `IBX.`, `FireDAC.`, `Posix.`) [M7, L10] —
  `uUnitClassifier.pas`, `uTypes.pas`
- `.dpr` parsing: whitespace normalised before `in` detection, commas inside quoted paths
  handled, `<MainSource>` and `.dpk` `contains` supported, warnings for `{$IF...}` and `{$I}` in
  the source; unterminated `(*` fixed [M19, L18] — `uProjectParser.pas`
- Library discovery: licence heuristics ordered most-specific first and never guessed (Boost was
  reported as MIT; unversioned GPL as GPL-3.0) [L2]; vendor parsing case-insensitive and `©Acme`
  no longer becomes `cme` [L1]; `{$LIBVERSION}`/`{$DESCRIPTION}` version detection replaces the
  dead `{$ver` search [M18]; drive-root parent paths fixed [L3]; leaks and broad `except` blocks
  narrowed [L4] — `uLibraryDiscovery.pas`
- MRU settings stored as UTF-8 so non-ANSI project paths survive [M20] — `uSettings.pas`
- Library editor: Space toggles Include, an included row must have a name, and Generate asks
  before discarding unsaved edits [L15]; instruction text names the real buttons [L14]; save
  messages are no longer cleared by the regenerate [L13] — `uLibraryEditor.pas`, `uMainForm.pas`

**Build**
- `USE_SYNEDIT` removed from the committed `.dproj` for the second time; `DCC_Define` now takes
  `$(DELPHISBOM_DEFINES)` from the environment, and `.githooks/pre-commit` rejects a `.dproj` that
  defines `USE_SYNEDIT` directly [H7]. `DCC_DcuOutput` trailing space and the `WinARM64EC` entry
  removed [L19] — `Source/DelphiSBOM.dproj`, `.githooks/pre-commit`
- **Why:** removing the define a second time would not hold — the IDE writes Project Options into
  the shared `.dproj`, so the local setting has to live outside it.

**Not changed:** cancellation and closing during a run [M21] stay Phase 2; log lines still use a
blocking `Synchronize` [L17]; concurrent MRU writes from two instances [L16].

## 2026-10-06 — Repository moved to GitHub [Changed]

The repository now lives at https://github.com/ijbranch/DelphiSBOM (previously Codeberg).
Updated the references in `CLAUDE.md`, `Docs/Help.md`, `PROGRESS.md` and the
supplier URL in `Source/components.json`. The superseded `Delphi_SBOM_PLAN.md`
is left as historical record.

## 2026-03-27 — DX.Comply Evidence Bridge Fixes [Fixed]

First end-to-end test against real DX.Comply output (a large internal project,
729 library components). Three fixes applied:

1. `uEvidenceMerger.pas`: Strip `.pas` extension from component names in
   addition to `.dcu`. DX.Comply emits source-resolved units with `.pas`
   suffix — these would fail to match classified units.
2. `uSBOMEngine.pas`: Added evidence match summary logging after merge.
   Reports how many evidence entries matched classified units vs unmatched
   transitive dependencies (expected low match rate — .dpr uses clause vs
   MAP file transitive closure).
3. `uSettings.pas` + `uMainForm.pas`: Persist DX.Comply file path in MRU
   settings so users don't need to re-browse each session.

**Files:** `uEvidenceMerger.pas`, `uSBOMEngine.pas`, `uSettings.pas`, `uMainForm.pas`

## 2026-03-27 - Build Config: Map File and EXE Output to Project Subdirectory

**Changes Made:** Added `DCC_ExeOutput=.\$(Platform)\$(Config)` to DelphiSBOM.dproj (already had `DCC_MapFile=3`).

**Files Modified:** `Source/DelphiSBOM.dproj`

## 2026-03-27 - Own-Code Prefix Matching

**Problem:** Shared internal libraries (e.g. a company library with `gll*` units)
had to have each unit listed individually in `own_code_units`. No way to
classify an entire prefix as own code.

**Changes Made:**
1. `uTypes.pas` — added `OwnCodePrefixes: TArray<string>` to `TManifest`
2. `uManifestLoader.pas` — loads `own_code_prefixes` array from components.json
3. `uUnitClassifier.pas` — `IsOwnCode` now checks prefix matches after exact
   matches (case-insensitive)

**Usage:** Add to components.json:
```json
"own_code_prefixes": ["gll"]
```
All `gll*` units classify as own code automatically across all projects.

**Result:** Clean compile on Win64 Debug.

**Files Modified:** uTypes.pas, uManifestLoader.pas, uUnitClassifier.pas

## 2026-03-27 - DX.Comply Evidence Bridge

**Problem:** DX.Comply (by Olaf Monien) generates SBOMs from MAP file analysis
with SHA-256 hashes per unit but sparse metadata. DelphiSBOM generates SBOMs
with rich metadata (vendor, licence, PURL) but no binary evidence. Neither
tool alone produces a complete SBOM.

**Changes Made:**
1. New `uEvidenceMerger.pas` — parses DX.Comply `bom.json` CycloneDX output,
   extracts per-unit SHA-256 hashes and origin classifications, strips `.dcu`
   extension for unit name matching
2. `uTypes.pas` — added `TUnitEvidence` record (UnitName, Algorithm, HashValue,
   Origin), `DXComplyFile` field on `TSBOMOptions`, `Evidence` field on
   `TSBOMResult`
3. `uSBOMEngine.pas` — calls `TEvidenceMerger.LoadEvidence` between
   classification and building if DXComplyFile is provided
4. `uSBOMBuilder.pas` — `Build` and `BuildAndSave` accept `AEvidence` parameter;
   nested `BuildEvidenceSubComponents` function emits CycloneDX sub-components
   with hashes under RTL and third-party component entries
5. `uMainForm.pas` — added "DX.Comply SBOM:" input row with Browse button,
   wired into `TSBOMOptions.DXComplyFile`
6. `DelphiSBOM.dpr` — added `uEvidenceMerger` to uses clause

**Result:** When a DX.Comply `bom.json` is provided, the generated SBOM
contains both DelphiSBOM's rich metadata AND DX.Comply's per-unit SHA-256
hashes as nested sub-components. When no DX.Comply file is provided,
output is unchanged. Clean compile on Win64 Debug. Cannot test end-to-end
until DX.Comply's Delphi 13 bug is resolved (their issue #19).

**Files Modified:** uEvidenceMerger.pas (new), uTypes.pas, uSBOMEngine.pas,
uSBOMBuilder.pas, uMainForm.pas, DelphiSBOM.dpr

## 2026-03-27 - UI Polish: Button Layout, Tooltips

**Problem:** Discovery panel buttons were clipped when panel was narrow.
No tooltips on any controls — new users had no guidance on what each
field or button does.

**Changes Made:**
1. Replaced discovery button TPanel with TGridPanel — three equal-width
   columns (33.33% each) that resize with the panel
2. Added tooltips (`Hint` property) to all 14 interactive controls:
   project combo, all Browse buttons, manifest/output/Delphi path fields,
   version override, Generate/Validate/View SBOM buttons, and all three
   discovery panel buttons
3. `ShowHint := True` set on main form in `FormCreate`

**Result:** Buttons always fit regardless of panel width. Hover tooltips
provide contextual guidance on every control.

**Files Modified:** uMainForm.pas

## 2026-03-27 - Library Editor Modal Dialog

**Problem:** Users could not edit auto-detected library metadata (Name, Version,
Vendor, Licence, Prefix) before saving to components.json. The discovery panel
showed read-only text that had to be accepted as-is.

**Changes Made:**
1. New `uLibraryEditor.pas` — modal TStringGrid editor with columns: Include
   (toggle), Name, Version, Vendor, Licence, Prefix (editable), Units count
   and Directory (read-only). Units detail panel at the bottom shows the full
   unit list for the selected row.
2. `uMainForm.pas` — added "Edit Libraries..." button in the discovery button
   panel, wired to `TLibraryEditorForm.Execute`. On OK, `FDiscoveredLibraries`
   is updated and the discovery memo refreshed.
3. `DelphiSBOM.dpr` — added `uLibraryEditor` to uses clause.

**Result:** Users can now review and correct auto-detected metadata in a
structured grid before saving. Click Include column to toggle libraries
on/off. Clean compile on Win64 Debug.

**Files Modified:** uLibraryEditor.pas (new), uMainForm.pas, DelphiSBOM.dpr

## 2026-03-27 - CycloneDX 1.5 Compliance Verification

**Problem:** Needed to verify SBOM output remained standards-compliant after
the audit changes (supplier.url, license.url additions).

**Verification:** Full element-by-element comparison of uSBOMBuilder.pas output
against the CycloneDX 1.5 JSON schema. All structural elements pass.

**Data fix:** Indy licence in `components.sample.json` changed from
`"Modified-BSD"` (not a valid SPDX identifier) to `"BSD-3-Clause"`.

**Result:** SBOM output is fully CycloneDX 1.5 compliant.

**Files Modified:** Samples/components.sample.json

## 2026-03-27 - Second Audit Pass: 5 Additional Fixes

**Problem:** Follow-up audit of post-fix codebase found 3 medium and 2 low issues.

**Changes Made:**
1. **uSBOMBuilder.pas** — `supplier.url` array now emitted in metadata when
   `supplier.url` is present in components.json (CycloneDX data was being dropped)
2. **uSBOMBuilder.pas** — `licence_url` now emitted as `license.url` field in
   each component's licence object (CycloneDX data was being dropped)
3. **uMainForm.pas** — `AutoPopulateDefaults` now checks directory exists before
   attempting to create default manifest; wrapped in try/except for robustness
4. **uProjectParser.pas** — Removed dead compiler directive stripping loop from
   `SplitUnitNames` (now handled by `StripComments` upstream)
5. **uMainForm.pas** — Added outer loop `Break` in `DisplayDiscoveredLibraries`
   and `GetUnresolvedUnits` for early exit once a unit is found

**Result:** Clean compile on Win64 Debug. CycloneDX output now includes all
user-provided licence and supplier URLs.

**Files Modified:** uSBOMBuilder.pas, uMainForm.pas, uProjectParser.pas

## 2026-03-27 - Code Audit: 18 Issues Identified and Fixed

**Problem:** Comprehensive code audit of all 10 source units revealed 2 critical,
4 high, 5 medium, and 7 low severity issues. 6 additional reports were verified
as false positives and dismissed.

**Changes Made:**

1. **uMainForm.pas** — Added `FormCloseQuery` handler to prevent form closure
   while background thread is processing (critical: use-after-free AV).
   Wired via `OnCloseQuery := FormCloseQuery` in `FormCreate`.

2. **uProjectParser.pas** — Replaced blind `FindNodeText` DFS with new
   `FindBasePropertyValue` that searches unconditioned `<PropertyGroup>` elements
   first (Base config), falling back to conditioned groups. Prevents reading
   version info from the wrong build configuration.

3. **uProjectParser.pas** — Added `StripComments` helper function that removes
   `//`, `{...}`, and `(*...*)` comments while preserving string literals.
   `ExtractUsesBlock` now: strips comments before searching, checks word
   boundaries for the `uses` keyword, and skips semicolons inside string
   literals when finding the uses clause terminator.

4. **uManifestLoader.pas** — `SaveDiscoveredLibraries` now checks for existing
   components by name before adding, preventing duplicates on repeated
   Save+Regenerate operations.

5. **uSBOMBuilder.pas** — `BuildAndSave` validates output directory exists before
   `TFile.WriteAllText`, with descriptive error messages on failure.

6. **uSBOMEngine.pas** — ManifestPath resolution extracted to single computation
   at the top of `Execute`, removing duplicated logic at lines 89 and 170.

7. **uSettings.pas** — `Save` now enumerates all INI sections and erases
   orphaned `MRU:*` sections before writing current entries. Added
   `System.Classes` to implementation uses for `TStringList`.

8. **All source files** (11 files) — Removed internal company name from copyright
   headers. Internal project names redacted from `PROGRESS.md`. Internal
   references cleaned from plan documents and `Docs/UsersGuide.md`.

9. **Docs/Help.md, Docs/UsersGuide.md** — Version footers synchronised.

10. **Samples/components.sample.json** — Indy entry moved from `units_prefix`
    to `units_exact` (prefix "Id" is 2 chars, below MinPrefixLength=3).

11. **.gitignore** — Corrected comment: `.eof` files are EurekaLog config, not IDE files.

**Result:** Clean compile on Win64 Debug. All code fixes verified by build.
One remaining issue (#6 — .dproj version number inconsistency across configs)
requires manual synchronisation in the Delphi IDE.

**Files Modified:** uMainForm.pas, uProjectParser.pas, uSBOMBuilder.pas,
uSBOMEngine.pas, uManifestLoader.pas, uSettings.pas, uTypes.pas,
uUnitClassifier.pas, uRTLScanner.pas, uLibraryDiscovery.pas, DelphiSBOM.dpr
(copyright only), PROGRESS.md, Help.md, UsersGuide.md,
components.sample.json, .gitignore, DelphiSBOM_Refined_Plan.md,
Delphi_SBOM_PLAN.md

## 2026-03-26 - Dormant Manifest Entry Logging

**Problem:** Users had no visibility into `components.json` entries that were
no longer referenced by any project unit (e.g. after removing a library).

**Changes Made:**
1. `uSBOMEngine.pas` — Engine now logs an `[INFO]` message for each
   `components.json` entry not referenced by any project unit
2. User's Guide expanded "Subsequent Runs" section: stateless regeneration
   model for adding, removing, and updating dependencies
3. User's Guide added "Keeping the SBOM Current" note reinforcing safe,
   idempotent regeneration

**Result:** Dormant entries visible in log without needing to remove them.

**Files Modified:** uSBOMEngine.pas, UsersGuide.md, Help.md, SCHEMA.md

## 2026-03-26 - Project MRU Feature

**Problem:** Users had to re-enter project paths each time they ran DelphiSBOM.

**Changes Made:**
1. New `uSettings.pas` unit with `TMRUManager` class (INI persistence)
2. `FEdtProject` changed from `TEdit` to `TComboBox` (csDropDown)
3. Per-project settings (manifest, output dir, version) restored on selection
4. Settings persisted to `%APPDATA%\DelphiSBOM\DelphiSBOM.ini` (max 10 entries)

**Result:** Recent projects available from dropdown, settings auto-restored.

**Files Modified:** uSettings.pas (new), uMainForm.pas, uMainForm.dfm,
DelphiSBOM.dpr, DelphiSBOM.dproj

## 2026-03-26 - Code Audit (Session 3)

**Problem:** First code quality review after MVP completion.

**Changes Made:**
1. PURL name and version segments now URL-encoded per RFC 3986
2. Dead `FFoundDirs` field removed from `uLibraryDiscovery`
3. `IsValidUnitName` rejects malformed scoped names (leading/trailing dots,
   consecutive dots)
4. Malformed `components.json` array entries skipped gracefully instead of
   raising cast errors
5. Unresolved IDE environment variable paths logged as warnings instead of
   silently skipped
6. EurekaLog `.eof` config files added to `.gitignore`

**Result:** Six fixes applied. No memory leaks, thread safety issues, or
CycloneDX compliance problems found.

**Files Modified:** uSBOMBuilder.pas, uLibraryDiscovery.pas,
uProjectParser.pas, uManifestLoader.pas, .gitignore

## 2026-03-26 - MVP Complete

**Problem:** Delphi developers had no Delphi-native tool for generating
CycloneDX SBOMs to meet EU CRA and other regulatory requirements.

**Changes Made:**
1. Full VCL application: project parser, RTL scanner, unit classifier,
   SBOM builder, manifest loader, library discovery engine
2. CycloneDX 1.5 JSON output with PURL, licence, and supplier metadata
3. Automatic library discovery with vendor/licence extraction from source
4. Background threading for UI responsiveness
5. Optional SynEdit integration for syntax-highlighted JSON viewing
6. UUID braces stripped from SBOM serialNumber
7. Project version fallback to VerInfo_Keys when individual elements absent
8. Own-code detection from `.dpr` `in` file references and sibling directories
9. Smart library naming from `.dpk` package files
10. Nested library directory merging
11. Scoped unit names matched against manifest exact/prefix entries
12. Repository documentation: README, CLAUDE.md, SCHEMA.md, CYCLONEDX-NOTES.md

**Result:** Working application generating valid CycloneDX 1.5 SBOMs from
Delphi projects. Tested against three projects.

**Files Modified:** All source files (initial implementation)
