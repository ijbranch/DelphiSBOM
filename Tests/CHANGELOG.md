# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

> The change record of the `DelphiSBOMTests` test suite (`Tests`).  Product changes, including those that change a product unit
> together with its tests, stay in the repository's `CHANGELOG.md`.

## [Unreleased]

### Changed

- (2026-12-26) **Range and overflow checks are on in Release, as they were in Debug** — `DelphiSBOMTests.dproj`.  `DCC_RangeChecking` and `DCC_IntegerOverflowCheck`, per the estate rule of 2026-12-10 that this suite had missed.  **Why:** a read past the end of an array now fails the test; without the check it returns whatever is in memory and the test can still pass.
- (2026-11-03) **PowerShell scripts declare their edition** — `GuiChecks.ps1`.  Each states #Requires -PSEdition Core
  (global `standards\powershell-editions.md`).

- (2026-11-01) **Converted to DUnitX #533's attribute names** — `TestCommandLine.pas`, `TestLibraryDiscovery.pas`, `TestOnlineCheck.pas`, `TestProjectParser.pas`, `TestSBOMValidator.pas`, `TestTypes.pas`.  124 `[TestCase(...)]` became `[NamedTestCase(...)]` (every test keeps its name).  No `[AutoNameTestCase]` to rename.  Test count unchanged: 268 before and after (0 ignored), every test name and result identical.  **Why:** our DUnitX fork took upstream #533, under which an unconverted `[TestCase('Name', 'values')]` compiles with a different meaning.
