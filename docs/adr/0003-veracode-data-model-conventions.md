# ADR 0003: Veracode data-model conventions

Date: 2026-12-01
Status: Accepted

## Context
Veracode SBOM Trim is a **community tool** (not an official Veracode
product) built specifically around conventions observed in Veracode's SCA
CycloneDX exports and complementary tools (Syft), which are not all spelled
out in the CycloneDX spec itself:

- Veracode SCA marks components with properties such as `Match Type`
  (`Unmatched` for files it could not identify), `File Path`, and
  `veracode:scan_type`. These property names are Veracode-specific
  conventions observed in real exports, not CycloneDX-standard fields.
- A file's containing path can be named by Veracode's `File Path` property
  or by Syft's `syft:metadata:virtualPath` / `syft:location:N:path`
  properties; both are treated as "path properties" for stripping/scrubbing.
- `REF_KEYS` (the generic set of bom-ref-bearing keys walked when rewriting
  references) exists as a fallback for CycloneDX sections the tool does not
  rewrite explicitly (annotations, compositions, 1.5/1.6-only sections), so
  that refs to removed/redacted components don't dangle there either.
- `REDACT_KEEP_FIELDS` intentionally keeps only `type`, `scope` and
  `components` on a redacted placeholder; any other original field (name,
  version, purl, hashes, licenses) could identify the real component.
- A `_Decision.internal` flag distinguishes "not external/public third
  party" removals (`--exclude`/`--redact` hits, Veracode-unmatched files)
  from other removals (scope/direct-only filtering), used to decide the
  CycloneDX composition `aggregate` value. `_Decision.hide` additionally
  marks that the component's file name must be scrubbed out of other
  components' nested path properties (e.g. `outer.jar:inner.jar`), which
  only applies to `--exclude`/`--redact`, not plain scope filtering.
- When scrubbing nested paths, a component's own `File Path` is the most
  specific path, while a Syft `syft:location:N:path` property names the
  *outer* containing file rather than the component itself, so the two are
  looked up differently when hiding an excluded/redacted file's name.

## Decision
Treat Veracode's and Syft's property-naming conventions as first-class,
explicitly named constants (`VC_MATCH_TYPE`, `VC_UNMATCHED`, `VC_FILE_PATH`,
`VC_SCAN_TYPE`, `SYFT_VIRTUAL_PATH`, `SYFT_LOCATION_RE`) rather than ad hoc
string literals, and keep the internal/hide distinction as explicit decision
metadata rather than re-deriving it later from the removal rule string.

## Consequences
- Flags like `--public-only`/`--drop-unmatched` only work on exports that
  carry these Veracode-specific properties (Veracode SBOM REST API /
  Veracode CLI output); plain Syft/third-party CycloneDX input without them
  is explicitly rejected with a hint rather than silently doing nothing.
- If Veracode changes these property names/conventions in a future export
  format, the constants in this file are the single place to update.
