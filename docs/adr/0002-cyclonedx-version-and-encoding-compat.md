# ADR 0002: CycloneDX multi-spec-version and encoding compatibility

Date: 2026-12-01
Status: Accepted

## Context
The tool supports CycloneDX 1.4-1.6 in both JSON and XML, and inputs from
several producers (Veracode SBOM REST API, Veracode agent CLI, Veracode
CLI/Syft, plus whatever a user's shell wrote to disk). Several details
differ across spec versions and producers and are not obvious from the code
shape alone:

- PowerShell's `>` redirection writes UTF-16 by default. Input is sniffed
  for a BOM (UTF-32, UTF-16, UTF-8-sig) and otherwise assumed UTF-8, rather
  than trusting a fixed encoding.
- When converting XML to the JSON model, the raw bytes are decoded to a
  `str` first and parsed as a string, not as bytes, because a declared
  `encoding="UTF-16"` attribute in the XML prolog would otherwise clash with
  the actual decoding already performed.
- `metadata.tools` changed shape between spec versions: CycloneDX 1.4 only
  allows the legacy array-of-tool form, while 1.5+ allows the array form or
  an object form (`{components, services}`). The two forms cannot be mixed,
  so the tool detects and preserves whichever form the input used rather
  than normalizing to one.
- CycloneDX 1.6 changed `evidence.identity` from a single object to an
  array; the XML<->JSON converters special-case `identity` at both the
  read side (wrap the single parsed object in a list) and the write side
  (emit one `<identity>` element per array entry, since 1.4/1.5 keep the
  singular form).
- JSON keys become XML element tag names when writing CycloneDX XML.
  `ElementTree` does not validate element names, so every generated tag is
  checked against the XML 1.0 `NCName` grammar before serialization, and
  any remaining C0 control character, surrogate, or U+FFFE/U+FFFF codepoint
  (all illegal in XML 1.0 text) is rejected.

## Decision
Detect format/version-specific shape at the boundaries (BOM sniffing on
read, `tools` shape detection, `identity` array handling for 1.6) instead of
normalizing everything to one internal representation, and validate
generated XML element names and text against XML 1.0 constraints before
emitting them.

## Consequences
- The JSON model used internally is intentionally "whatever the input
  shape was" for `tools`/`identity`, which keeps round-tripping faithful but
  means any future spec-version quirk needs a similar explicit branch
  rather than being handled generically.
- XML output that would be illegal (bad tag name, illegal codepoint) fails
  with a clear `ValueError` instead of producing a document that doesn't
  parse.
