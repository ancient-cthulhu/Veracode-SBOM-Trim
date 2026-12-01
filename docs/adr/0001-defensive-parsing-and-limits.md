# ADR 0001: Defensive parsing and security limits

Date: 2026-12-01
Status: Accepted

## Context
`sbom_trim.py` parses untrusted CycloneDX JSON/XML and must not be a vector
for resource-exhaustion or injection attacks, and must degrade predictably on
platform quirks instead of crashing after partial output:

- XML input can carry a DOCTYPE with internal ENTITY declarations (XXE /
  "billion laughs"). A DOCTYPE can only legally appear in the prolog, so any
  `<!` markup there is rejected outright before `ET.fromstring` ever runs.
- Component nesting has no CycloneDX-imposed ceiling. Real-world SBOMs are
  < 5 levels deep; 64 was picked as a generous but finite limit. The
  whole-document JSON depth limit (`MAX_DEPTH = 2 * MAX_NESTING + 40`) is
  derived from that: 64 nested components produce roughly 130 JSON levels,
  and deeper input risks overflowing recursion in `deepcopy`, `jsonschema`
  and the XML writer.
- `json.loads` by default accepts `NaN`/`Infinity`, which are not valid per
  RFC 8259 and would break strict downstream consumers; a `parse_constant`
  hook rejects them. Writing out also sets `allow_nan=False` for the same
  reason (an XML `<score>NaN</score>` must not re-enter the JSON output).
- Lone UTF-16 surrogates that arrive via `\uD800`-style JSON escapes can
  raise `UnicodeEncodeError` on write; falling back to ASCII-escaped output
  (`ensure_ascii=True`) avoids crashing after validation already passed.
- Pathological (but schema-shaped) input can still exhaust the recursion
  limit of `jsonschema`/the XML path validation itself, even past the
  explicit `_check_shape` depth check; that is caught and reported as an
  input error rather than crashing with a traceback.
- On Windows, a cp1252 console or pipe with `PYTHONUTF8=0` must not crash
  `--report` output after the trimmed SBOM file has already been written;
  `sys.stdout`/`sys.stderr` are reconfigured to backslash-escape
  unencodable characters instead of raising.

## Decision
Enforce these limits and fallbacks directly in the read/validate/write path:
reject DOCTYPE/ENTITY in the XML prolog, cap component and JSON nesting
depth, reject non-standard JSON numeric constants on both read and write,
fall back to ASCII-safe JSON encoding on `UnicodeEncodeError`, catch
`RecursionError` as a normal input error, and reconfigure stdio encoding
error handling up front in `main()`.

## Consequences
- Malicious or malformed SBOMs fail fast with a clear message and exit code
  2, never with a stack trace or partial write.
- The nesting limits are heuristics tuned to observed SBOM shapes; a
  legitimate SBOM nested deeper than 64 components would be rejected and
  the limit would need revisiting.
