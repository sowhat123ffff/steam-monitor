# steam-monitor pipeline

Every 15 min CI polls the stable + beta win64 manifests. On a new build it
downloads the DLLs, re-resolves all hook signatures from scratch, and
publishes per-SHA TOMLs. Same entry schema as the legacy feed
(`[FNV-hash] / name / rva / sig`), so the client only needs a URL swap.
IPC interface data goes to `ipc/steamclient/<sha>.toml` in the upstream IPC
schema (`interface_id` / `vtable_rva` plus per-method `method_index` /
`funcHash` / `wrapper_rva` / `fencepost` / `argc`).

1. `tools/fetch_client.py` → `bins/<channel>/` (exit 2 = already published, skip)
2. `tools/resolve_patterns.py` → `pattern/<side>/<sha256>.toml` (any FAIL = nonzero exit)
3. `tools/resolve_ipc.py` → `ipc/steamclient/<sha256>.toml` (any FAIL = nonzero exit)
4. `tools/shape_gate.py check` → every pattern entry against `pattern/shapes/<side>.json` (see "Shape gate")
5. Any FAIL → nothing published, an issue is filed, re-run via `workflow_dispatch`
6. On success: `tools/shape_gate.py record` updates `pattern/shapes/`, `README.md` is re-rendered
   (knap, do not hand-edit), and both are committed with `pattern/` + `ipc/`

Blocked-run triage notes:
- Duplicate prevention: one open issue per beta SHA pair; a green publish
  closes leftover issues whose title SHAs are now published.
- `steamclient` anchor collisions: candidates can be pinned by prologue
  bytes via `PROLOGUE_PINS` in `tools/resolve_patterns.py` (worked example:
  the 1792192922 beta twins for `CUtlBufferEnsureCapacity`).
- IPC slots and constants are read from the binary, not configured: each
  vtable wrapper `lea`s its own method name, so the resolver finds a method's
  slot by name and takes funcHash and fencepost from that wrapper's first two
  `mov dword ptr [..], imm32`. A `not found by name` or `named by slots` FAIL
  means the wrapper shape changed; check the name strings before touching
  anything. Never pin a slot number: from 1792192922 the three ticket methods
  moved one slot up (106/121/122), and a pinned table read the neighbours'
  constants (GetAppOwnershipTicketData, AdvertiseGame) without failing.
- Phase-2 window misses: `p2_findcreate` scans the 64KB page holding
  `KeyValues_ReadAsBinary`, assuming the KeyValues helpers stay on one page.
  When the block shifts and the two land on opposite sides of a boundary
  (1792711043 beta: `ReadAsBinary` at 0xDA0AE0, `FindOrCreateKey` at
  0xD9DEC0), the window is empty and the picker falls back one page down.
  A `0 <name> cands` failure from a phase-2 rule is worth checking against
  page alignment before touching thresholds or anchors.
- Issue filing needs the repository's Issues feature enabled. With issues
  disabled, `gh issue list` and `gh issue create` return 410 and the triage
  step fails on its own, hiding the resolve failure it exists to report.
- `DepotLicenseGate` (downstream hook, gates per-depot license checks) is
  derived from call structure rather than a string anchor: it sits between
  `BuildDepotDependency` and `CheckAppOwnership`, calls the latter and is
  called by the former. `BuildDepotDependency` is emitted as several
  adjacent .pdata entries without chain records, so `Ctx.pdata_chunks`
  walks them by address continuity, stopping when a fragment actually ends
  (ret, or a jmp leaving the image's function set) — a fragment that merely
  ends on a `je` still continues. If this rule ever reports `0` or `>1`
  candidates, the calling relationship probably moved; do not widen it.
  Every build observed so far keeps the function's first bytes and length
  identical (`40 55 53 56 57 41 54 41 55 41 56 41 57 48 8B EC 48 83 EC 68
  45 8B F0 4C`, 288 bytes) while the RVA wanders, so a byte-signature scan
  for that exact prologue is the fallback worth trying before touching the
  call-graph rule.

## Shape gate

A resolver rule can land on the wrong function without failing: on
2026-12-17 users got `CSteamUIAppControllerRunFrame` on a chained prologue
fragment (Steam crashed at launch; eight beta SteamUI builds from 1795048523
and stable 1797451042) and `ProcessPendingLicenseUpdates` on an unrelated
function (eight steamclient builds, empty library). `tools/shape_gate.py`
checks each entry before publish:

- **entry**: the rva must start a primary .pdata record or sit in none (a
  leaf). A chained fragment is the real function minus its prologue, so its
  shape still matches; this check is what catches it. Never accepted.
- **shape**: the function's instructions, chained fragments included, with
  registers, numbers and addresses masked, compared (difflib ratio) with the
  shape recorded for the same name at the last publish. Below 0.4 fails.

Calibration (stable steamclient 1792192922..1797451042, 509 same-name pairs
between consecutive builds; SteamUI 1797291921..1797451042): real functions
score 1.00 at the median and 0.44 or more, except at 1795048523, where Steam's
build changed shape wholesale and `ProcessPendingLicenseUpdates` (0.11) and
`KeyValues_ReadAsBinary` (0.17) scored low while correct. The wrong
`ProcessPendingLicenseUpdates` picks score 0.12-0.21. So the gate cannot tell
a rewrite from a wrong pick; it stops the publish at the build where a
function changed so a person looks.

When it fails on a function Steam really rewrote: confirm the pick by hand
(anchor string, callers, disassembly against the previous build), then re-run
the workflow with `accept_shapes=<Name,...>`. Accepted names skip the shape
check (never the entry check) and their recorded shape is replaced.
`pattern/shapes/` started from stable 1797451042; a name with no recorded
shape passes and gets one.

No TOMLs are shipped or fetched — every hook derives from the DLLs alone.
`tools/migrate_patterns.py` is a seed-era analysis aid, not in the pipeline.

## Local run

```sh
python3 -m unittest discover -s tests
python3 tools/fetch_client.py --out bins/ --channels stable beta
python3 tools/resolve_patterns.py resolve \
  --dll bins/stable/steamclient64.dll --side steamclient --out-dir pattern/
python3 tools/resolve_ipc.py resolve \
  --dll bins/stable/steamclient64.dll --channel stable --out-dir ipc/
python3 tools/shape_gate.py check --dll bins/stable/steamclient64.dll \
  --toml pattern/steamclient/<sha256>.toml --baseline pattern/shapes/steamclient.json
```
