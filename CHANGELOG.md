# Changelog

## [Unreleased]

### Breaking changes

- Reject overlapping module namespaces even when another root sorts between
  them. Choose disjoint roots and update affected Cedar names and imports.
- Check the receiver and every operand of multi-range `isInRange` expressions
  for undeclared namespace references. Declare permitted imports or remove
  those references.
- Reject `@treetop_store` annotations that conflict with the module role or
  name. Remove conflicting annotations and manage placement in the bundle
  manifest. Rebuild and re-sign affected archives after these changes.
- Reject whitespace-only policy IDs during source and archive validation.
  Give each affected policy a unique nonblank `@id`, rebuild the archive
  and re-sign signed bundles. Existing nonblank IDs keep their exact spelling.

### Changed

- Read policy IDs and store annotations together during source and archive
  validation without reparsing their names.
- Reuse the policy text buffer during archive creation to avoid a full copy.
- Pin rust-pr-bench 1.5.1 for scoped report permissions and safer checkouts.

## [0.6.0] - 2026-12-16

### Security

- Require Core 0.5.0. Prepared engines and sessions return an evaluation
  error when Cedar would allow despite a policy error. Refuse access on
  errors and guard optional data explicitly in policy conditions.

### Breaking changes

- Rebuild format 2 sources with Bundle CLI 0.6.0 and re-sign the output.
  The verifier requires Bundle 0.6.0, Core 0.5.0 and Cedar 4.15.0 exactly.

## [0.5.0] - 2026-12-16

### Breaking changes

- Bundle 0.5.0 verifies archives against Core 0.4.1 and Cedar 4.15.0.
  Rebuild and re-sign archives with Bundle CLI 0.5.0 before deploying REST
  0.4.0. Format 2 source manifests and declared label targets are unchanged.

### Changed

- Refresh Serde, serde_json, SHA-2, tar, Gungraun and both lockfiles.
  Update the pinned CI toolchain, installer, benchmark workflow and cargo-deny.

## [0.4.0] - 2026-11-25

### Breaking changes

- Use Core 0.4.0 and Cedar 4.15.0. Rebuild and re-sign policy archives with
  Bundle CLI 0.4.0 before deploying REST 0.3.0. Existing format 2 source
  manifests and declared label targets remain valid.

### Security

- Update `ctutils` to 0.4.8 and `rustix` to 1.1.6 in the workspace and fuzz lockfiles.

## [0.3.0] - 2026-10-03

### Breaking changes

- Upgrade Bundle and its CLI to Core 0.3.0. Rebuild and re-sign archives with
  Bundle CLI 0.3.0: exact generator-version validation rejects older archives.
  Format version 2, Cedar 4.13.0, and declared label targets are unchanged.
- Core's public schema traits now use Utoipa 6. Rust consumers composing OpenAPI
  schemas must upgrade their Utoipa dependency. `PermitPolicy.json` now contains
  `Arc<PolicyJson>`; use `policy.json.to_value()` when a mutable JSON tree is needed.
  Authorization and serialized decision JSON remain unchanged.

## [0.2.0] - 2026-09-19

### Breaking changes

- Upgrade to Core 0.2.0 and Cedar 4.13.0. Rebuild and re-sign archives with
  Bundle CLI 0.2.0: exact generator-version validation rejects older archives.
  Consumers inspecting policy JSON must handle array-valued nested `has`
  attributes. Manifest and signature format version 2 is unchanged.

### Security

- Preserve rejection of invalid action applications during schema validation.
  Cedar 4.13 now reports these as warnings; Bundle keeps them as errors for
  standalone checks, source compilation, and archive validation, matching Core.
  Other warnings retain their existing `deny_warnings` behavior.

### Changed

- Refresh all Rust dependencies and both lockfiles, including flate2 1.1.10,
  clap 4.6.7, and toml 1.1.6. Retain Rust 1.93.1 support.
- Refresh pinned GitHub Actions and align release artifact upload/download
  actions with the current versions already used elsewhere in the project.

## [0.1.0] - 2026-09-06

### Breaking changes

- Require format version 2 in bundle/module manifests, archives, and signatures.
  Upgrade manifests and rebuild/re-sign archives; version 1 is rejected.
- Replace label `kind` and `output` fields with a validated `target` object containing
  `resource_type` and `attribute`. Unknown fields and old syntax fail clearly.
- Use Core 0.1.0 declared targets: each exact `(resource type, attribute)` has one
  owner. Remove shared-output grouping. Runtime labelers preserve rule order and
  only sanitize attributes on their declared type; unrelated inputs survive.
- Replace `LabelRule::kind()` and `output()` with `target()` and its validated
  accessors. Core deprecated policy-candidate aliases and legacy version defaults
  are removed. See [MIGRATION.md](MIGRATION.md) for the coordinated upgrade.

## [0.0.7] - 2026-09-05

### Changed

- **BREAKING**: Upgrade Core to 0.0.25. Engine preparation now returns
  `PreparedEngine`, with explicit schema-free and schema-enforcing variants.
  Use its common evaluation methods or match a variant for mode-specific Core
  operations. `PreparedEvaluationSession` captures one generation for batches.
  Rebuild and re-sign archives with the matching upgraded CLI; the existing
  exact generator-version checks also cover the new Core version.
- Validate label output configuration when parsing bundles. Rules on different
  resource kinds may continue sharing an output; one runtime labeler now owns
  that output and dispatches by kind. Label derivation is read-only, and Core
  controls replacement/removal of caller-provided values. Invalid and reserved
  outputs fail before a validated `LabelSet` can be constructed.
- Cache validated runtime labelers at parsing time so `to_labelers` remains
  infallible and does not rebuild compiled regex labelers.
- Identify installed label configurations with a SHA-256 digest of the
  canonical label JSON in `PolicyVersion.label_set`, stable across engine
  preparation and both store layouts.

## [0.0.6] - 2026-08-30

### Added

- Add opt-in namespace-partitioned engine preparation from signed bundle module
  boundaries while preserving the existing monolithic preparation method.

### Changed

- Update the exact `treetop-core` dependency and archive generator metadata to
  0.0.23.

## [0.0.5] - 2026-08-18

### Changed

- Update `treetop-core` to 0.0.22 and refresh all direct and transitive
  dependencies to their latest stable releases.

## [0.0.4] - 2026-08-16

### Added

- Accept password-encrypted PKCS#8 Ed25519 signing keys, with passwords read
  from a file, `TREETOP_BUNDLE_SIGNING_KEY_PASSWORD`, or a hidden terminal
  prompt.
- Publish native CLI archives for Linux musl on x86-64 and ARM64, macOS on
  ARM64, and Windows on x86-64, with per-platform smoke tests and a shared
  checksum manifest.

### Security

- Reject weak Ed25519 public keys and verify signatures with strict point
  validation.
- Bound archive, private-key, and password reads; zeroize private-key and
  password buffers; and enforce document-wide label and regex-program resource
  budgets.

### Changed

- Make `treetop-bundle build` and `treetop-bundle sign` refuse to overwrite an
  existing output path by using atomic create-new semantics.
- Enable encrypted-key support by default while allowing library-only users to
  omit its AES, PBKDF2, and scrypt dependencies with
  `default-features = false`.

### Performance

- Compile large label rules as bounded `RegexSet`s while retaining a bounded
  individual-regex fast path for small rules.
- Stream tar data through gzip during archive encoding and decoding, avoid
  artifact clones, and remove the redundant post-signing decompression pass.
- Replace quadratic namespace-overlap checks with sorted adjacent checks and
  reuse parsed policies for aggregate validation.

### Development

- Expand deterministic Gungraun coverage for label compilation and matching,
  archive validation and re-signing, and encrypted and unencrypted key loading,
  with one independently gated scenario per benchmark target.

## [0.0.3] - 2026-08-15

- Reuse regex programs compiled during strict label validation when constructing runtime labelers, and avoid
  recompiling validated module labels during bundle composition.
- Add small, independently fanned-out Gungraun benchmarks for strict label parsing and runtime labeler construction.

## [0.0.2] - 2026-08-15

- Update the exact `treetop-core` compatibility dependency to 0.0.21.

## [0.0.1] - 2026-08-15

- Add deterministic Treetop policy bundle compilation and strict validation.
- Add detached Ed25519 signatures and rotating public-key trust stores.
- Add the `treetop-bundle` validation, build, and signing CLI.
