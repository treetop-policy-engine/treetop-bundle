# Bundle migration guide

## Unreleased namespace and placement validation

Source checks and archive verification now enforce the same restrictions.

- Make module roots disjoint. For example, `DNS` and `DNS0` can coexist,
  but `DNS::Zone` belongs under `DNS`. Consolidate that namespace into
  the owning module or move it to a separate root and update policies,
  schema, labels and imports.
- Check every operand of multi-range `isInRange` conditions, including the
  receiver. Add the referenced module and its exact root to `imports` where
  appropriate. For partitioned engines, keep ordinary modules independent.
  Core 0.5.0 cannot detect all cross-store references in these conditions.
- Remove conflicting `@treetop_store` annotations. The organization bundle
  manifest assigns the role. Ordinary policies can only name their own
  module, and global policies can only name `*`.

Rebuild affected archives from source and re-sign any signed bundles.

## Unreleased policy ID validation

Assign a unique nonblank `@id` to each policy. A whitespace-only value now
produces `policy.missing_id`, the same diagnostic as a missing or empty ID.
Rebuild affected archives from source and re-sign any signed bundles.

## Upgrading from Bundle 0.5.0

Pin Core 0.5.0. Do not authorize on an evaluation error. Supply required
attributes and use `has` to handle missing optional data explicitly.
Prepared engines and sessions now reject incomplete allows.

Rebuild existing format 2 sources using Bundle CLI 0.6.0 and re-sign
before upgrading REST. The verifier checks the exact generator versions.
Editing an existing archive invalidates its signature.

## Upgrading from Bundle 0.4.0

Install Bundle CLI 0.5.0 and rebuild your archives from the existing format 2
manifests. Re-sign the results before deploying REST 0.4.0. The verifier checks
Bundle 0.5.0, Core 0.4.1 and Cedar 4.15.0 exactly. Editing generator metadata
invalidates signatures. Rust applications pinning Core must select 0.4.1.

## Upgrading from Bundle 0.3.0

Rebuild every policy archive from its source manifests with Bundle CLI 0.4.0.
Re-sign the rebuilt archives and deploy them with REST 0.3.0. Validation checks
the exact generator versions of Bundle 0.4.0, Core 0.4.0, and Cedar 4.15.0.
Keep format 2 manifests and the same declared label targets. Rust consumers
with an exact Cedar pin must upgrade it to 4.15.0.

## Migrating to Bundle 0.3.0

This release uses Core 0.3.0 and Cedar 4.13.0 and format version 2. Early Treetop releases prioritize
correctness and a strict shared contract over compatibility adapters.

1. Change every bundle and module manifest to `format_version = 2`.
2. Replace rule-level `kind` and `output` with
   `"target": {"resource_type": "App::Host", "attribute": "labels"}`.
   Keep `field` and `patterns`. Unknown fields, wildcards, missing target components,
   and invalid/reserved names fail validation.
3. Use one rule per exact `(fully qualified resource type, attribute)`. Different
   types can share attribute names. Duplicate tuples are rejected, including across
   module composition. Schema and module namespace ownership checks still apply.
4. Constrain resource types in Cedar policies before trusting derived attributes.
   Only outputs owned on that type are removed before derivation; unrelated
   application-owned attributes survive. A missing derivation removes its output.
5. Rebuild and re-sign archives using Bundle CLI 0.3.0. Old manifest, archive,
   signature, and generator versions are rejected. Never edit signed archives.
6. Upgrade REST, SDKs, the CLI, workbench, and Bundle Action together. Policy versions
   now require explicit `label_set` (nullable) and unsigned `generation` metadata.

Custom Rust labelers return a validated Core `LabelTarget` from `target()` and
implement immutable `derive`. Arbitrary `applies_to` predicates and global output
ownership are removed. `LabelRule::target()` replaces `kind()` and `output()`.

## Upgrading from Bundle 0.2.0

Rebuild and re-sign every archive with Bundle CLI 0.3.0. Archive validation
requires the exact Bundle, Core, and Cedar generator versions. Cedar remains
4.13.0; manifest and signature format version 2 and label syntax are unchanged.

Rust consumers composing Core schemas must use Utoipa 6. `PermitPolicy.json`
now holds `Arc<PolicyJson>`; use `policy.json.to_value()` for JSON tree access
and `Arc::new(value.into())` in struct literals. HTTP decision JSON is unchanged.
Existing SDKs supporting the strict Core 0.2 contract need no wire migration.

## Upgrading from Bundle 0.1.0

Keep manifest and signature format version 2 and the existing declared label
target syntax. Rebuild and re-sign every archive with Bundle CLI 0.3.0 because
archive validation requires the exact generator, Core, and Cedar versions.
Policy JSON consumers must handle array-valued `attr` for nested `has` checks
from Cedar 4.13. Upgrade direct Core/Cedar dependencies together.

## Published dependencies and release order

Bundle 0.4.0 requires the published Core 0.4.0 package from crates.io. Its lockfile and
package verification use registry sources without candidate Git patches. Release
Core before Bundle, then REST and SDKs, before upgrading the remaining consumers.
