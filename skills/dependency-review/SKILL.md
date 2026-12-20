# Dependency Review Skill

## Purpose
Review supplied SBOM, package manifests, and lockfiles.

## Inputs
- SBOM or dependency lockfile.
- Project and asset identifiers.
- Optional advisory dataset supplied by an approved integration.

## Allowed behavior
- Normalize package names and versions.
- Identify outdated or suspicious dependency declarations.
- Explain supplied advisory matches and remediation paths.
- Flag provenance and integrity questions.

## Prohibited behavior
- No installing packages from untrusted registries.
- No arbitrary network lookups or package execution.
- No declaring exploitability from version matching alone.

## Output
Package, version, source evidence, advisory reference, confidence, and remediation recommendation.
