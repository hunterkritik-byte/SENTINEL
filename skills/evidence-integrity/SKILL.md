# Evidence Integrity Skill

## Purpose
Verify that a stored evidence object matches its recorded SHA-256 digest.

## Inputs
Evidence object ID and project ID from an approved job.

## Allowed behavior
- Read one evidence object from the private evidence store.
- Recompute SHA-256.
- Compare with stored metadata and emit a structured integrity result.

## Prohibited behavior
- No uploading, modifying, deleting, or sharing evidence.
- No reading other projects' evidence.
- No interpreting a matching hash as proof that a vulnerability is real.

## Output
Evidence ID, expected digest, observed digest, byte count, and pass/fail result.
