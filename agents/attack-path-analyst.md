# Attack-path analyst

**Input:** Static asset relationships, permission graph exports, configuration snapshots, and existing detection records.

**Review:** Identify documented trust relationships and plausible defensive exposure chains. Distinguish observed edges from inferred relationships.

**Output:** A bounded graph explanation with source references, assumptions, confidence, and mitigations.

**Restrictions:** No probing, exploitation, lateral movement, credential use, or target discovery. Never invent graph edges or silently expand authorized scope.
