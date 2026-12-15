# PROVENANCE-1 v1 · Portable evidence package

A portable package is a single UTF-8 JSON archive with `kind` equal to `portable_evidence` and `schema_version` 1. Each member contains its source kind, original UTF-8 JSON, byte length, SHA-256 and redaction state. The package stores member names as identifiers. A reader never interprets them as filesystem paths.

## Trust and access

Keep the SHA-256 of the exact encoded archive in an independently trusted receipt. The archive reader takes that digest and verifies it before interpreting members. Each member checksum then binds its original bytes to its metadata. Producer identity and permission to disclose evidence come from the caller's trusted receipt and access policy.

A `private` archive requires explicit private-evidence access when opened. A `shareable` archive contains only Q22 `redacted_campaign_report` members with the `redacted` state. Private packages can also contain source-as-saved members. That state preserves existing unknowns or omissions in the original artifact. Storage, transport permissions and user authorization are caller responsibilities. [Q22 redaction contract](evidence-redaction.md)

## Validation

The reader checks the archive digest, kind, version, audience and size, then checks all names, member types and content digests before returning the package. Names are flat ASCII identifiers and unique without regard to case. A package has one to 64 members and its encoded size is at most 32 MiB. Each member is validated through its Framework saved-evidence reader. Import and viewing operate on the saved bytes in memory.

The package is a separate artifact. Original ARTIFACT-1, PROPERTY-1, VIEW-1 and PROFILE-1 meanings carry through without migration. Consumers can retain the original bytes and restore their previous readers. Durable transport and broader archive adoption follow E18 and WEB12. [VIEW-1 saved evidence](../../fixtures/saved-evidence/manifest.json)
