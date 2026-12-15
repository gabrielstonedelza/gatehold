# CycloneDX 1.6 JSON schemas

For checking the AI-BOM (`gatehold export aibom`) without the internet. Copied from
cyclonedx-python-lib 11.14.0 (`cyclonedx/schema/_res`), which took them from
<https://github.com/CycloneDX/specification/tree/master/schema> at commit
`349314a9d7671d7d2ca5b711a725f49a73979da6`. Licensed under the Apache License 2.0.

That copy made these changes to the published schemas:

- `$ref`s to `spdx.schema.json` and `jsf-0.82.schema.json` name the `.SNAPSHOT.` files here.
- `properties.$schema.enum` was removed, `version` is no longer required, and the meaningless pattern
  `^(.*)$` was removed.

The test checks `$schema` and `version` itself, so the export also meets the published schema there.
