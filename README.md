# Magic-AdBlock-Rules

This repository publishes signed, data-only advertising recognition rules for
Magic AdBlock. It does not contain the app, device data, user paths, scripts,
or code from the upstream project.

The scheduled workflow checks the latest stable Erosion-CN release every eight
hours and can also be started with `workflow_dispatch`. It extracts only the
three known literal rule tables from the pinned upstream tag. Unknown source
structure, unsafe paths, excessive changes, or whitelist expansion stops the
workflow for manual review.

Published files:

- `manifest.json`: schema, version, upstream commit, SHA-256 values, minimum app version, and Ed25519 release signature.
- `rules.json`: app-relative paths, SDK folder names, and config file names.
- `whitelist.json`: separately validated default data; it never replaces user data in the app.
- `changelog.json`: structured additions, removals, and modifications.

The app verifies HTTPS responses, schema, compatibility, SHA-256 values, and
the release signature before an atomic local replacement. The bundled
Erosion-CN v1.0.8 rules remain the offline fallback.

## Maintainer secret

The repository must contain the encrypted Actions secret
`RULES_SIGNING_PRIVATE_KEY`. The corresponding public key is pinned in the
Magic AdBlock app source. Never commit the private key.
