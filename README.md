# BinderOS Packages

Experimental Dev updates for BinderOS. In Software → Updates, check for updates, review the package plan and restart after installation. No automatic installation. The four unchanged Dev.24 input modules still ship with their [sources and notices](https://binderos.github.io/Packages/system-dev/sources/dev24/README.txt).

| Channel | Location | Status |
| --- | --- | --- |
| Dev | [System updates](https://binderos.github.io/Packages/system-dev/dists/binderos-system-dev/InRelease) | Temporary signing authority |
| VM probe | `dev/snapshots` | Separate test archive |
| Stable | Reserved | Disabled |

## Publication controls

All pushed files and history are public. Keep private keys and build logs off GitHub. Protect main and review changes to workflows, trust anchors and verification tools separately. Never combine these changes with a payload commit.

Each release commit adds one new immutable system package, updates its three APT metadata files and includes a separate signed approval. It binds the previous commit and archive, Dev version, payload, build, source guide, test evidence, notes and exact Pages digest. Only digests of private evidence are public. The APT signer remains independently pinned by repository variables. The second verification key has a separate fingerprint and expiry. These temporary keys are for testing only.

Push to main triggers verification. Only approved trees with ENABLE_DEV_PAGES enabled can reach the github-pages environment. The deploy job checks the current branch head before deployment. An identical run can be retried. Never amend published packages. After deployment verify anonymous HTTPS, the APT candidate and package bytes. A failed post-deployment check requires investigation before claiming availability. The previous manual tree variable is unused. There is no Stable publication path.
