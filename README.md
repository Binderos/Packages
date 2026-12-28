# BinderOS Packages

Temporary Dev.23 update for installed BinderOS Dev.20 and Dev.22 systems. In Software → Updates, check for updates and select Install next to BinderOS. Review the upgrade of binderos-system (Files 0.2.0) and installation of bubblewrap from Debian. Dev.20 also receives sudo from Debian Security. No removals are expected. Administrators can use their own password for sudo. The separate VM probe is for isolated tests only.

| Channel | Planned Pages base | Suite | Status |
| --- | --- | --- | --- |
| Dev | `https://binderos.github.io/Packages/system-dev/` | `binderos-system-dev` | Signed Dev.23 system update |
| VM probe | `https://binderos.github.io/Packages/dev/` | `binderos-dev` | Test only, temporary signing key |
| Stable | Reserved | `binderos-stable` | Disabled and excluded from Pages |

## Review boundary

Everything pushed here is public immediately, including pull requests and Git history. Before sending **any** input, obtain publication approval for its contents, licensing, signer and digest. Never send source trees, build logs, credentials, signing keys or unreviewed packages. This repository verifies signatures. Signing happens separately. The isolated probe remains data-only. The system archive admits only the pinned Dev.23 amd64 update and its signed metadata in the current index. The earlier Dev.16 and Dev.22 packages remain unchanged in the pool. No kernel packages.

Each new Dev snapshot is one immutable commit under `dev/snapshots/<version>/`. The directory name is the exact public Dev version derived from the signed Debian version. Include only the following files.

- `dists/binderos-dev/InRelease` and the matching `Release`
- `dists/binderos-dev/main/binary-amd64/Packages`
- `pool/binderos-channel-probe_<debian-version>_amd64.deb`

The one reviewed, minimal binary **public** key is `keys/dev.gpg`. Verify its full fingerprint and SHA-256 through an independent channel. Never trust a key solely because it is hosted here. Archive inputs are ignored by default to prevent accidental additions. Review and stage each approved path explicitly. Never amend or replace a snapshot. Older pool files remain available. A new numbered snapshot is required before the current signed metadata expires. Key rotation requires a separate review before changing the pinned trust policy.

## Pages controls

1. Protect `main` against force pushes and deletion. Require review of inputs, verification code and workflows. Select **Settings → Pages → Source → GitHub Actions**. Restrict the `github-pages` environment to `main` and require a reviewer.
2. Keep `ENABLE_DEV_PAGES` unset until the first approved rollout. Configure the repository variables `DEV_KEY_SHA256` (lowercase hex) and `DEV_SIGNER_FINGERPRINT` (uppercase, 40 hex characters) from the independently approved public key. No custom secret is needed.
3. The first push creating main can deploy only the empty status page. Subsequent pushes and pull requests run verification only. In a clean, full checkout, run `python3 -I -B tools/verify.py` with the same variables. An empty archive produces no package artifact. With approved inputs, verify the paths, sizes and checksums locally. Compare the output with the read-only workflow.
4. Only after approval, set the environment variable `APPROVED_DEV_TREE_SHA256` in the GitHub Actions environment to the reviewed tree digest. Set the repository variable `ENABLE_DEV_PAGES` to `true`. Dispatch the workflow manually on `main`. Review the deployment. Leave the switch enabled for Dev. Each new tree still needs its own approved digest and manual dispatch. An outdated commit or a changed digest blocks deployment.
5. Check the served InRelease, Packages and package SHA-256 values over HTTPS and test with an isolated APT client. Updating a repository does not update a computer automatically. Never turn off signature or expiration checks.

Stable requires its own independent trust root, approval environment and release decision. It has no deploy path in this workflow.
