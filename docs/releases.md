# Release runbook

CI validates pull requests and pushes to `main` and `release/*`. It runs the Go race suite, native Go tests on Linux ARM64, macOS, and Windows, JavaScript telemetry tests, and Compose smoke tests on Linux AMD64 and ARM64. It also uploads a GoReleaser snapshot with cross-platform archives and checksums.

Versioned releases build and validate the exact commit being released. Once the Release workflow passes, GitHub Releases contain separate `tunnl` and `tunnld` archives for Linux, macOS, and Windows on AMD64 and ARM64. The server image is available for Linux AMD64 and ARM64 at `ghcr.io/hortlund/tunnl-server`. Each release includes `checksums.txt` for the archives and `release.json` with the exact source SHA and image digest.

## Data compatibility for the 1.0 candidate

This checkout migrates SQLite to schema 10 at startup for service settings and grant expiry. Save the original volume, configuration and exact image digest first. An older binary cannot read the upgraded schema. Restore the matching pre-upgrade snapshot and binary together on an isolated volume. Reconcile writes, deleted accounts and revoked credentials before routing traffic. Follow the [operations runbook](operations.md) for the rehearsal and record the results against the [remaining release checks](roadmap.md).

## Local candidate rehearsal

Run `make rc-check` from a clean checkout with Python 3.11+, Go and Docker Compose. The default candidate is `v1.0.0-rc.1`. Set `RC_TAG=v1.0.0-rc.2` for another candidate. The rehearsal stamps both binaries and the local server image, tests isolated startup, persistence, encrypted recovery and rollback, then scans the image. It contacts image registries and the scan database and uses temporary loopback ports. It creates no Git refs or releases. It covers the host platform only.

After merge run the full dry run from main with the reviewed SHA before publishing. Retain the [release checks](roadmap.md) and candidate evidence. The client defaults to stable versions. Use `tunnl update --version v1.0.0-rc.1` only after that candidate has been published and only on a client that supports updates. Read the next section first for v0.1.0.

## Upgrading from v0.1.0

Use these commands **after** the selected version is published. For a staging rehearsal, replace `v0.2.0` with the published candidate tag in both the installer URL and the version argument.

**Client.** Check `tunnl --version`. On v0.1.0, `tunnl update` can start a saved tunnel. On macOS and Linux, rerun the installer once, omitting `--server` and `--port` so it keeps the saved configuration. Set `--bin-dir` if you originally installed outside `/usr/local/bin`.

```sh
curl -fsSL https://raw.githubusercontent.com/Hortlund/tunnl/v0.2.0/scripts/install.sh |
  sh -s -- client --version v0.2.0
tunnl --version
```

On Windows, verify the client ZIP against `checksums.txt`, stop running tunnels and replace `tunnl.exe` in its existing directory. All platforms can use [`tunnl update`](client.md#update-the-cli) for later releases.

**Relay and admin.** Schedule a brief interruption. Review the [Compose requirements and rollback steps](production.md#4-update-and-roll-back) and keep an independent backup. Run the following on the Linux host, adjusting the installation directory if necessary.

```sh
curl -fsSL https://raw.githubusercontent.com/Hortlund/tunnl/v0.2.0/scripts/install.sh |
  sudo sh -s -- server --update --install-dir /opt/tunnl --version v0.2.0
```

Save the backup path printed by the updater. Sign in to the embedded admin panel, check the reserved name and DNS settings, and forward an HTTPS request with the existing client token. Repeat the command to verify the healthy relay stays up.

## Publish from GitHub Releases

1. Open **Releases → Draft a new release**. Choose a version tag and a commit on `main` or the matching release branch. Use a tag such as `v1.2.0-rc.1` with **Set as a pre-release** checked, or `v1.2.0` for stable.
2. Select **Generate release notes**, edit them as needed, and click **Publish release**. This starts the Release workflow for both stable and prerelease versions, including when you select an existing tag.
3. Wait for the workflow to finish. The release page is public as soon as you publish it. Actions adds the verified archives, checksums, and image digest after the builds and checks pass. Use the Actions flow below to keep the release in draft until its artifacts are ready or if GitHub release immutability is enabled.

## Create and test a release candidate

In GitHub, open **Actions → Release → Run workflow**, select `main`, and enter a version such as `v1.2.0-rc.1`. The workflow accepts SemVer prereleases such as `-alpha.1`, `-beta.1`, and `-rc.1`. Git tags include the leading `v`, while Docker tags and binary versions omit it. Build metadata with `+` is excluded because it cannot be carried verbatim in a Docker tag.

The default dry run leaves three unsigned Actions artifacts for 30 days. It creates no remote tag, release, signature or registry entry. Start from a reviewed checkout on `main`, record its exact commit and use Python 3.11+ and a current authenticated GitHub CLI. Run the download after the workflow succeeds, setting `RUN_ID` to the number from the Actions run URL.

```sh
tag=v1.0.0-rc.1
source_sha=$(git rev-parse HEAD)
gh workflow run release.yml --ref main -f tag="$tag" -f source_sha="$source_sha"
gh run download "${RUN_ID:?set RUN_ID}" --dir candidate \
  -n release-binaries -n release-image -n release-evidence
python3 scripts/release.py verify-dry-run "$tag" "$source_sha" candidate
```

By default the workflow uses the commit on `main` at dispatch time. Set `source_sha` to a full commit SHA to release a different commit on `main` or the matching `release/<major>.<minor>` branch. Select a commit that includes the release tooling.

Dry-run verification checks internal consistency. Confirm the repository, run, source and workflow revision independently. Repeat the rehearsal after every source change. To publish a signed prerelease from the reviewed source, run `gh workflow run release.yml --ref main -f tag="$tag" -f source_sha="$source_sha" -f dry_run=false`. This rebuilds artifacts, so verify the published candidate separately.

## Verify a signed release

Use the verifier from a trusted checkout. Supply the reviewed source SHA independently of the downloaded receipt. Download into an empty directory.

```sh
gh release download "$tag" --repo Hortlund/tunnl --dir published
python3 scripts/release.py verify-release "$tag" "$source_sha" published
```

The verifier requires a [GitHub artifact attestation](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) for `release-manifest.json`. It calls [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify) with the detached Sigstore bundle in `provenance.sigstore.json`. The signing identity must be the repository's Release workflow on a GitHub-hosted runner at `main` or the exact tag. Protect both the workflow and release tags. Dispatch may build a different commit from the workflow revision, so the signed manifest separately binds the selected source SHA, tag, digest-pinned image, twelve archives, checksums and native SBOM. The verifier compares the receipt and every file digest against that manifest. Deploy the printed image reference by digest. Older unsigned releases cannot pass this check. Run it explicitly before installation.

The same signed SLSA statement includes the individual artifact digests and the OCI index. For a single archive, verify it directly using the exact workflow identity for a manually dispatched build. For a tag-triggered build, replace `refs/heads/main` with `refs/tags/$tag`.

```sh
gh attestation verify "published/tunnl_${tag#v}_linux_amd64.tar.gz" \
  --bundle published/provenance.sigstore.json --repo Hortlund/tunnl \
  --cert-identity "https://github.com/Hortlund/tunnl/.github/workflows/release.yml@refs/heads/main" \
  --deny-self-hosted-runners
```

`native.cdx.json` contains a CycloneDX 1.6 inventory of each executable, Go standard library and linked modules. Both Linux platforms include [BuildKit attestations](https://docs.docker.com/build/metadata/attestations/) with SPDX inventories and SLSA provenance. The workflow checks the platform digests, configuration labels, layers and attached statements before signing the index. Only the signing job has OIDC and attestation write permissions. No long-lived signing key is needed.

## Fix a candidate

Merge the fix through a pull request, check out the merged commit, then publish the next candidate. Keep the prior candidate tag available for comparison. If development on `main` has moved beyond the release scope, start `release/1.2` at the candidate commit and target the fix PR there. Keep the release branch through stable publication.

```sh
release_sha=$(git rev-parse HEAD)
gh workflow run release.yml --ref main -f tag=v1.2.0-rc.2 -f source_sha="$release_sha" -f dry_run=false
```

Use the versioned candidate image in staging. Check the [production smoke test](production.md) and the installer or binary on the platforms affected by the change.

## Before publishing stable

Release CI scans both native Linux image builds from the selected source. A fixable critical finding or an unavailable scanner fails the release check. Review the full report, including lower severities. The scheduled scan runs independently against the default branch.

- Pass the [CI matrix](../.github/workflows/ci.yml) and [release dry run](#create-and-test-a-release-candidate) on the reviewed source. Publish a candidate and verify its archives, checksums and image digest.
- Repeat the upgrade with published artifacts on a disposable Linux host with TLS. Exercise both failed preflight and failed startup. Time the interruption and [restore](production.md#5-back-up-and-restore) and record results in the runbook. Recovery after an image switch is manual.
- Verify first upgrade and subsequent self-update on Linux, macOS and Windows with published binaries, including a running Windows process. Confirm credentials and profiles survive. Promote the tested source only when all checks pass.

## Publish stable

Set `promote_from` to the published candidate you tested. The workflow verifies its tag, signed manifest, image receipt and GitHub asset digests, then builds stable artifacts from that same source commit with the stable version embedded. Leave `source_sha` empty when promoting.

```sh
gh workflow run release.yml --ref main -f tag=v1.2.0 -f promote_from=v1.2.0-rc.2 -f dry_run=false
```

For a direct stable release, leave `promote_from` empty. An authorized push of an existing release tag, including an annotated tag, also runs the pipeline. Use the workflow input for promotion so the candidate commit is verified automatically.

Prereleases publish only an exact image tag. Stable releases publish the exact version, advance the `major.minor` tag only when they are newest in that series, and advance `latest` only when they are the highest stable version. A backport can therefore publish independently of a newer series. For deployments, pin an exact version or the digest in `release.json`.

## Recover from a failed run

- If validation or a build fails, fix the source and use the next unused candidate tag. An existing tag always points to the same commit.
- If publication fails on the tested commit, rerun only failed jobs while the original artifacts and signature are available. The release workflow retains them for 30 days. A rebuild may change the OCI digest or signature. If the original files are unavailable and an existing version would conflict, use the next unused version.
- Publication records the verified image digest before pushing the versioned image. A retry reuses a matching receipt and can replace an incomplete upload using the verified archive. Published releases keep their existing notes and assets, and a mismatch stops publication. Use a new version to publish different content. A retry can also repair the stable image channels using the published release metadata.
- If a published version needs a code fix, release the next candidate or stable patch. Roll back a deployment by selecting the previous exact image tag or digest.
- On the first GHCR publication, confirm that the package is linked to this repository and that its visibility matches how hosts pull it. Hosts pulling private packages need registry credentials. [GitHub package permissions](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)

For a local archive build, run `goreleaser check` and `goreleaser release --snapshot --clean` using GoReleaser 2.20.4, the version pinned in CI. [GoReleaser snapshots](https://goreleaser.com/customization/publish/snapshots/)
