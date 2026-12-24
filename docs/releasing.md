# Releasing

A release is a `vX.Y.Z` tag on `main`, except for [security patches](#security-patches). Pushing the tag runs
[`.github/workflows/release.yml`](../.github/workflows/release.yml), which:

1. runs the tests and the attack corpus at the tag;
2. builds archives for Linux, macOS and Windows (amd64 and arm64), writes
   `checksums.txt`, signs a build provenance attestation, and attaches them to
   the GitHub release (creating the release with generated notes if there is
   none yet);
3. builds the linux/amd64 and linux/arm64 image and pushes it to
   `ghcr.io/armanfatemi/inbound-gate` as `X.Y.Z`, `X.Y` and `latest`, with an
   SBOM and a provenance attestation. Pre-releases such as `v0.2.0-rc.1` do
   not move `latest`.

## Steps

1. In a pull request, set `Version` in
   [`internal/version/version.go`](../internal/version/version.go) to the new
   version without the `v` (`0.2.0`), and merge it. The release build refuses
   a tag that does not match, so `go install` and source builds report the
   same version as the release.
2. Tag the merge commit and push the tag:

   ```sh
   git switch main && git pull
   git tag -a v0.2.0 -m "Release 0.2.0"
   git push origin v0.2.0
   ```

3. Watch the run with `gh run watch`, then edit the release notes on GitHub
   if the generated ones need context.

Published tags cannot be moved or deleted (a repository rule protects `v*`).
To fix a bad release, publish a new patch version.

## Security patches

A patch release holds only the fixes, not what is new on `main`. Build it on a
branch from the last release tag, which stays local until the release, and tag
that branch. Keep the advisory a draft until the release is out. Then merge the
same fixes into `main` and publish the advisory.

## Rebuilding a release

To rebuild the files of an existing tag, for example after a failed run, run
the workflow by hand: `gh workflow run release -f tag=v0.1.0`. It replaces the
release's files and pushes the image again; the tag itself does not change.

## Checking locally

`make dist` runs the same archive build on a tagged checkout and writes
`dist/`.
