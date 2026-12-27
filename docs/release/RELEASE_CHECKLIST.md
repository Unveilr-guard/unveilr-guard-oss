# Release checklist

Use this when a maintainer explicitly authorizes a candidate tag.

- [ ] `scripts/set-owner.sh "Legal Name" contact@...` was run once, and `scripts/release-check.sh VERSION` passes.
- [ ] `git status` is clean and the tag points at the tested commit.
- [ ] `make check` passes.
- [ ] `make trust` passes (it includes `make activation`).
- [ ] `make quickstart` passes, and `scripts/activation-quickstart.sh` passes against each published archive in a clean environment.
- [ ] The `release-candidate` workflow ran for this version: `make check`, `make trust`, archives, then `install.sh` and the quickstart on Linux amd64 and macOS arm64.
- [ ] Its archives and `SHA256SUMS` are the ones published.
- [ ] `go test ./internal/scenarios ./internal/benchmark` passes.
- [ ] `docs/findings/catalog.yaml` statuses match detectors. Planned rules are not in the README as detections.
- [ ] README install instructions match the artifact that will be published.
- [ ] Checksums are generated from the built archives.
- [ ] No `UNVEILR_API_TOKEN` or cloud credential is in the tree.
- [ ] License remains AGPL-3.0-only unless the maintainer decided otherwise.
- [ ] Known limitations still say the proxy is not an OS sandbox.
- [ ] Independent usability is either done or the tag is a release candidate, not v1.0.0.
- [ ] Pushing the `v` tag ran `.github/workflows/release.yml`, which opens a draft release. A maintainer reviews and publishes it.
- [ ] After publishing, `unveilr.rb` from the release was copied to `Formula/` in the `Unveilr-guard/homebrew-tap` repository, and `brew install unveilr-guard/tap/unveilr` was tried on a clean machine.
- [ ] Then the README install section names Homebrew and the archives.
