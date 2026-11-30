# Release checklist

Use this when a maintainer explicitly authorizes a candidate tag.

- [ ] `git status` is clean and the tag points at the tested commit.
- [ ] `make check` passes.
- [ ] `make trust` passes.
- [ ] `go test ./internal/scenarios ./internal/benchmark` passes.
- [ ] `docs/findings/catalog.yaml` statuses match detectors. Planned rules are not in the README as detections.
- [ ] README install instructions match the artifact that will be published.
- [ ] Checksums are generated from the built archives.
- [ ] No `UNVEILR_API_TOKEN` or cloud credential is in the tree.
- [ ] License remains AGPL-3.0-only unless the maintainer decided otherwise.
- [ ] Known limitations still say the proxy is not an OS sandbox.
- [ ] Independent usability is either done or the tag is a release candidate, not v1.0.0.
- [ ] GitHub Release is created only after that authorization. The workflow in `.github/workflows/release-candidate.yml` does not create a release by itself.
