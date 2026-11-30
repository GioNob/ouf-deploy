#!/usr/bin/env bash
set -euo pipefail

if [[ ! ${ARCHIVE_RUN:-} =~ ^[1-9][0-9]*$ ||
      ! ${ARCHIVE_ARTIFACT:-} =~ ^[1-9][0-9]*$ ||
      ! ${ARCHIVE_COMMIT:-} =~ ^[a-f0-9]{40}$ ||
      ! ${ARCHIVE_SHA256:-} =~ ^[a-f0-9]{64}$ ]]; then
  echo '::error::D-107 requires an explicit run, artifact, commit and archive SHA-256.' >&2
  exit 1
fi
case "${ARCHIVE_REPOSITORY:-}" in
  GioNob/ouf-api-gateway|GioNob/ouf-deploy) ;;
  *) echo '::error::D-107 requires a Gateway or Deploy artifact repository.' >&2; exit 1 ;;
esac

gh api "repos/$ARCHIVE_REPOSITORY/actions/runs/$ARCHIVE_RUN" |
  jq -e --arg repo "$ARCHIVE_REPOSITORY" --arg commit "$ARCHIVE_COMMIT" '
    .conclusion == "success" and .head_repository.full_name == $repo and .head_sha == $commit' >/dev/null
gh api "repos/$ARCHIVE_REPOSITORY/actions/artifacts/$ARCHIVE_ARTIFACT" |
  jq -e --arg run "$ARCHIVE_RUN" '
    (.workflow_run.id | tostring) == $run and .expired == false' >/dev/null
gh api "repos/$ARCHIVE_REPOSITORY/actions/artifacts/$ARCHIVE_ARTIFACT/zip" > "$RUNNER_TEMP/d107-artifact.zip"
PYTHONPATH=tests:. python -B -m d107_qualification_profile \
  "$RUNNER_TEMP/d107-artifact.zip" "$RUNNER_TEMP/d107-gateway.zip" "$ARCHIVE_SHA256"
printf 'OUF_D107_GATEWAY_ARTIFACT=%s\n' "$RUNNER_TEMP/d107-gateway.zip" >> "$GITHUB_ENV"
printf 'OUF_D107_GATEWAY_ARTIFACT_SHA256=%s\n' "$ARCHIVE_SHA256" >> "$GITHUB_ENV"
