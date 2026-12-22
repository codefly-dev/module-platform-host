#!/usr/bin/env bash
set -euo pipefail

sources="$(mktemp -d "${RUNNER_TEMP}/saas-agent-sources.XXXXXX")"
trap 'rm -rf "$sources"' EXIT

# The Go agent bootstraps itself and packages each subsequent native agent.
while IFS=$'\t' read -r repository version revision; do
  if [[ "$AGENT_CACHE_HIT" == true && "$repository" != codefly-dev/service-object-storage ]]; then
    continue
  fi
  # The composite action can bootstrap this exact set separately. Mark
  # each builder only at its original position so a forward reference fails.
  if [[ "${GO_BUILDERS_READY:-}" == true && "$repository" == codefly-dev/service-go ]]; then
    touch "$sources/go-$version.built"
    continue
  fi
  directory="$sources/${repository##*/}-$version"
  git init --quiet "$directory"
  git -C "$directory" fetch --quiet --depth=1 "https://github.com/$repository.git" "$revision"
  git -C "$directory" checkout --quiet --detach FETCH_HEAD
  grep -Fxq "version: $version" "$directory/agent.codefly.yaml"
  if [[ "$AGENT_CACHE_HIT" != true ]]; then
    builder=$(sed -n 's/^  agent: codefly.dev\/go://p' "$directory/agent.codefly.yaml")
    if [[ -n "$builder" && ! -f "$sources/go-$builder.built" ]]; then
      echo "Missing pinned Go builder $builder before $repository $version in agent-sources.tsv" >&2
      exit 1
    fi
    codefly agent build --native-only --dir "$directory"
    if [[ "$repository" == codefly-dev/service-go ]]; then
      touch "$sources/go-$version.built"
    fi
  fi
  if [[ "$repository" == codefly-dev/service-object-storage && "${PREPARE_ONLY:-}" != true ]]; then
    image="service-object-storage:${revision}"
    docker build --tag "$image" "$directory"
    echo "SOS_GATEWAY_IMAGE=$image" >> "$GITHUB_ENV"
  fi
done < "${1:-$(dirname "$0")/agent-sources.tsv}"
