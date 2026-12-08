#!/usr/bin/env bash
# Seed the private corpora bucket used by the rules pipeline's tests.
#
#   goodware/  Windows binaries from the latest official GitHub releases of
#              well-known open-source projects. Any rule that matches one of
#              these fails the pipeline.
#   testbed/   Harmless synthetic PE families from crates/testbed.
#
# Nothing downloaded here is ever executed, and nothing is committed to git.
# A manifest with the source release and SHA-256 of every file is written
# next to the corpus.
#
# usage: scripts/seed-corpora.sh <corpora-bucket> [work-dir]
#        scripts/seed-corpora.sh --no-upload [work-dir]
# needs: gh (authenticated), jq, curl, unzip, cargo, aws
set -euo pipefail

BUCKET="${1:?usage: seed-corpora.sh <corpora-bucket>|--no-upload [work-dir]}"
WORK="${2:-$(mktemp -d)}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Official release repos that publish Windows x86_64 builds.
REPOS=(
  BurntSushi/ripgrep sharkdp/fd sharkdp/bat sharkdp/hyperfine jqlang/jq
  cli/cli junegunn/fzf dandavison/delta ajeetdsouza/zoxide casey/just
  astral-sh/ruff astral-sh/uv starship/starship mikefarah/yq FiloSottile/age
  rclone/rclone restic/restic gohugoio/hugo denoland/deno helix-editor/helix
)

GOOD="$WORK/goodware"
DL="$WORK/downloads"
mkdir -p "$GOOD" "$DL" "$WORK/testbed"
MANIFEST="$GOOD/MANIFEST.tsv"
printf 'sha256\trepo\ttag\tasset\tfile\n' > "$MANIFEST"

for repo in "${REPOS[@]}"; do
  release="$(gh api "repos/$repo/releases/latest" 2>/dev/null)" || { echo "skip: $repo (no release)"; continue; }
  tag="$(jq -r .tag_name <<< "$release")"
  # First Windows x86_64 zip or exe; prefer MSVC builds when both exist.
  asset="$(jq -r '
    [.assets[] | select(.name | test("(windows|win64|win-x64|pc-windows)"; "i"))
               | select(.name | test("(x86_64|amd64|x64|win64)"; "i"))
               | select(.name | test("\\.(zip|exe)$"; "i"))
               | select(.name | test("(arm|aarch64|sha256|\\.sig)"; "i") | not)]
    | sort_by(.name | test("msvc") | not) | .[0] | "\(.name)\t\(.browser_download_url)"' <<< "$release")"
  name="${asset%%$'\t'*}"
  url="${asset#*$'\t'}"
  if [[ -z "$name" || "$name" == "null" ]]; then
    echo "skip: $repo $tag (no Windows asset)"
    continue
  fi

  slug="${repo//\//__}"
  mkdir -p "$DL/$slug"
  curl -sSfL --max-time 300 -o "$DL/$slug/$name" "$url"
  if [[ "$name" == *.zip ]]; then
    unzip -q -o "$DL/$slug/$name" -d "$DL/$slug/x"
  else
    mkdir -p "$DL/$slug/x" && cp "$DL/$slug/$name" "$DL/$slug/x/"
  fi

  count=0
  while IFS= read -r -d '' file; do
    out="${slug}__$(basename "$file")"
    cp "$file" "$GOOD/$out"
    printf '%s\t%s\t%s\t%s\t%s\n' "$(sha256sum "$file" | cut -d' ' -f1)" "$repo" "$tag" "$name" "$out" >> "$MANIFEST"
    count=$((count + 1))
  done < <(find "$DL/$slug/x" -type f \( -iname '*.exe' -o -iname '*.dll' \) -print0)
  echo "ok:   $repo $tag ($count files)"
done

echo "goodware: $(($(wc -l < "$MANIFEST") - 1)) files"

(cd "$ROOT" && cargo run -q -p oxblood-testbed -- "$WORK/testbed" --variants 3) > "$WORK/testbed/SHA256SUMS"
echo "testbed:  $(find "$WORK/testbed" -name '*.exe' | wc -l) files"

if [[ "$BUCKET" == "--no-upload" ]]; then
  echo "not uploading; corpora are in $WORK"
  exit 0
fi
aws s3 sync "$GOOD" "s3://$BUCKET/goodware/" --delete --only-show-errors
aws s3 sync "$WORK/testbed" "s3://$BUCKET/testbed/" --delete --only-show-errors
echo "uploaded to s3://$BUCKET"
