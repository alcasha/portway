#!/usr/bin/env bash
set -euo pipefail

# Computes the next SemVer tag from Conventional Commits since the latest vX.Y.Z tag
# and writes release notes to dist/RELEASE_NOTES.md.
# If GITHUB_OUTPUT is set, exports `version` and `should_release`.

LAST_TAG="$(git describe --tags --abbrev=0 --match "v[0-9]*.[0-9]*.[0-9]*" 2>/dev/null || true)"

if [ -n "${LAST_TAG}" ]; then
    RANGE="${LAST_TAG}..HEAD"
    BASE_VER="${LAST_TAG#v}"
else
    RANGE="HEAD"
    BASE_VER="0.0.0"
fi

COMMIT_COUNT="$(git rev-list --count "${RANGE}")"
if [ "${COMMIT_COUNT}" -eq 0 ]; then
    echo "No new commits since ${LAST_TAG:-beginning}; skipping release."
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
        echo "should_release=false" >> "${GITHUB_OUTPUT}"
        echo "version=${LAST_TAG}" >> "${GITHUB_OUTPUT}"
    fi
    exit 0
fi

IFS='.' read -r MAJOR MINOR PATCH <<< "${BASE_VER}"

BUMP="patch"
RE_BREAKING='^[a-zA-Z]+(\([^)]+\))?!:'
RE_FEAT='^feat(\([^)]+\))?:'
while IFS= read -r line; do
    if [[ "${line}" =~ $RE_BREAKING ]] || [[ "${line}" == *"BREAKING CHANGE:"* ]]; then
        BUMP="major"
        break
    elif [[ "${line}" =~ $RE_FEAT ]] && [ "${BUMP}" != "major" ]; then
        BUMP="minor"
    fi
done < <(git log "${RANGE}" --format="%s%n%b")

case "${BUMP}" in
    major)
        MAJOR=$((MAJOR + 1))
        MINOR=0
        PATCH=0
        ;;
    minor)
        MINOR=$((MINOR + 1))
        PATCH=0
        ;;
    patch)
        PATCH=$((PATCH + 1))
        ;;
esac

NEXT_TAG="v${MAJOR}.${MINOR}.${PATCH}"
echo "Next version: ${NEXT_TAG} (bump=${BUMP}, previous=${LAST_TAG:-none})"

mkdir -p dist
{
    echo "## Portway ${NEXT_TAG}"
    echo ""
    echo "### Changes"
    git log "${RANGE}" --no-merges --pretty=format:"- %s (%h)"
    echo ""
} > dist/RELEASE_NOTES.md

if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "should_release=true" >> "${GITHUB_OUTPUT}"
    echo "version=${NEXT_TAG}" >> "${GITHUB_OUTPUT}"
fi
