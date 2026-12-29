#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

die() { echo "error: $*" >&2; exit 1; }

check_module() {
    [[ -f go.mod && ! -L go.mod ]] || die 'expected a regular root go.mod'
    git ls-files --error-unmatch -- go.mod >/dev/null || die 'untracked go.mod'
}

check_repo() {
    local path has_go=false
    for path in README.md LICENSE .gitignore; do
        git ls-files --error-unmatch -- "$path" >/dev/null
        [[ -f $path && -s $path && ! -L $path ]] || die "invalid $path"
    done
    grep -Fxq '# CPA Session Guard' README.md || die 'wrong README title'
    grep -Fq '[WTFPL v2](LICENSE)' README.md || die 'missing relative license link'
    grep -Fq 'Version 2, December 2004' LICENSE || die 'wrong license version'
    grep -Fq '0. You just DO WHAT THE FUCK YOU WANT TO.' LICENSE || die 'missing WTFPL grant'

    for path in .env keys/local.key data/local.db snapshots/request.json; do
        git check-ignore --no-index -q -- "$path" || die "not ignored: $path"
    done
    if [[ -e go.mod || -L go.mod ]] || git ls-files --error-unmatch -- go.mod &>/dev/null; then
        check_module
        has_go=true
    fi
    git ls-files -z | while IFS= read -r -d '' path; do
        case /$path/ in
            */.env*|*.pem/*|*.key/*|*/secrets/*|*/keys/*|*/data/*|*/logs/*|*/snapshots/*|*.log/*|*.db*|*.sqlite*)
                die 'sensitive path is tracked' ;;
            *.go/) [[ $has_go == true ]] || die 'tracked Go source without root go.mod' ;;
        esac
    done
    git diff --check "$(git hash-object -t tree /dev/null)" --
    bash -n scripts/check.sh
    bash -n scripts/package.sh
    shellcheck scripts/check.sh scripts/package.sh
    echo "Repository checks passed; has_go=$has_go"
    if [[ -n ${GITHUB_OUTPUT:-} ]]; then
        echo "has_go=$has_go" >> "$GITHUB_OUTPUT"
    fi
}

check_go() {
    local unformatted packages
    check_module
    unformatted=$(git ls-files -z -- '*.go' ':!vendor/*' ':!**/vendor/**' | xargs -0 -r gofmt -l --)
    [[ -z $unformatted ]] || die "run gofmt on: $unformatted"
    packages=$(go list -mod=readonly ./...)
    if [[ -n $packages ]]; then
        go vet -mod=readonly ./...
        go test -mod=readonly ./...
        echo 'Go format, vet and test checks passed'
    else
        echo 'No Go packages; skipped vet and tests'
    fi
    git diff --exit-code HEAD --
    if [[ -e go.sum ]]; then
        git ls-files --error-unmatch -- go.sum >/dev/null || die 'untracked go.sum'
    fi
}

case ${1:-}:$# in
    repo:1) check_repo ;;
    go:1) check_go ;;
    *) die 'usage: bash scripts/check.sh repo | go' ;;
esac
