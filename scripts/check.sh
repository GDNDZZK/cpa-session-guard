#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

die() { echo "error: $*" >&2; exit 1; }

check_module() {
    local path
    for path in go.mod go.sum; do
        [[ -f $path && -s $path && ! -L $path ]] || die "invalid root $path"
        git ls-files --error-unmatch -- "$path" >/dev/null || die "untracked $path"
    done
}

check_repo() {
    local path
    check_module
    for path in README.md LICENSE .gitignore; do
        git ls-files --error-unmatch -- "$path" >/dev/null
        [[ -f $path && -s $path && ! -L $path ]] || die "invalid $path"
    done
    grep -Fxq '# CPA Session Guard' README.md || die 'wrong README title'
    grep -Fq '[WTFPL v2](LICENSE)' README.md || die 'missing relative license link'
    grep -Fq 'Version 2, December 2004' LICENSE || die 'wrong license version'
    grep -Fq '0. You just DO WHAT THE FUCK YOU WANT TO.' LICENSE || die 'missing WTFPL grant'

    for path in .env keys/local.key data/local.db snapshots/request.json operator.token operators.json plugin.so; do
        git check-ignore --no-index -q -- "$path" || die "not ignored: $path"
    done
    git ls-files -z | while IFS= read -r -d '' path; do
        case /$path/ in
            */.env*|*.pem/*|*.key/*|*.token/*|*/operators.json/*|*/secrets/*|*/keys/*|\
            */data/*|*/logs/*|*/snapshots/*|*.log/*|*.db*|*.sqlite*|*.so/*)
                die 'sensitive path is tracked' ;;
        esac
    done
    git diff --check "$(git hash-object -t tree /dev/null)" --
    for path in scripts/*.sh; do bash -n "$path"; done
    shellcheck scripts/*.sh
    echo 'Repository checks passed'
}

check_go() {
    local unformatted
    check_module
    unformatted=$(git ls-files -z -- '*.go' ':!vendor/*' ':!**/vendor/**' | xargs -0 -r gofmt -l --)
    [[ -z $unformatted ]] || die "run gofmt on: $unformatted"
    go vet -mod=readonly ./...
    go test -mod=readonly ./...
    go test -mod=readonly -race ./...
    git diff --exit-code HEAD --
    echo 'Go format, vet, test and race checks passed'
}

case ${1:-}:$# in
    repo:1) check_repo ;;
    go:1) check_go ;;
    *) die 'usage: bash scripts/check.sh repo | go' ;;
esac
