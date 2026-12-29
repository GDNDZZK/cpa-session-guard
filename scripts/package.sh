#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
name=cpa-session-guard

die() { echo "error: $*" >&2; exit 1; }

validate_tag() {
    local n='(0|[1-9][0-9]*)' id='[a-zA-Z0-9-]+'
    local version="^v$n\\.$n\\.$n(-$id(\\.$id)*)?$"
    [[ ${#1} -le 100 && $1 =~ $version ]] || die 'invalid version tag'
    [[ ! .${1#*-}. =~ \.0[0-9]+\. ]] || die 'leading zero in numeric prerelease identifier'
}

# Prefer the conventional command over a root main. Ignore unrelated tools.
command_for() {
    local mains dir target=''
    mains=$(GOOS=linux GOARCH=$1 CGO_ENABLED=0 go list -mod=readonly \
        -f '{{if eq .Name "main"}}{{.Dir}}{{end}}' ./...) || return 1
    while IFS= read -r dir; do
        case $dir in
            "$root/cmd/$name") target="./cmd/$name"; break ;;
            "$root") target=. ;;
        esac
    done <<< "$mains"
    printf '%s' "$target"
}

package_linux() {
    local arch=$1 target=$2 machine header archive="$dist/$prefix-linux-$1.tar.gz"
    local binary="$stage/$prefix/$name"
    GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o "$binary" "$target"
    [[ -x $binary ]] || die "missing executable for $arch"
    header=$(readelf -h "$binary")
    case $arch in
        amd64) machine='Advanced Micro Devices X86-64' ;;
        arm64) machine='AArch64' ;;
    esac
    [[ $header == *"$machine"* ]] || die "wrong executable architecture for $arch"
    tar -C "$stage" -czf "$archive" "$prefix/$name" "$prefix/README.md" "$prefix/LICENSE"
    tar -tzf "$archive" "$prefix/$name" "$prefix/README.md" "$prefix/LICENSE"
}

build() {
    local root prefix="$name-$1" out dist amd64 arm64
    root=$(git rev-parse --show-toplevel)
    out=$(realpath -m -- "$2")
    [[ $out != "$root" && $out != "$root/"* ]] || die 'output must be outside the checkout'
    mkdir -p -- "$out"
    shopt -s dotglob nullglob
    local entries=("$out"/*)
    (( ${#entries[@]} == 0 )) || die 'output directory must be empty'
    stage=$(mktemp -d -- "$out/.stage.XXXXXXXX")
    trap 'rm -rf -- "$stage"' EXIT
    dist=$stage/dist
    mkdir "$dist"
    git archive --format=tar --prefix="$prefix/" HEAD | gzip -n > "$dist/$prefix-source.tar.gz"
    tar -tzf "$dist/$prefix-source.tar.gz" "$prefix/README.md" "$prefix/LICENSE" "$prefix/.gitignore"

    if [[ -e go.mod || -L go.mod ]]; then
        [[ -f go.mod && ! -L go.mod ]] || die 'invalid root go.mod'
        amd64=$(command_for amd64)
        arm64=$(command_for arm64)
        [[ $amd64 == "$arm64" ]] || die 'Linux amd64 and arm64 must support the same command'
        if [[ -n $amd64 ]]; then
            mkdir "$stage/$prefix"
            cp README.md LICENSE "$stage/$prefix/"
            package_linux amd64 "$amd64"
            package_linux arm64 "$arm64"
        else
            echo 'No supported Go main; source only'
        fi
    else
        echo 'No root go.mod; source only'
    fi
    (cd "$dist" && sha256sum -- *.tar.gz > SHA256SUMS && sha256sum -c SHA256SUMS)
    mv -- "$dist"/* "$out/"
}

case ${1:-}:$# in
    validate:2) validate_tag "$2" ;;
    build:3) validate_tag "$2"; build "$2" "$3" ;;
    *) die 'usage: bash scripts/package.sh validate TAG | build TAG OUT_DIR' ;;
esac
