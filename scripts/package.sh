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

verify_linux() {
    local binary=$1 machine=$2 header needed glibc
    header=$(readelf -hW "$binary")
    [[ $header == *'DYN (Shared object file)'* && $header == *"$machine"* ]] || die "expected shared object for $machine"
    readelf --dyn-syms -W "$binary" | awk '
        $4 == "FUNC" && $5 == "GLOBAL" && $6 == "DEFAULT" && $7 != "UND" && $8 == "cliproxy_plugin_init_v2" { found=1 }
        END { exit !found }
    ' || die 'missing ABI v2 entry point'

    needed=$(readelf -dW "$binary" | awk '$2 == "(NEEDED)" {print $NF}' | sort | paste -sd ' ')
    case "$arch:$needed" in
        *:'[libc.so.6]'|amd64:'[ld-linux-x86-64.so.2] [libc.so.6]') ;;
        *) die "unexpected shared libraries: $needed" ;;
    esac
    glibc=$(readelf -VW "$binary" | awk '$2 == "Name:" {print $3}' | sort -V | tail -1)
    [[ $glibc == GLIBC_2.* ]] || die 'missing glibc version'
    printf '%s\n' "$glibc" GLIBC_2.36 | sort -VC || die "unsupported glibc requirement: $glibc"
    echo "$machine: $needed $glibc"
}

package_linux() {
    local arch=$1 cc machine archive="$dist/$prefix-linux-$1.tar.gz"
    local binary="$stage/$prefix/$name.so"
    case $arch in
        amd64) cc=gcc; machine='Advanced Micro Devices X86-64' ;;
        arm64) cc=aarch64-linux-gnu-gcc; machine='AArch64' ;;
    esac
    CGO_ENABLED=1 GOOS=linux GOARCH=$arch CC=$cc go build -mod=readonly -trimpath -buildvcs=false \
        -buildmode=c-shared -ldflags "-X main.version=${tag#v}" -o "$binary" "./cmd/$name"
    verify_linux "$binary" "$machine"
    tar -C "$stage" -czf "$archive" "$prefix/$name.so" "$prefix/README.md" "$prefix/LICENSE"
    tar -tzf "$archive" "$prefix/$name.so" "$prefix/README.md" "$prefix/LICENSE"
}

build() {
    local tag=$1 root prefix="$name-$1" out dist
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
    tar -tzf "$dist/$prefix-source.tar.gz" "$prefix/README.md" "$prefix/LICENSE" "$prefix/.gitignore" "$prefix/go.mod" "$prefix/go.sum"

    # Compile the exact source we ship, excluding ignored or untracked files.
    tar -C "$stage" -xzf "$dist/$prefix-source.tar.gz"
    (
        cd "$stage/$prefix"
        for path in go.mod go.sum; do
            [[ -f $path && -s $path && ! -L $path ]] || die "invalid archived $path"
        done
        package_linux amd64
        package_linux arm64
    )
    (cd "$dist" && sha256sum -- *.tar.gz > SHA256SUMS && sha256sum -c SHA256SUMS)
    mv -- "$dist"/* "$out/"
}

case ${1:-}:$# in
    validate:2) validate_tag "$2" ;;
    build:3) validate_tag "$2"; build "$2" "$3" ;;
    *) die 'usage: bash scripts/package.sh validate TAG | build TAG OUT_DIR' ;;
esac
