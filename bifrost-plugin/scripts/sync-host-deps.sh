#!/bin/sh
# Pin every module the plugin links to the exact version linked into the Bifrost binary that
# will load it. Go refuses to load a plugin when a shared package was built from a different
# version ("plugin was built with a different version of package ..."), so this is required
# whenever BIFROST_IMAGE changes.
#
#   usage: scripts/sync-host-deps.sh <path to the Bifrost binary>
set -eu

HOST_BIN=${1:?usage: sync-host-deps.sh <bifrost binary>}
HOST_INFO=$(mktemp)
trap 'rm -f "$HOST_INFO" "$HOST_INFO.mods"' EXIT

go version -m "$HOST_BIN" > "$HOST_INFO"
HOST_GO=$(head -n 1 "$HOST_INFO" | awk '{print $2}')
LOCAL_GO=$(go env GOVERSION)
if [ "$HOST_GO" != "$LOCAL_GO" ]; then
    echo "toolchain mismatch: Bifrost was built with $HOST_GO, this toolchain is $LOCAL_GO" >&2
    exit 1
fi

CORE=$(awk '$1=="dep" && $2=="github.com/maximhq/bifrost/core" {print $3}' "$HOST_INFO")
if [ -z "$CORE" ]; then
    echo "$HOST_BIN does not embed github.com/maximhq/bifrost/core" >&2
    exit 1
fi

# D <module> <version>            module linked into the host
# R <module> <new module> <ver>   module replaced in the host build
awk '$1=="dep" {print "D", $2, $3; mod=$2} $1=="=>" {print "R", mod, $2, $3}' "$HOST_INFO" > "$HOST_INFO.mods"

go mod edit -go="${HOST_GO#go}" -require="github.com/maximhq/bifrost/core@$CORE"
while read -r kind mod a b; do
    if [ "$kind" = "R" ]; then
        go mod edit -replace="$mod=$a@$b"
    fi
done < "$HOST_INFO.mods"
GOFLAGS=-mod=mod go mod tidy

# Raise or lower every module that provides a linked package to the host's version.
pass=0
while [ $pass -lt 3 ]; do
    pass=$((pass + 1))
    changed=0
    for line in $(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}' . | sort -u); do
        mod=${line%@*}
        ver=${line#*@}
        want=$(awk -v m="$mod" '$1=="D" && $2==m {print $3}' "$HOST_INFO.mods")
        if [ -n "$want" ] && [ "$want" != "$ver" ]; then
            go mod edit -require="$mod@$want"
            changed=1
        fi
    done
    GOFLAGS=-mod=mod go mod tidy
    [ $changed -eq 0 ] && break
done

# Verify.
fail=0
for line in $(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}' . | sort -u); do
    mod=${line%@*}
    ver=${line#*@}
    want=$(awk -v m="$mod" '$1=="D" && $2==m {print $3}' "$HOST_INFO.mods")
    if [ -z "$want" ]; then
        echo "note: $mod@$ver is linked by the plugin only" >&2
    elif [ "$want" != "$ver" ]; then
        echo "MISMATCH: $mod plugin=$ver host=$want" >&2
        fail=1
    fi
done
[ $fail -eq 0 ] || exit 1
echo "plugin dependencies match the host ($HOST_GO, bifrost core $CORE)"
