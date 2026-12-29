#!/bin/bash
set -euo pipefail

src=$(cd -- "$(dirname -- "$0")" && pwd -P)
tmp=$(mktemp -d /private/tmp/bimeron-helper.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
printf 'synthetic host data\n' > host.fixture
clang -Wall -Wextra -Werror "$src/fixture.c" -framework Security \
    -framework CoreFoundation -lbsm -o gate
clang -Wall -Wextra -Werror -DFIXTURE_HELPER=82 "$src/fixture.c" -o approved
clang -Wall -Wextra -Werror -DFIXTURE_HELPER=88 "$src/fixture.c" -o alternate
cp approved slot
hash=$(codesign -dv --verbose=4 approved 2>&1 | sed -n 's/^CDHash=//p')
[[ $hash =~ ^[0-9a-f]{40}$ ]]
requirement="cdhash H\"$hash\""

gate() {
    rm -f -- "$tmp/peer.sock"
    ./gate "$1" "$2" "SOCKET=$tmp/peer.sock" "FILE=$tmp/host.fixture" \
        "$tmp/peer.sock" "$tmp/slot"
}

reject() {
    if gate "$1" "$2" > rejection.log 2>&1; then
        echo 'Unexpected launch acceptance' >&2
        exit 1
    fi
    cat rejection.log
    if grep -q 'Dynamic identity accepted' rejection.log; then
        echo 'Bootstrap boundary was opened' >&2
        exit 1
    fi
}

codesign --verify -R="$requirement" slot
echo "Approved CDHash $hash"
gate "$requirement" "$src/offline.sb"

printf '(invalid sandbox profile)\n' > invalid.sb
echo 'Invalid isolation policy'
reject "$requirement" "$tmp/invalid.sb"
grep -q 'Launch rejected before bootstrap' rejection.log

echo 'Readable synthetic host file'
test -r host.fixture
sed '/deny file-read/d' "$src/offline.sb" > readable.sb
reject "$requirement" "$tmp/readable.sb"
grep -q 'Launch rejected before bootstrap' rejection.log

echo 'Malformed requirement'
reject 'cdhash' "$src/offline.sb"

echo 'Path replaced after static verification'
codesign --verify -R="$requirement" slot
codesign --verify alternate
alternate_hash=$(codesign -dv --verbose=4 alternate 2>&1 | sed -n 's/^CDHash=//p')
[[ $alternate_hash =~ ^[0-9a-f]{40}$ && $alternate_hash != "$hash" ]]
echo "Replacement CDHash $alternate_hash"
mv -f alternate slot
reject "$requirement" "$src/offline.sb"
grep -q 'Dynamic identity rejected' rejection.log
grep -q 'Launch rejected before bootstrap' rejection.log
