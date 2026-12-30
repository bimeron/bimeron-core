#!/bin/sh
# Technical host + packet extension, no GUI. Run on macOS.
set -eu
cd "$(dirname "$0")/.."
test "$(uname -s)" = Darwin
export MACOSX_DEPLOYMENT_TARGET=13.0
export BUNDLE_ID="${BUNDLE_ID:-com.noob-rp.bimeron}"
export TEAM_ID="${TEAM_ID:-}"
export APPLE_EXTENSION_KIND="${APPLE_EXTENSION_KIND:-system-extension}"
case "$APPLE_EXTENSION_KIND" in app-extension|system-extension) ;; *) exit 1 ;; esac
if test "${APPLE_DEV_STOP_ACK:-0}" = 1; then
    case "$APPLE_EXTENSION_KIND:${BIMERON_VERSION:-}" in
        app-extension:*-dev) ;;
        *) echo "Stop ACK requires a development app extension" >&2; exit 1 ;;
    esac
fi
if test "${BIMERON_LOCAL_PROMPT_TRANSPORT:-0}" = 1; then
    test "${APPLE_DEV_STOP_ACK:-0}" = 1
fi
case "$(uname -m)" in arm64) APPLE_HOST_ARCH=arm64 ;; x86_64) APPLE_HOST_ARCH=amd64 ;; *) echo 'Unsupported Mac architecture' >&2; exit 1 ;; esac
export APPLE_ARCH="${APPLE_ARCH:-$APPLE_HOST_ARCH}"
case "$APPLE_ARCH" in arm64) APPLE_CLANG_ARCH=arm64 ;; amd64) APPLE_CLANG_ARCH=x86_64 ;; *) echo 'Unsupported target Mac architecture' >&2; exit 1 ;; esac
APPLE_TARGET="$APPLE_CLANG_ARCH-apple-macosx$MACOSX_DEPLOYMENT_TARGET"
export GOOS=darwin GOARCH="$APPLE_ARCH" CGO_ENABLED=1
export CC="${CC:-clang} -target $APPLE_TARGET"
export APPLE_BUILD_DIR="${APPLE_BUILD_DIR:-$PWD/dist/apple-$APPLE_EXTENSION_KIND-$APPLE_ARCH}"
mkdir -p "$APPLE_BUILD_DIR/bridge"
if [ -n "${BIMERON_VERSION:-}" ]; then
    set -- -ldflags "-X bimeron/core.Version=${BIMERON_VERSION#v}"
elif tag=$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null); then
    set -- -ldflags "-X bimeron/core.Version=${tag#v}-dev"
else
    set --
fi
go build "$@" -buildmode=c-archive -o "$APPLE_BUILD_DIR/bridge/libBimeronCore.a" ./cmd/bimeron-apple
cat > "$APPLE_BUILD_DIR/bridge/module.modulemap" <<'EOF'
module CoreBridge {
    header "libBimeronCore.h"
    export *
}
EOF
python3 - <<'PY'
import os, pathlib, plistlib
root=pathlib.Path(os.environ['APPLE_BUILD_DIR'])
bundle=os.environ['BUNDLE_ID']; team=os.environ['TEAM_ID']
system=os.environ['APPLE_EXTENSION_KIND']=='system-extension'
app=root/'BimeronCore.app'/'Contents'
extension=(app/'Library'/'SystemExtensions'/(bundle+'.packet.systemextension') if system else app/'PlugIns'/'BimeronPacketTunnel.appex')/'Contents'
for directory in (app,extension): (directory/'MacOS').mkdir(parents=True,exist_ok=True)
group=team+'.'+bundle if team else ''
common={'CFBundleVersion':'1','CFBundleShortVersionString':'0.1.0','CFBundleIconFile':'Bimeron','LSMinimumSystemVersion':'13.0','RLKeychainGroup':group,'RLExtensionKind':os.environ['APPLE_EXTENSION_KIND']}
host=dict(common,CFBundleIdentifier=bundle,CFBundleExecutable='BimeronControl',CFBundleName='Bimeron Core',CFBundlePackageType='APPL',LSUIElement=True)
provider=dict(common,CFBundleIdentifier=bundle+'.packet',CFBundleExecutable='BimeronPacketTunnel',CFBundleName='Bimeron Packet Tunnel',CFBundlePackageType='XPC!',NSExtension={'NSExtensionPointIdentifier':'com.apple.networkextension.packet-tunnel','NSExtensionPrincipalClass':'BimeronPacketTunnel.PacketTunnelProvider'})
if system:
    host['NSSystemExtensionUsageDescription']='Bimeron Core provides the system VPN tunnel.'
    provider.pop('NSExtension')
    provider['CFBundlePackageType']='SYSX'
    provider['NetworkExtension']={'NEProviderClasses':{'com.apple.networkextension.packet-tunnel':'BimeronPacketTunnel.PacketTunnelProvider'},'NEMachServiceName':(team or 'UNSIGNED')+'.'+bundle+'.packet'}
for path,value in ((app/'Info.plist',host),(extension/'Info.plist',provider)):
    with path.open('wb') as f: plistlib.dump(value,f)
ent={'com.apple.developer.networking.networkextension':['packet-tunnel-provider-systemextension' if system else 'packet-tunnel-provider']}
if team:
    ent['com.apple.developer.team-identifier']=team
    ent['keychain-access-groups']=[group]
for name,sandbox in (('host',False),('provider',True)):
    value=dict(ent)
    if team: value['com.apple.application-identifier']=team+'.'+bundle+('.packet' if sandbox else '')
    if system and not sandbox: value['com.apple.developer.system-extension.install']=True
    if system and sandbox: value.pop('keychain-access-groups',None)
    if sandbox: value.update({'com.apple.security.app-sandbox':True,'com.apple.security.network.client':True,'com.apple.security.network.server':True})
    with (root/(name+'.entitlements')).open('wb') as f: plistlib.dump(value,f)
PY
APP="$APPLE_BUILD_DIR/BimeronCore.app/Contents"
if test "$APPLE_EXTENSION_KIND" = system-extension; then
    EXT_BUNDLE="$APP/Library/SystemExtensions/$BUNDLE_ID.packet.systemextension"
else
    EXT_BUNDLE="$APP/PlugIns/BimeronPacketTunnel.appex"
fi
EXT="$EXT_BUNDLE/Contents"
# Both bundles carry the Bimeron icon, built from the PNG images of
# assets/brand/bimeron.ico (see assets/brand/README.md).
ICONSET="$APPLE_BUILD_DIR/Bimeron.iconset"
rm -rf "$ICONSET"
python3 - assets/brand/bimeron.ico "$ICONSET" <<'PY'
import pathlib, struct, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
reserved, kind, count = struct.unpack_from('<HHH', data)
if reserved != 0 or kind != 1 or count == 0:
    raise SystemExit('bimeron.ico is not an icon file')
images = {}
for i in range(count):
    width, height, _, _, _, _, size, offset = struct.unpack_from('<BBBBHHII', data, 6 + 16 * i)
    width, height, image = width or 256, height or 256, data[offset:offset + size]
    if width != height or len(image) != size or not image.startswith(b'\x89PNG\r\n\x1a\n'):
        raise SystemExit('bimeron.ico images must be square PNG images')
    images[width] = image
out = pathlib.Path(sys.argv[2])
out.mkdir()
for name, size in (('16x16', 16), ('16x16@2x', 32), ('32x32', 32), ('32x32@2x', 64), ('128x128', 128), ('128x128@2x', 256), ('256x256', 256)):
    (out / ('icon_' + name + '.png')).write_bytes(images[size])
PY
mkdir -p "$APP/Resources" "$EXT/Resources"
iconutil -c icns -o "$APP/Resources/Bimeron.icns" "$ICONSET"
cp "$APP/Resources/Bimeron.icns" "$EXT/Resources/Bimeron.icns"
rm -rf "$ICONSET"
for bundle in "$APP" "$EXT"; do
    test -s "$bundle/Resources/Bimeron.icns"
    test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIconFile' "$bundle/Info.plist")" = Bimeron
done
SDK=$(xcrun --sdk macosx --show-sdk-path)
if test "$APPLE_EXTENSION_KIND" = system-extension; then
    swiftc -target "$APPLE_TARGET" -sdk "$SDK" -swift-version 5 -I "$APPLE_BUILD_DIR/bridge" -module-name BimeronPacketTunnel -parse-as-library apple/Shared/ProfileStore.swift apple/Shared/GeoDataSnapshot.swift apple/PacketTunnel/GeoDataCache.swift apple/PacketTunnel/StopAck.swift apple/PacketTunnel/PromptChannel.swift apple/PacketTunnel/ProviderNetworkEvidence.swift apple/PacketTunnel/PacketTunnelProvider.swift apple/PacketTunnel/system-main.swift "$APPLE_BUILD_DIR/bridge/libBimeronCore.a" -lresolv -framework NetworkExtension -framework Network -framework Security -framework Foundation -o "$EXT/MacOS/BimeronPacketTunnel"
else
    set --
    if test "${APPLE_DEV_STOP_ACK:-0}" = 1; then set -- -D BIMERON_DEV_APPEX; fi
    if test "${BIMERON_LOCAL_PROMPT_TRANSPORT:-0}" = 1; then set -- "$@" -D BIMERON_LOCAL_PROMPT_TRANSPORT; fi
    swiftc -target "$APPLE_TARGET" -sdk "$SDK" -swift-version 5 -I "$APPLE_BUILD_DIR/bridge" -module-name BimeronPacketTunnel "$@" -application-extension -parse-as-library apple/Shared/ProfileStore.swift apple/Shared/GeoDataSnapshot.swift apple/PacketTunnel/GeoDataCache.swift apple/PacketTunnel/StopAck.swift apple/PacketTunnel/PromptChannel.swift apple/PacketTunnel/ProviderNetworkEvidence.swift apple/PacketTunnel/PacketTunnelProvider.swift "$APPLE_BUILD_DIR/bridge/libBimeronCore.a" -lresolv -framework NetworkExtension -framework Network -framework Security -framework Foundation -Xlinker -e -Xlinker _NSExtensionMain -o "$EXT/MacOS/BimeronPacketTunnel"
fi
swiftc -target "$APPLE_TARGET" -sdk "$SDK" -swift-version 5 -I "$APPLE_BUILD_DIR/bridge" apple/Shared/ProfileStore.swift apple/Control/InlineProfile.swift apple/Control/ProfileTransaction.swift apple/Control/SystemActivation.swift apple/Control/main.swift "$APPLE_BUILD_DIR/bridge/libBimeronCore.a" -lresolv -framework NetworkExtension -framework SystemExtensions -framework Security -framework Foundation -o "$APP/MacOS/BimeronControl"
clang -target "$APPLE_TARGET" -isysroot "$SDK" -I "$APPLE_BUILD_DIR/bridge" apple/Tests/bridge.c "$APPLE_BUILD_DIR/bridge/libBimeronCore.a" -lresolv -lpthread -framework CoreFoundation -framework Security -framework Foundation -o "$APPLE_BUILD_DIR/bridge-test"
if test "$APPLE_ARCH" = "$APPLE_HOST_ARCH"; then
    "$APPLE_BUILD_DIR/bridge-test"
    swiftc -target "$APPLE_TARGET" -sdk "$SDK" -swift-version 5 apple/Control/InlineProfile.swift apple/Tests/InlineProfileTests.swift -o "$APPLE_BUILD_DIR/inline-profile-test"
    "$APPLE_BUILD_DIR/inline-profile-test"
    swiftc -target "$APPLE_TARGET" -sdk "$SDK" -swift-version 5 apple/Shared/ProfileStore.swift apple/Control/ProfileTransaction.swift apple/Tests/ProfileRemoval.swift -o "$APPLE_BUILD_DIR/profile-removal-test"
    "$APPLE_BUILD_DIR/profile-removal-test"
else
    printf '%s\n' "C ABI test linked for $APPLE_ARCH; execution requires a native $APPLE_ARCH host."
fi
if test -n "${SIGN_IDENTITY:-}"; then
    test -n "$TEAM_ID"
    test -f "${HOST_PROFILE:-}" && test -f "${EXTENSION_PROFILE:-}"
    export HOST_PROFILE EXTENSION_PROFILE
    python3 - <<'PY'
import os,plistlib,subprocess,fnmatch,datetime
team=os.environ['TEAM_ID']; bundle=os.environ['BUNDLE_ID']; system=os.environ['APPLE_EXTENSION_KIND']=='system-extension'
for name,extension in (('HOST_PROFILE',False),('EXTENSION_PROFILE',True)):
    data=subprocess.check_output(['/usr/bin/security','cms','-D','-i',os.environ[name]])
    profile=plistlib.loads(data); ent=profile.get('Entitlements',{})
    appid=team+'.'+bundle+('.packet' if extension else '')
    expected='packet-tunnel-provider-systemextension' if system else 'packet-tunnel-provider'
    actual=ent.get('com.apple.application-identifier',ent.get('application-identifier',''))
    if team not in profile.get('TeamIdentifier',[]) or actual != appid or expected not in ent.get('com.apple.developer.networking.networkextension',[]):
        raise SystemExit('Profile does not authorize this Team, bundle ID and NetworkExtension type: '+name)
    expiry=profile.get('ExpirationDate')
    if not expiry or expiry.replace(tzinfo=datetime.timezone.utc)<=datetime.datetime.now(datetime.timezone.utc):
        raise SystemExit('Expired provisioning profile: '+name)
    if not extension and system and not ent.get('com.apple.developer.system-extension.install'):
        raise SystemExit('Host profile lacks system-extension.install')
    if not (extension and system):
        if not any(fnmatch.fnmatchcase(team+'.'+bundle,group) for group in ent.get('keychain-access-groups',[])):
            raise SystemExit('Profile lacks required Keychain access group: '+name)
PY
    cp "$HOST_PROFILE" "$APP/embedded.provisionprofile"
    cp "$EXTENSION_PROFILE" "$EXT/embedded.provisionprofile"
    codesign --force --sign "$SIGN_IDENTITY" --entitlements "$APPLE_BUILD_DIR/provider.entitlements" "$EXT_BUNDLE"
    codesign --force --sign "$SIGN_IDENTITY" --entitlements "$APPLE_BUILD_DIR/host.entitlements" "$APPLE_BUILD_DIR/BimeronCore.app"
    codesign --verify --deep --strict "$APPLE_BUILD_DIR/BimeronCore.app"
    rm -f "$APPLE_BUILD_DIR/UNSIGNED.txt"
else
    printf '%s\n' 'Unsigned build only: NetworkExtension execution requires valid signing and provisioning.'
    printf '%s\n' 'Unsigned build only: NetworkExtension execution requires valid signing and provisioning.' > "$APPLE_BUILD_DIR/UNSIGNED.txt"
fi
cp LICENSE THIRD_PARTY_NOTICES.txt "$APPLE_BUILD_DIR/"
printf '%s\n' "$APPLE_BUILD_DIR/BimeronCore.app"
