#!/bin/sh
# Build es_spike.
#
#   ./build.sh                     ad hoc: runs only where AMFI is relaxed (RUNBOOK.md, part 1)
#   ./build.sh PROFILE IDENTITY    with Apple's grant: an app bundle signed by IDENTITY with the
#                                  development provisioning profile PROFILE embedded
#
# A restricted entitlement is honoured only with a provisioning profile, and macOS reads the
# profile only from inside an app bundle, so the signed build is es_spike.app and runs as
# ./es_spike.app/Contents/MacOS/es_spike. Its entitlements are taken from the profile, so the
# signature cannot claim more than Apple granted.
set -eu
cd "$(dirname "$0")"
clang -fblocks -Wall -Wextra -Werror -O2 -mmacosx-version-min=27.0 es_spike.c \
  -lEndpointSecurity -lbsm -o es_spike

if [ $# -eq 0 ]; then
  codesign --force --sign - --entitlements es_spike.entitlements es_spike
  codesign -d --entitlements - es_spike 2>/dev/null | grep -q endpoint-security.client
  echo "built ./es_spike (ad hoc, entitled)"
  exit 0
fi
if [ $# -ne 2 ]; then
  echo "usage: ./build.sh [PROFILE IDENTITY]" >&2
  exit 2
fi
profile=$1
identity=$2

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
security cms -D -i "$profile" > "$tmp/profile.plist"
pb() { /usr/libexec/PlistBuddy -c "Print $1" "$tmp/profile.plist"; }
# What Apple granted: the profile's entitlements, without its wildcard keychain group.
/usr/libexec/PlistBuddy -x -c "Print :Entitlements" "$tmp/profile.plist" > "$tmp/ent.plist"
/usr/libexec/PlistBuddy -c "Delete :keychain-access-groups" "$tmp/ent.plist" 2>/dev/null || true
if [ "$(/usr/libexec/PlistBuddy -c 'Print :com.apple.developer.endpoint-security.client' \
       "$tmp/ent.plist" 2>/dev/null)" != "true" ]; then
  echo "build.sh: $profile does not grant com.apple.developer.endpoint-security.client" >&2
  exit 1
fi
appid=$(pb :Entitlements:com.apple.application-identifier)
team=$(pb ':TeamIdentifier:0')
bundle_id=${appid#"$team".}
case $bundle_id in
  *'*'*) echo "build.sh: the profile's App ID $appid is a wildcard; use an explicit one" >&2
         exit 1 ;;
esac

app=es_spike.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp es_spike "$app/Contents/MacOS/es_spike"
cp "$profile" "$app/Contents/embedded.provisionprofile"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>$bundle_id</string>
	<key>CFBundleExecutable</key>
	<string>es_spike</string>
	<key>CFBundleName</key>
	<string>es_spike</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSMinimumSystemVersion</key>
	<string>27.0</string>
	<key>LSUIElement</key>
	<true/>
</dict>
</plist>
PLIST
codesign --force --sign "$identity" --entitlements "$tmp/ent.plist" --timestamp=none "$app"
codesign --verify --strict --verbose=1 "$app"
codesign -d --entitlements - "$app" 2>/dev/null | grep -q endpoint-security.client
echo "built ./$app for $bundle_id (team $team); run ./$app/Contents/MacOS/es_spike check"
