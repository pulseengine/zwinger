#!/bin/sh
# Build es_spike and sign it ad hoc with the Endpoint Security entitlement. An ad-hoc signature
# carrying this entitlement only runs where AMFI allows it (RUNBOOK.md); with Apple's grant, sign
# with the team identity and provisioning profile instead.
set -eu
cd "$(dirname "$0")"
clang -fblocks -Wall -Wextra -Werror -O2 -mmacosx-version-min=27.0 es_spike.c \
  -lEndpointSecurity -lbsm -o es_spike
codesign --force --sign - --entitlements es_spike.entitlements es_spike
codesign -d --entitlements - es_spike 2>/dev/null | grep -q endpoint-security.client
echo "built ./es_spike (ad hoc, entitled)"
