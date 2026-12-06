#!/bin/sh
# Copyright 2026 Mark Alan Boykin
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
# SPDX-License-Identifier: MPL-2.0
#
# Install a signed djinn-custodian into the vault owner's own login (custody
# D11). It runs as that owner, needs no elevation and registers nothing with
# launchd by itself: Djinn starts the custodian when none answers. The inputs
# are already signed by the release publisher; the installer does not need a
# release signing key.
#
#   install-macos.sh SIGNED-APP TEAM-ID DJINN-TEAM-ID SERVER-CERT-SHA1 DJINN-CERT-SHA1
#
# SIGNED-APP is djinn-custodian.app, built and signed by build-macos.sh: the
# bundle carries the hardened runtime, identifier com.merely.djinn.custodian,
# no get-task-allow, and the keychain-access-groups entitlement with its
# embedded provisioning profile, which is what opens the data-protection
# Keychain envelope for the wallet's sealing root. The custodian asks the
# owner itself, through LocalAuthentication. Djinn must be signed as
# com.merely.djinn by DJINN-TEAM-ID.
#
# Everything lands under ~/Library/Application Support/Merely/djinn-custodian,
# the place `custody_wire::place` names. An existing configuration or client
# file is left as it is. This installs and writes configuration only. It moves
# no data and starts no vault: run `adopt` or `init` yourself afterwards (the
# commands are printed), because the Keychain item belongs to this login.
set -eu

[ "$(id -u)" != 0 ] || { echo 'Run as the vault owner, not as root.' >&2; exit 2; }
[ $# -eq 5 ] || { echo 'usage: install-macos.sh SIGNED-APP TEAM-ID DJINN-TEAM-ID SERVER-CERT-SHA1 DJINN-CERT-SHA1' >&2; exit 2; }
app=$1 team=$2 djinn_team=$3 server_cert=$4 djinn_cert=$5
for certificate in "$server_cert" "$djinn_cert"; do
    printf '%s\n' "$certificate" | grep -Eq '^[A-Fa-f0-9]{40}$' || { echo 'Expected an exact signing certificate fingerprint.' >&2; exit 2; }
done
case "$team$djinn_team" in *[!A-Za-z0-9_.-]*|'') echo 'Refusing unexpected characters.' >&2; exit 2;; esac
uid=$(id -u)
here=$(cd "$(dirname "$0")" && pwd)
root="$HOME/Library/Application Support/Merely/djinn-custodian"
state="$root/state"
group="$team.com.merely.djinn.custodian"
executable="$app/Contents/MacOS/djinn-custodian"

[ -d "$app" ] && [ -x "$executable" ] || { echo "$app is not a signed bundle with a djinn-custodian executable." >&2; exit 2; }
[ -f "$app/Contents/embedded.provisionprofile" ] || { echo 'The bundle carries no embedded provisioning profile.' >&2; exit 2; }

hardened() {
    codesign -d --verbose=4 "$1" 2>&1 | grep -q 'flags=.*runtime' || { echo "$1 lacks the hardened runtime." >&2; exit 2; }
    if codesign -d --entitlements - "$1" 2>/dev/null | grep -q get-task-allow; then
        echo "$1 carries get-task-allow." >&2; exit 2
    fi
}
requirement="anchor apple generic and identifier \"com.merely.djinn.custodian\" and certificate leaf[subject.OU] = \"$team\" and certificate leaf = H\"$server_cert\""
codesign --verify --strict --deep --verbose=2 -R="$requirement" "$app"
hardened "$app"
codesign -d --entitlements - "$app" 2>/dev/null | grep -q "$group" || { echo "The bundle's entitlements do not name the Keychain group $group." >&2; exit 2; }

user_root="$HOME/Library/Application Support/Merely"
[ ! -L "$user_root" ] || { echo 'The Merely data directory must not be a link.' >&2; exit 2; }
install -d -m 0700 "$user_root" "$root" "$state" "$state/vault" "$state/data"
# A copy replaces the previous bundle whole.
rm -rf "$root/djinn-custodian.app"
ditto "$app" "$root/djinn-custodian.app"
chmod -R go-w "$root/djinn-custodian.app"

# Djinn's grants (custody isolation plan, H2 inventory): the Linux values.
# Djinn is matched by its code signature and each release or act waits for
# the owner once per unlock, a guest delegation once per signature.
grants=$(sed -e 's/@CONSENT@/per-generation/g' -e 's/@SIGN_CONSENT@/per-operation/g' "$here/packaging/djinn-grants.json.in")
if [ -e "$root/custodian.json" ]; then
    echo "Kept $root/custodian.json"
else
    cat > "$root/custodian.json" <<EOT
{
  "vault": {"directory": "$state/vault", "data_root": "$state/data"},
  "owner": {"unix_uid": $uid},
  "consent": "prompt",
  "envelope": {"access_group": "$group"},
  "principals": [
    {"name": "djinn", "match": {"signed": {"team": "$djinn_team", "identifier": "com.merely.djinn", "certificate_sha1": "$djinn_cert"}}, "grants": $grants}
  ]
}
EOT
    chmod 0600 "$root/custodian.json"
fi
if [ -e "$root/client.json" ]; then
    echo "Kept $root/client.json"
else
    cat > "$root/client.json" <<EOT
{"endpoint": "$root/custody.sock",
 "server": {"signed": [{"team": "$team", "identifier": "com.merely.djinn.custodian", "certificate_sha1": "$server_cert"}]}}
EOT
    chmod 0600 "$root/client.json"
fi

# Optional: start the custodian at login. Djinn starts it on demand without this.
agents="$HOME/Library/LaunchAgents"
install -d -m 0755 "$agents"
name=com.merely.djinn.custodian
sed -e "s|@HOME@|$HOME|g" "$here/packaging/macos/$name.plist.in" > "$agents/$name.plist"
chmod 0644 "$agents/$name.plist"
plutil -lint "$agents/$name.plist"

bin="$root/djinn-custodian.app/Contents/MacOS/djinn-custodian"
echo "Installed under $root. In this login session, run one of:"
echo "  '$bin' init                                                   # a new vault"
echo "  '$bin' adopt --from VAULT-DIR --data-from DJINN-DATA-ROOT"
echo "Djinn starts the custodian when none answers. To start it at login instead:"
echo "  launchctl bootstrap gui/$uid '$agents/$name.plist'"
