#!/bin/sh
# Official Debian 13 packages, pinned to reviewed bytes from MEGA's repository.
set -eu
case "$(dpkg --print-architecture)" in
  amd64) package=amd64/megacmd_2.8.1-2.1_amd64.deb; digest=48ff57bafa385fd755f2a18e38263af960fb2ef75ef7ad6865c4879623d9be9a;;
  arm64) package=arm64/megacmd_2.8.1-2.1_arm64.deb; digest=c90c27fa3a9d2f6ea9a1b467224c4f51c1d9c8cbea668d7ca4df592341fbacb1;;
  *) printf '%s\n' 'MEGAcmd container supports amd64 and arm64 only.' >&2; exit 1;;
esac
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  "https://mega.nz/linux/repo/Debian_13/$package" --output /tmp/megacmd.deb
printf '%s  %s\n' "$digest" /tmp/megacmd.deb | sha256sum --check --status
apt-get update
apt-get install -y --no-install-recommends /tmp/megacmd.deb
# Package installation adds an updater repository. Runtime containers never update
# themselves; package upgrades require new reviewed hashes and a rebuilt image.
rm -f /etc/apt/sources.list.d/megasync.list /etc/apt/sources.list.d/megaio.sources \
  /etc/apt/keyrings/meganz-archive-keyring.gpg /tmp/megacmd.deb
rm -rf /var/lib/apt/lists/*
test -x /usr/bin/mega-cmd-server
