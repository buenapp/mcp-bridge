#!/bin/sh

set -e
JAIL_ROOT="${JAIL_ROOT:-/usr/local/jails}"
case "$GITHUB_REF" in
  refs/tags/v*) VERSION="${GITHUB_REF_NAME#v}" ;;
  *) VERSION=$(sed -n 's/^ *\.version = "\(.*\)",$/\1/p' build.zig.zon) ;;
esac
[ -n "$VERSION" ] || { echo "could not resolve version"; exit 1; }
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "VERSION=$VERSION" >> "$GITHUB_ENV"
fi
echo "==> version $VERSION"

CACHE="$HOME/.cache/mcp-bridge"
mkdir -p "$CACHE" dist-pkg

# Tracked files only: keeps .git and any local build cache out of
# the jail, and keeps the jail tree byte-identical between runs.
git archive --format=tar -o "$CACHE/src.tar" HEAD

for VER in 14.4 15.1; do
  case "$VER" in
    14.4) MAJOR=14; OSRELDATE=1404000; SONAME=libssl.so.30
          SHA=769f60a6eea2938ad6b7943cfbcc17dfaf7d1f7ba59a32b869a00349302df853 ;;
    15.1) MAJOR=15; OSRELDATE=1501000; SONAME=libssl.so.35
          SHA=3768988b151c20f965679062b065c63a977d6bbb9f47fd83695ec2c40790c18f ;;
  esac
  # Keyed by major version: the package ABI and the base OpenSSL
  # soname are both major-scoped, so a point release does not need
  # a fresh 2.5 GB jail.
  JAIL="mcp-bridge-pkg-$MAJOR"
  JPATH="$JAIL_ROOT/$JAIL"
  BASE="$CACHE/base-$VER.txz"

  echo "==> FreeBSD $VER ($JAIL)"

  if [ ! -f "$BASE" ]; then
    curl -fsSL -o "$BASE.part" \
      "https://download.freebsd.org/releases/amd64/amd64/$VER-RELEASE/base.txz"
    mv "$BASE.part" "$BASE"
  fi
  GOT=$(sha256 -q "$BASE")
  [ "$GOT" = "$SHA" ] || { echo "base-$VER.txz checksum mismatch: $GOT"; exit 1; }

  # An interrupted run can leave the jail running and devfs mounted.
  doas jail -r "$JAIL" 2>/dev/null || true
  doas umount "$JPATH/dev" 2>/dev/null || true

  if [ ! -x "$JPATH/usr/local/bin/zig" ]; then
    doas rm -rf "$JPATH"
    doas mkdir -p "$JPATH"
    doas tar -xf "$BASE" -C "$JPATH"
  fi
  doas cp /etc/resolv.conf "$JPATH/etc/resolv.conf"
  doas mount -t devfs devfs "$JPATH/dev"
  doas jail -c name="$JAIL" path="$JPATH" ip4=inherit ip6=inherit \
    host.hostname="$JAIL" osrelease="$VER-RELEASE" osreldate="$OSRELDATE" \
    allow.raw_sockets=1 persist

  # zig fetches the born dependency from pacyworld.dev, which is
  # served by the private Pacy World Root CA. The CA is downloaded
  # and pinned to the SHA-256 published at
  # https://www.pacyworld.com/certificate-authority.
  #
  # Plain HTTP on purpose: cdn.pacyworld.com is itself signed by the
  # Pacy World Intermediate CA, so a jail that does not yet trust
  # the root cannot verify the download over HTTPS. The pinned hash
  # is the trust anchor, which is what the published bootstrap
  # instructions rely on.
  doas jexec "$JAIL" sh -c 'fetch -qo /tmp/ca.crt http://cdn.pacyworld.com/pacyworld.com/ca/alt_ca-morante_root.crt &&
    [ "$(sha256 -q /tmp/ca.crt)" = "22d07a03345496ea9dc3ee767c991117e355405cab8d13e98d192474ef0296ce" ] &&
    mv /tmp/ca.crt /usr/share/certs/trusted/alt_ca-morante_root.pem' ||
    { echo "Pacy World Root CA download failed or SHA-256 mismatch"; exit 1; }
  doas jexec "$JAIL" certctl rehash
  # certctl only maintains the hashed links under /etc/ssl/certs, so
  # the bundle zig reads is assembled here from the trust store.
  doas jexec "$JAIL" sh -c 'find /usr/share/certs/trusted /usr/local/share/certs -name "*.pem" -exec cat {} + > /etc/ssl/cert.pem 2>/dev/null' || true
  doas jexec "$JAIL" sh -c 'grep -c "BEGIN CERTIFICATE" /etc/ssl/cert.pem'

  if ! doas jexec "$JAIL" sh -c 'command -v zig > /dev/null'; then
    doas jexec "$JAIL" pkg install -y zig015
  fi
  doas jexec "$JAIL" zig version

  # Reuse the runner's package cache for the dependencies this
  # project declares, so the jail only needs pacyworld.dev for a
  # dependency that is not already cached on the runner.
  for dep in $(sed -n 's/.*\.hash = "\([^"]*\)".*/\1/p' build.zig.zon); do
    if [ -d "$HOME/.cache/zig/p/$dep" ]; then
      doas mkdir -p "$JPATH/root/.cache/zig/p/$dep"
      doas cp -R "$HOME/.cache/zig/p/$dep/." "$JPATH/root/.cache/zig/p/$dep/"
    fi
  done

  doas rm -rf "$JPATH/usr/src"
  doas mkdir -p "$JPATH/usr/src"
  doas tar -xf "$CACHE/src.tar" -C "$JPATH/usr/src"

  # Native build + tests: the jail userland supplies the base
  # OpenSSL headers and the soname this package must link.
  doas jexec "$JAIL" sh -c 'cd /usr/src && zig build test'
  doas jexec "$JAIL" sh -c \
    'cd /usr/src && zig build -Dtarget=native -Doptimize=ReleaseSafe --prefix /tmp/dist'

  NEEDED=$(doas jexec "$JAIL" readelf -d /tmp/dist/bin/mcp-bridge | grep NEEDED)
  echo "$NEEDED"
  echo "$NEEDED" | grep -q "$SONAME"
  echo "$NEEDED" | grep -q "libcrypto.so.${SONAME#libssl.so.}"
  # Ports OpenSSL is not certctl-managed and may be absent on a
  # target system, so it must never be linked.
  ! echo "$NEEDED" | grep -q "libssl.so.12"

  MANIFEST=$(mktemp /tmp/mcp-bridge-manifest.XXXXXX)
  {
    echo "name: mcp-bridge"
    echo "version: $VERSION"
    echo "origin: net/mcp-bridge"
    echo "comment: MCP stdio to HTTP(S) bridge with DANE TLSA verification"
    echo "maintainer: daniel@morante.net"
    echo "www: https://pacyworld.dev/buenapp/mcp-bridge"
    echo "abi: FreeBSD:$MAJOR:amd64"
    echo "prefix: /usr/local"
    echo "desc: MCP stdio bridge: connects stdio-only MCP clients to remote MCP servers over HTTP(S) Streamable HTTP transport with DANE TLSA verification and OAuth 2.1 support."
  } > "$MANIFEST"

  doas jexec "$JAIL" sh -c 'set -e
    rm -rf /tmp/stage /tmp/out
    mkdir -p /tmp/stage/usr/local/bin /tmp/out
    cp /tmp/dist/bin/mcp-bridge /tmp/stage/usr/local/bin/mcp-bridge
    chmod 555 /tmp/stage/usr/local/bin/mcp-bridge
    echo bin/mcp-bridge > /tmp/stage/plist'
  doas cp "$MANIFEST" "$JPATH/tmp/stage/+MANIFEST"
  rm -f "$MANIFEST"

  # pkg create runs inside the jail so the package is built by the
  # same pkg that will install it.
  doas jexec "$JAIL" pkg create -m /tmp/stage/+MANIFEST -p /tmp/stage/plist \
    -r /tmp/stage -o /tmp/out
  # pkg writes the manifest as one line of JSON.
  PKG_MANIFEST=$(doas jexec "$JAIL" sh -c 'tar -xOf /tmp/out/*.pkg +MANIFEST')
  echo "$PKG_MANIFEST" | grep -oE '"(name|version|abi)":"[^"]*"'
  echo "$PKG_MANIFEST" | grep -q "\"abi\":\"FreeBSD:$MAJOR:amd64\""

  # Install it back into the jail: proves the package is
  # well-formed and the binary runs on this userland.
  doas jexec "$JAIL" pkg delete -y mcp-bridge 2>/dev/null || true
  doas jexec "$JAIL" pkg add "/tmp/out/mcp-bridge-$VERSION.pkg"
  doas jexec "$JAIL" /usr/local/bin/mcp-bridge --version
  doas jexec "$JAIL" pkg delete -y mcp-bridge

  doas cp "$JPATH/tmp/out/mcp-bridge-$VERSION.pkg" \
    "dist-pkg/mcp-bridge-$VERSION-freebsd$MAJOR.pkg"
  ls -l "dist-pkg/mcp-bridge-$VERSION-freebsd$MAJOR.pkg"
done
