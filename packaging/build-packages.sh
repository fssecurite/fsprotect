#!/usr/bin/env bash
set -euo pipefail
# Packages install a root service: nothing built here may be writable by
# anyone but the builder, whatever umask the caller has.
umask 022

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${VERSION:-1.0.1}"
RELEASE="${RELEASE:-1}"
GOARCH="${GOARCH:-amd64}"

case "$GOARCH" in
  amd64)
    DEB_ARCH="amd64"
    RPM_ARCH="x86_64"
    ;;
  arm64)
    DEB_ARCH="arm64"
    RPM_ARCH="aarch64"
    ;;
  *)
    echo "Unsupported GOARCH: $GOARCH (use amd64 or arm64)" >&2
    exit 1
    ;;
esac

NAME="fsprotect"
SUMMARY="kernel file and folder protection daemon"
DESCRIPTION="fsprotect locks folders and individual files on Linux using kernel hooks so that only an authenticated session can access them, even blocking root outside an authorized session."

DIST_DIR="$ROOT_DIR/dist"
BIN_PATH="$DIST_DIR/fsprotect-${GOARCH}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$DIST_DIR"
chmod 0755 "$DIST_DIR"

echo "==> Building static stripped binary ($GOARCH)..."
(cd "$ROOT_DIR" && CGO_ENABLED=0 GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o "$BIN_PATH" .)

# Where a distribution package belongs: /usr/bin and /usr/lib/systemd/system.
# (/usr/local and /etc/systemd/system are the administrator's, for local
# installs such as "fsprotect service install"; a unit in /etc would also
# override the packaged one and never be updated.)
STAGE="$WORK_DIR/stage"
mkdir -p \
  "$STAGE/usr/bin" \
  "$STAGE/usr/lib/systemd/system" \
  "$STAGE/etc/fsprotect" \
  "$STAGE/etc/logrotate.d" \
  "$STAGE/var/log/fsprotect" \
  "$STAGE/usr/share/doc/fsprotect"

chmod 0755 "$STAGE" "$STAGE/usr" "$STAGE/usr/bin" \
  "$STAGE/usr/lib" "$STAGE/usr/lib/systemd" "$STAGE/usr/lib/systemd/system" \
  "$STAGE/etc" "$STAGE/etc/logrotate.d" "$STAGE/var" "$STAGE/var/log" \
  "$STAGE/usr/share" "$STAGE/usr/share/doc" "$STAGE/usr/share/doc/fsprotect"
chmod 0700 "$STAGE/etc/fsprotect" "$STAGE/var/log/fsprotect"

install -m 0755 "$BIN_PATH" "$STAGE/usr/bin/fsprotect"
sed 's|/usr/local/bin/fsprotect|/usr/bin/fsprotect|g' "$ROOT_DIR/fsprotect.service" > "$STAGE/usr/lib/systemd/system/fsprotect.service"
chmod 0644 "$STAGE/usr/lib/systemd/system/fsprotect.service"
grep -q '^ExecStart=@/usr/bin/fsprotect ' "$STAGE/usr/lib/systemd/system/fsprotect.service"
install -m 0644 "$ROOT_DIR/packaging/fsprotect.logrotate" "$STAGE/etc/logrotate.d/fsprotect"
install -m 0644 "$ROOT_DIR/README.md" "$STAGE/usr/share/doc/fsprotect/README.md"
for doc in USER_MANUAL.md FAQ.md SECURITY.md CHANGELOG.md docs/ARCHITECTURE.md; do
    install -m 0644 "$ROOT_DIR/$doc" "$STAGE/usr/share/doc/fsprotect/$(basename "$doc")"
done

cat > "$WORK_DIR/preinst" <<'EOF'
#!/bin/sh
set -e

# While the daemon runs its program and unit are locked, even for root, so an
# update would fail half-way. Refuse before anything is changed.
if [ -S /run/fsprotect.sock ]; then
    echo "fsprotect: protection is active, so the package can't be installed or updated." >&2
    echo "  First run: sudo fsprotect stop   (needs every vault user's password)" >&2
    exit 1
fi
EOF

cat > "$WORK_DIR/postinst" <<'EOF'
#!/bin/sh
set -e

# While the daemon runs, /etc/fsprotect is locked even for root, so this
# chmod fails then; the folder already has its mode, so that is fine.
mkdir -p /etc/fsprotect /var/log/fsprotect
chmod 0700 /etc/fsprotect /var/log/fsprotect 2>/dev/null || true

KERNEL_OK=0
if /usr/bin/fsprotect check >/dev/null 2>&1; then
    KERNEL_OK=1
else
    echo "fsprotect warning: kernel check did not pass; run 'fsprotect check' for details."
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    systemctl enable fsprotect.service || true
    if [ "$KERNEL_OK" -eq 1 ]; then
        systemctl start fsprotect.service || true
    fi
fi

# A unit in /etc/systemd/system (from "fsprotect service install", or edited
# by hand) overrides the packaged one.
if [ -f /etc/systemd/system/fsprotect.service ]; then
    echo "fsprotect note: /etc/systemd/system/fsprotect.service overrides the packaged unit."
    echo "  Remove it unless you made it on purpose: sudo rm /etc/systemd/system/fsprotect.service"
fi

cat <<'MSG'

fsprotect installed and enabled for boot.
Next steps:
  1. Protect a folder:   sudo fsprotect useradd -path /path/to/folder
  2. Unlock (shell):     fsprotect -login
  3. Unlock (all apps):  fsprotect -login -all-apps -for 1h
  4. Lock (all apps):    fsprotect logout
MSG
EOF

cat > "$WORK_DIR/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "${1:-}" = "remove" ] || [ "${1:-}" = "0" ]; then
    if [ -S /run/fsprotect.sock ]; then
        echo "fsprotect: protection is active, so the package can't be removed." >&2
        echo "  First run: sudo fsprotect stop   (needs every vault user's password)" >&2
        exit 1
    fi
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl disable fsprotect.service || true
    fi
fi
EOF

cat > "$WORK_DIR/postrm" <<'EOF'
#!/bin/sh
set -e

if [ "${1:-}" = "remove" ] || [ "${1:-}" = "purge" ] || [ "${1:-}" = "0" ]; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
    fi
fi

if [ "${1:-}" = "purge" ]; then
    if [ -S /run/fsprotect.sock ]; then
        echo "fsprotect warning: daemon is still running; stop it with 'sudo fsprotect stop' and remove /etc/fsprotect manually."
    else
        rm -rf /etc/fsprotect /var/log/fsprotect /var/log/fsprotect.log
    fi
fi
EOF

chmod 0755 "$WORK_DIR/postinst" "$WORK_DIR/prerm" "$WORK_DIR/postrm"

# Debian only: 1.0.0 shipped the unit as the conffile
# /etc/systemd/system/fsprotect.service. dpkg keeps obsolete conffiles, and
# that one would override the new unit and start /usr/local/bin/fsprotect,
# which the upgrade removes. dpkg-maintscript-helper deletes it when the
# admin hasn't changed it (and keeps a changed one as .dpkg-bak).
RM_OLD_UNIT='dpkg-maintscript-helper rm_conffile /etc/systemd/system/fsprotect.service 1.0.1~ fsprotect -- "$@"'
for script in preinst postinst postrm; do
    {
        printf '#!/bin/sh\nset -e\n%s\n' "$RM_OLD_UNIT"
        if [ -f "$WORK_DIR/$script" ]; then
            sed '1,/^set -e$/d' "$WORK_DIR/$script"
        fi
    } > "$WORK_DIR/deb-$script"
    chmod 0755 "$WORK_DIR/deb-$script"
done

# --- Build .deb ---
DEB_ROOT="$WORK_DIR/deb"
cp -a "$STAGE" "$DEB_ROOT"
mkdir -p "$DEB_ROOT/DEBIAN"
chmod 0755 "$DEB_ROOT/DEBIAN"

cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: ${NAME}
Version: ${VERSION}-${RELEASE}
Section: admin
Priority: optional
Architecture: ${DEB_ARCH}
Pre-Depends: dpkg (>= 1.15.7.2)
Maintainer: fsprotect <noreply@example.com>
Description: ${SUMMARY}
 ${DESCRIPTION}
EOF

cat > "$DEB_ROOT/DEBIAN/conffiles" <<'EOF'
/etc/logrotate.d/fsprotect
EOF
chmod 0644 "$DEB_ROOT/DEBIAN/control" "$DEB_ROOT/DEBIAN/conffiles"

install -m 0755 "$WORK_DIR/deb-preinst" "$DEB_ROOT/DEBIAN/preinst"
install -m 0755 "$WORK_DIR/deb-postinst" "$DEB_ROOT/DEBIAN/postinst"
install -m 0755 "$WORK_DIR/prerm" "$DEB_ROOT/DEBIAN/prerm"
install -m 0755 "$WORK_DIR/deb-postrm" "$DEB_ROOT/DEBIAN/postrm"

DEB_OUT="$DIST_DIR/${NAME}_${VERSION}-${RELEASE}_${DEB_ARCH}.deb"
echo "==> Building DEB package: $DEB_OUT"
dpkg-deb --root-owner-group --build "$DEB_ROOT" "$DEB_OUT"

# --- Build .rpm ---
RPM_OUT="$DIST_DIR/${NAME}-${VERSION}-${RELEASE}.${RPM_ARCH}.rpm"
echo "==> Building RPM package: $RPM_OUT"
python3 "$ROOT_DIR/packaging/build_rpm.py" \
  --name "$NAME" \
  --version "$VERSION" \
  --release "$RELEASE" \
  --arch "$RPM_ARCH" \
  --summary "$SUMMARY" \
  --description "$DESCRIPTION" \
  --root "$STAGE" \
  --prein "$WORK_DIR/preinst" \
  --postin "$WORK_DIR/postinst" \
  --preun "$WORK_DIR/prerm" \
  --postun "$WORK_DIR/postrm" \
  --output "$RPM_OUT"

echo "==> Done:"
ls -lh "$DEB_OUT" "$RPM_OUT"
