Name:           fsprotect
Version:        %{?pkg_version}%{!?pkg_version:1.0.1}
Release:        %{?pkg_release}%{!?pkg_release:1}
Summary:        kernel file and folder protection daemon
License:        GPL-2.0-only
URL:            https://github.com/example/fsscan

%description
fsprotect locks folders and individual files on Linux using kernel hooks
so that only an authenticated session can access them. Even root receives
Operation not permitted outside an authenticated session, and cannot stop or
disable the guard without every vault user's password.

%install
rm -rf %{buildroot}
install -D -m 0755 %{_sourcedir}/fsprotect %{buildroot}%{_bindir}/fsprotect
install -d -m 0755 %{buildroot}%{_unitdir}
sed 's|/usr/local/bin/fsprotect|%{_bindir}/fsprotect|g' %{_sourcedir}/fsprotect.service > %{buildroot}%{_unitdir}/fsprotect.service
chmod 0644 %{buildroot}%{_unitdir}/fsprotect.service
install -D -m 0644 %{_sourcedir}/fsprotect.logrotate %{buildroot}/etc/logrotate.d/fsprotect
install -d -m 0700 %{buildroot}/etc/fsprotect
install -d -m 0700 %{buildroot}/var/log/fsprotect
install -D -m 0644 %{_sourcedir}/README.md %{buildroot}/usr/share/doc/fsprotect/README.md
install -D -m 0644 %{_sourcedir}/USER_MANUAL.md %{buildroot}/usr/share/doc/fsprotect/USER_MANUAL.md

%files
%attr(0755,root,root) %{_bindir}/fsprotect
%attr(0644,root,root) %{_unitdir}/fsprotect.service
%config(noreplace) %attr(0644,root,root) /etc/logrotate.d/fsprotect
%dir %attr(0700,root,root) /etc/fsprotect
%dir %attr(0700,root,root) /var/log/fsprotect
%doc /usr/share/doc/fsprotect/README.md
%doc /usr/share/doc/fsprotect/USER_MANUAL.md

%pre
# While the daemon runs its program and unit are locked, even for root, so an
# update would fail half-way. Refuse before anything is changed.
if [ -S /run/fsprotect.sock ]; then
    echo "fsprotect: protection is active, so the package can't be installed or updated." >&2
    echo "  First run: sudo fsprotect stop   (needs every vault user's password)" >&2
    exit 1
fi

%post
# While the daemon runs, /etc/fsprotect is locked even for root, so this
# chmod fails then; the folder already has its mode, so that is fine.
mkdir -p /etc/fsprotect /var/log/fsprotect
chmod 0700 /etc/fsprotect /var/log/fsprotect 2>/dev/null || true
KERNEL_OK=0
if %{_bindir}/fsprotect check >/dev/null 2>&1; then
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
echo ""
echo "fsprotect installed and enabled for boot."
echo "Next steps:"
echo "  1. Protect a folder:   sudo fsprotect useradd -path /path/to/folder"
echo "  2. Unlock (shell):     fsprotect -login"
echo "  3. Unlock (all apps):  fsprotect -login -all-apps -for 1h"
echo "  4. Lock (all apps):    fsprotect logout"

%preun
if [ "$1" -eq 0 ]; then
    if [ -S /run/fsprotect.sock ]; then
        echo "fsprotect: protection is active, so the package can't be removed." >&2
        echo "  First run: sudo fsprotect stop   (needs every vault user's password)" >&2
        exit 1
    fi
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl disable fsprotect.service || true
    fi
fi

%postun
if [ "$1" -eq 0 ]; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
    fi
fi
