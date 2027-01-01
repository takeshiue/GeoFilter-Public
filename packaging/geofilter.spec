%global python_executable /usr/bin/python3.12

Name:           geofilter
Version:        0.10.0
Release:        1
Summary:        Country and IP filtering for Linux host services
License:        GPL-3.0-only
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
BuildRequires:  systemd-rpm-macros
BuildRequires:  %{python_executable}
Requires:       %{python_executable}
Requires:       nftables
Requires:       systemd
Requires:       ca-certificates
Requires:       openssl
Requires(preun): systemd
Requires(preun): nftables
Requires(preun): %{python_executable}
Requires(post):  systemd
Requires(postun): systemd

%description
Restrict selected inbound TCP and UDP ports using DB-IP Country Lite and
nftables. Evaluate ordered source rules and monitor packets in audit mode.

%prep
%setup -q

%install
sh packaging/stage.sh "%{buildroot}" "%{python_executable}" "%{_unitdir}"
# Starting the lib_t script directly leaves systemd in init_t, blocking nft under NoNewPrivileges.
sed -i 's|=/usr/bin/geofilter |=%{python_executable} /usr/bin/geofilter |' "%{buildroot}%{_unitdir}"/geofilter*.service

%check
test "$(grep -h '^Exec.*=%{python_executable} /usr/bin/geofilter ' "%{buildroot}%{_unitdir}"/geofilter*.service | wc -l)" -eq 6
"%{buildroot}%{_bindir}/geofilter" --version | grep -Fx "GeoFilter v%{version}"
"%{buildroot}%{_bindir}/geofilter" --help >/dev/null

%post
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
    if systemctl is-active --quiet geofilter.service; then
        systemctl start geofilter-traffic.timer || :
    fi
fi

%preun
if [ "$1" -eq 0 ]; then
    if [ -d /run/systemd/system ]; then
        if ! systemctl stop 'geofilter-expire-*.timer' 'geofilter-expire-*.service' \
                geofilter-update.timer geofilter-notify.timer geofilter-traffic.timer \
                geofilter-update.service geofilter-notify.service geofilter-traffic.service geofilter.service; then
            if systemctl is-active --quiet 'geofilter-expire-*.timer' 'geofilter-expire-*.service' \
                    geofilter-update.timer geofilter-notify.timer geofilter-traffic.timer \
                    geofilter-update.service geofilter-notify.service geofilter-traffic.service geofilter.service; then
                echo "GeoFilter is still active; stop it before removing the package." >&2
                exit 1
            fi
        fi
        if [ -f /var/lib/geofilter/state.json ]; then
            %{_bindir}/geofilter --shutdown || exit 1
        fi
    fi
    systemctl --root=/ disable geofilter-update.timer geofilter-notify.timer geofilter.service || :
    schedule=/etc/systemd/system/geofilter-update.timer.d/10-geofilter-schedule.conf
    rm -f -- "$schedule"
    rmdir "${schedule%/*}" 2>/dev/null || :
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
fi

%files
%dir %{_sysconfdir}/geofilter
%config(noreplace) %attr(0640,root,root) %{_sysconfdir}/geofilter/config.toml
%{_bindir}/geofilter
%{_prefix}/lib/geofilter
%{_unitdir}/geofilter.service
%{_unitdir}/geofilter-update.service
%{_unitdir}/geofilter-update.timer
%{_unitdir}/geofilter-notify.service
%{_unitdir}/geofilter-notify.timer
%{_unitdir}/geofilter-traffic.service
%{_unitdir}/geofilter-traffic.timer
%{_mandir}/man8/geofilter.8*
%lang(ja) %{_mandir}/ja/man8/geofilter.8*
%dir %{_docdir}/%{name}
%doc %{_docdir}/%{name}/examples
%license %{_docdir}/%{name}/LICENSE

%changelog
* Fri Jan 01 2027 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.10.0-1
- Check one public TCP endpoint worldwide with Globalping and confirm once.
- Accept case-insensitive interactive confirmations and show the default.

* Fri Jan 01 2027 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.9.0-1
- Add opt-in HTTPS checks from two countries using Globalping.

* Thu Dec 31 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.8.1-2
- Rebuild for public distribution on AlmaLinux 8 with the Python 3.12 checks enabled.

* Tue Dec 29 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.8.1-1
- Recheck the signer of staged country data, keep the CloudFront rollback guard across configuration-only changes
  and keep large daily traffic exports readable.

* Tue Dec 29 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.8.0-1
- Verify external IP lists, keep daily traffic history and add the optional MCP Bridge and traffic monitor.

* Sun Dec 13 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.7.0-1
- Simulate inbound rule decisions offline and compare source sets by generation.

* Sun Dec 13 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.6.1-3
- Start systemd services through the packaged Python interpreter on SELinux hosts.

* Sun Dec 13 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.6.1-2
- Document HTTPS origin setup behind Cloudflare in both manuals.

* Thu Dec 03 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.6.1-1
- Clarify Easy Setup prompts and group status output with optional fetch details.

* Tue Dec 01 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.6.0-2
- License the GeoFilter software under GPL version 3 only.

* Mon Nov 30 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.6.0-1
- Add AI and crawler IP rules, CDN-aware setup and guarded dataset updates.

* Mon Nov 30 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.5.0-1
- Add ordered source predicates, policy generations, easy setup and live audit.

* Sun Nov 29 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.4.0-1
- Support ordered TCP/UDP rules, wildcard ports and IP-only policy lookup.

* Sun Nov 29 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.3.0-1
- Add version 2 port-specific block rules and show the active conditions in status.

* Sun Nov 29 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.2.0-1
- Use a single RPM for AlmaLinux 8, 9 and 10.

* Sun Nov 29 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.1.9-1
- Set the GeoFilter version to v0.1.9.

* Sun Nov 29 2026 Takeshi Uematsu <takeshi.uematsu@gmail.com> - 0.0.0-1
- Initial release.
