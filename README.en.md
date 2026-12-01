# GeoFilter

[日本語](README.md)

GeoFilter applies source-country and IP rules to selected inbound TCP and UDP ports on a Linux host. It uses nftables alongside the host's existing firewall.

## Install a release package

The [GeoFilter 0.6.0 release](https://github.com/takeshiue/GeoFilter-Public/releases/tag/v0.6.0-2) includes a common RPM for AlmaLinux 8, 9 and 10, a DEB for Ubuntu 24.04, a source RPM and SHA-256 checksums.

**AlmaLinux while the repository is private.** Sign in to the GitHub CLI (`gh`) with an account that can read this repository. Run the block below to fetch and install the RPM. It removes the temporary download on exit.

```sh
(
  pkgdir=$(mktemp -d) || exit 1
  trap 'rm -rf -- "$pkgdir"' EXIT
  gh release download v0.6.0-2 -R takeshiue/GeoFilter-Public -p '*.noarch.rpm' -D "$pkgdir" &&
    sudo dnf install "$pkgdir/geofilter-0.6.0-2.noarch.rpm"
)
```

**AlmaLinux once the repository is public.** Install directly from the versioned RPM URL:

```sh
sudo dnf install https://github.com/takeshiue/GeoFilter-Public/releases/download/v0.6.0-2/geofilter-0.6.0-2.noarch.rpm
```

Run `geofilter --version` to check the installed version. [GitHub CLI authentication](https://cli.github.com/manual/gh_auth_login)

## Build packages from source

GeoFilter 0.6.0 is packaged as **0.6.0-2**. Run these commands from the repository root.

**Ubuntu 24.04** (requires `dpkg-deb` to build)

```sh
sh packaging/build.sh deb
sudo apt install ./.tmp/packages/geofilter_0.6.0-2_all.deb
```

**AlmaLinux 8, 9 and 10** (one noarch RPM)

```sh
sudo dnf install rpm-build systemd-rpm-macros /usr/bin/python3.12
sh packaging/build.sh rpm
sudo dnf install ./.tmp/packages/geofilter-0.6.0-2.noarch.rpm
```

## Start in audit mode

```sh
sudo geofilter --easy-setup
sudo geofilter --status
```

Select the connection path, services and allowed countries. Choose audit mode to count packets that would be blocked while keeping traffic flowing. Once you have checked the result, run `sudo geofilter --apply` to enforce the rules. When filtering management SSH, keep your current session open and confirm a new login from a second session.

For direct web connections, rules can pass supported AI and search crawler IP ranges before the country check. Behind a CDN, the host sees the CDN's address. Configure visitor-country rules at the CDN. See the [example configuration](tools/geofilter.example.toml) and the [command reference](packaging/geofilter.8).

## Test the source

The tests use Linux, Python 3.11 or later, and Git.

```sh
python3 tools/geoip-web.py --version
python3 -m unittest discover -s tests
```

## License and data attribution

GeoFilter is licensed under [GNU GPL version 3 only](LICENSE) (`GPL-3.0-only`). The [two data archives](benchmarks/2026-11-28/inputs) used by the offline tests are unmodified October and November 2026 editions of IP to Country Lite. [IP Geolocation by DB-IP](https://db-ip.com/) · [Data source](https://db-ip.com/db/download/ip-to-country-lite) · [Data license: CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
