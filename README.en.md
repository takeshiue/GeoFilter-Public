# GeoFilter Public

[日本語](README.md)

GeoFilter applies source-country and IP rules to selected inbound TCP and UDP ports on a Linux host. It uses nftables alongside the host's existing firewall.

## Build and install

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
