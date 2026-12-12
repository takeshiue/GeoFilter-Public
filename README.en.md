# GeoFilter

[日本語](README.md)

GeoFilter applies source-country and IP rules to selected inbound TCP and UDP ports on a Linux host. It uses nftables alongside the host's existing firewall.

## Installation

**Red Hat family (packaged for AlmaLinux 8, 9 and 10).** Run this single command. DNF fetches the RPM and installs its dependencies.

> `sudo dnf install https://github.com/takeshiue/GeoFilter-Public/releases/download/v0.6.0-2/geofilter-0.6.0-2.noarch.rpm`

Run `geofilter --version` to confirm that it prints `GeoFilter v0.6.0`. The `-2` suffix is the package revision.

**Ubuntu 24.04.** Run this command to fetch and install the DEB:

> `curl -fLO https://github.com/takeshiue/GeoFilter-Public/releases/download/v0.6.0-2/geofilter_0.6.0-2_all.deb && sudo apt install ./geofilter_0.6.0-2_all.deb`

The [release page](https://github.com/takeshiue/GeoFilter-Public/releases/tag/v0.6.0-2) also includes the source RPM and SHA-256 checksums.

## Start in audit mode

```sh
sudo geofilter --easy-setup
sudo geofilter --status
```

Select the connection path, services and allowed countries. Choose audit mode to count packets that would be blocked while keeping traffic flowing. Once you have checked the result, run `sudo geofilter --apply` to enforce the rules. When filtering management SSH, keep your current session open and confirm a new login from a second session.

For direct web connections, rules can pass supported AI and search crawler IP ranges before the country check. Behind a CDN, the host sees the CDN's address. Configure visitor-country rules at the CDN. See the [example configuration](tools/geofilter.example.toml) and the [command reference](packaging/geofilter.8).

## Simulate inbound traffic before applying changes (v0.7.0)

The `main` branch includes `--simulate`. The v0.6.0-2 packages linked above do not include it. After building and installing v0.7.0 from source, replace the example address with your management IP.

```sh
sudo geofilter --simulate --from=192.0.2.10 --port=22
sudo geofilter --simulate --from=asn:10010 --protocol=udp --port=443
geofilter --simulate --help
```

Compare the first matching rule in the active policy and the candidate configuration. Use `--config=/path/to/config.toml` to try another file. Simulation makes no connections, downloads no data and leaves the configuration unchanged. ASN queries require verified local data. “Cannot evaluate” means the outcome is unknown.

## Test the source

The tests use Linux, Python 3.11 or later, and Git.

- Check the version with `python3 tools/geoip-web.py --version`.
- Run the tests with `python3 -m unittest discover -s tests`.

<details>
<summary>Build the release packages from source</summary>

From the repository root, run `sh packaging/build.sh deb` on Ubuntu or `sh packaging/build.sh rpm` on AlmaLinux. Building requires `dpkg-deb` on Ubuntu, or `rpm-build`, `systemd-rpm-macros` and `/usr/bin/python3.12` on AlmaLinux. Packages are written to `.tmp/packages/`.

</details>

## License and data attribution

GeoFilter is licensed under [GNU GPL version 3 only](LICENSE) (`GPL-3.0-only`). The [two data archives](benchmarks/2026-11-28/inputs) used by the offline tests are unmodified October and November 2026 editions of IP to Country Lite. [IP Geolocation by DB-IP](https://db-ip.com/) · [Data source](https://db-ip.com/db/download/ip-to-country-lite) · [Data license: CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
