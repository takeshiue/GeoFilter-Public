# GeoFilter

[日本語](README.md)

GeoFilter applies source-country and IP rules to selected inbound TCP and UDP ports on a Linux host. It uses nftables alongside the host's existing firewall.

## Installation

**Red Hat family (packaged for AlmaLinux 8, 9 and 10).** Run this single command. DNF fetches the RPM and installs its dependencies.

> `sudo dnf install https://github.com/takeshiue/GeoFilter-Public/releases/download/v0.8.1-2/geofilter-0.8.1-2.noarch.rpm`

Run `geofilter --version` to confirm that it prints `GeoFilter v0.8.1`. The `-2` suffix is the package revision.

**Ubuntu 24.04.** Run this command to fetch and install the DEB:

> `curl -fLO https://github.com/takeshiue/GeoFilter-Public/releases/download/v0.8.1-2/geofilter_0.8.1-2_all.deb && sudo apt install ./geofilter_0.8.1-2_all.deb`

The [release page](https://github.com/takeshiue/GeoFilter-Public/releases/tag/v0.8.1-2) also includes the source RPM and SHA-256 checksums.

### What we tested on Ubuntu 26.04.1 LTS

The Ubuntu package targets 24.04. Ubuntu 26.04.1 is outside official support. On December 31, 2026 (JST), we tested two KVM guests provisioned from the official Ubuntu cloud image (amd64, Python 3.14.4).

| DEB | Checks |
|---|---|
| Previous release 0.6.0-2 | We installed the package with dpkg and replaced the defaults with four test rules. After rebooting, we verified rule restoration and six allow/block cases for traffic to the host. |
| Unreleased test builds 0.7.0-1 → 0.8.1-1 | We explicitly chose to keep the existing configuration during the dpkg upgrade and reconnected over SSH. With UFW and a separate sync script outside the package, we verified six host and six DNAT forwarding cases at each stage (before upgrade, after upgrade and after reboot), for 36 cases in total. On 0.8.1-1 we also tested scheduled updates using signed synthetic data and a shortened timer. |

We tested traffic from network namespaces inside the guests only with explicit source IP rules on IPv4 TCP ports 80 and 443. We did not test installation via curl and apt, Easy Setup, external connections, live data downloads, Docker, IPv6 or UDP on 26.04.1.

When we reproduced only the documentation exclusions used on minimal installations by running `dpkg --unpack` into separate root directories, all three versions omitted the separate example file and man pages. We did not test a minimal OS installation. See the configuration examples for [v0.8.1-2](https://github.com/takeshiue/GeoFilter-Public/blob/v0.8.1-2/tools/geofilter.example.toml), [release 0.6.0-2](https://github.com/takeshiue/GeoFilter-Public/blob/v0.6.0-2/tools/geofilter.example.toml) or [main](https://github.com/takeshiue/GeoFilter-Public/blob/main/tools/geofilter.example.toml).

## Start in audit mode

```sh
sudo geofilter --easy-setup
sudo geofilter --status
```

Select the connection path, services and allowed countries. Choose audit mode to count packets that would be blocked while keeping traffic flowing. Once you have checked the result, run `sudo geofilter --apply` to enforce the rules. When filtering management SSH, keep your current session open and confirm a new login from a second session.

For direct web connections, rules can pass supported AI and search crawler IP ranges before the country check. Behind a CDN, the host sees the CDN's address. Configure visitor-country rules at the CDN. See the [example configuration](tools/geofilter.example.toml) and the [command reference](packaging/geofilter.8).

## Worldwide TCP checks with Globalping (v0.10.0 on main)

This feature is available in the source tree. The v0.8.1-2 packages linked above do not include it.

Use this only for a destination you administer. Confirm you have permission to run the check and publish its settings and results. **Measurement settings and results are public.** Specifying an origin server behind a CDN exposes its IP address. Data may be stored abroad and third parties may keep copies indefinitely. Ctrl+C stops the check but cannot recall submitted requests or published data. [Globalping terms](https://globalping.io/terms) · [Privacy policy](https://globalping.io/terms/privacy-policy)

1. Run `geofilter --globalping` in a terminal. Root access is optional. Read the notice, enter one public IPv4 or IPv6 address or a hostname, and specify a TCP port (1–65535, default 443).
2. **Network activity starts before you confirm the measurement.** Your local DNS resolver looks up any hostname you enter. Choose one address if there are several. GeoFilter sends only the selected public IP as the destination. Globalping sees your source IP when GeoFilter fetches the list of probes and checks the free quota.
3. GeoFilter selects up to one online probe per country or territory, listing Japan (JP) first when available. Each probe runs one TCP ping. GeoFilter submits batches of up to 50 probes. The unauthenticated allowance is 250 tests per source IP per hour. If the remaining quota cannot cover all probes, GeoFilter submits no measurements.
4. Review the destination and scope. At `[y/N]`, enter `y` or `yes` (case-insensitive) to approve all batches at once. Leave the answer blank to cancel.

Results include measurement IDs. Run `geofilter --globalping --detail` to also see the probes' AS numbers. The check covers TCP connectivity only. It skips TLS and HTTP. If a connection fails, the result cannot distinguish a refusal from no response or establish that GeoFilter dropped the traffic.

When run as root, GeoFilter shows changes in received and dropped packet counts only if it can compare dedicated counters for that TCP port before and after the check. These totals cover all sources and both IP versions. They cannot be attributed to individual probes. Audit mode shows potential drops.

## Simulate inbound traffic before applying changes

The v0.8.1 packages include `--simulate`. Replace the example address with your management IP.

```sh
sudo geofilter --simulate --from=192.0.2.10 --port=22
sudo geofilter --simulate --from=asn:10010 --protocol=udp --port=443
geofilter --simulate --help
```

Compare the first matching rule in the active policy and the candidate configuration. Use `--config=/path/to/config.toml` to try another file. Simulation makes no connections, downloads no data and leaves the configuration unchanged. ASN queries require verified local data. “Cannot evaluate” means the outcome is unknown.

## IP list checks and traffic history in v0.8.1

- `geofilter --status --detail` shows fetch results and the added and removed ranges of held update candidates. CDN, AI and search feeds are rejected when they cover all addresses and held when their ranges change by more than 25% of the active coverage.
- Online DB-IP Country Lite updates verify the published SHA-1 over the decompressed CSV for the selected release. With rules using `JP` or `!JP`, a candidate that changes more than 10% from the applied data is held. You can also choose to distribute only signed updates.
- `sudo geofilter --traffic-history` shows seven days of received, blocked and per-rule packet counts; use `--days 30` for a longer period. GeoFilter samples about every five minutes, keeps 365 days and stores no packet source addresses.
- `geofilter --verify-googlebot IP` checks whether an observed address is a Google crawler by reverse and forward DNS.
- `geofilter --simulate` marks a candidate that is only saved as not applied. Data that has not been fetched is reported as cannot-evaluate, with a pointer to `geofilter --apply --audit` (observation only) to fetch it.

### MCP Bridge (optional)

A separate program that lets MCP clients such as AI assistants read GeoFilter's configuration and daily totals and make approval-gated changes (MCP is a standard for connecting AI to external tools). It is currently available only as a development version, is not offered to the public, and is not included in this repository. All GeoFilter features work without the Bridge.

Options in the source that start with `--bridge-` are for the Bridge and are not normally used.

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
