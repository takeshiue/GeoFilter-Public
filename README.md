# GeoFilter

[English](README.en.md)

GeoFilter は、Linux サーバーが受け付ける TCP・UDP 通信を、接続元の国や IP アドレスに応じて制限するツールです。指定したポートで接続元を照合し、Linux の nftables で判定します。既存のファイアウォールと併用できます。

## インストール

**Red Hat 系（AlmaLinux 8・9・10 向け）** では、次の1行を実行します。DNF が RPM を取得し、必要な依存パッケージも一緒にインストールします。

> `sudo dnf install https://github.com/takeshiue/GeoFilter-Public/releases/download/v0.6.0-2/geofilter-0.6.0-2.noarch.rpm`

導入後、`geofilter --version` で `GeoFilter v0.6.0` と表示されれば完了です。末尾の `-2` はパッケージの改訂番号です。

**Ubuntu 24.04** では、次のコマンドで DEB を取得してインストールできます。

> `curl -fLO https://github.com/takeshiue/GeoFilter-Public/releases/download/v0.6.0-2/geofilter_0.6.0-2_all.deb && sudo apt install ./geofilter_0.6.0-2_all.deb`

[リリースページ](https://github.com/takeshiue/GeoFilter-Public/releases/tag/v0.6.0-2)には、ソース RPM と各配布ファイルの SHA-256 一覧もあります。

## 最初は監査モードで確認する

```sh
sudo geofilter --easy-setup
sudo geofilter --status
```

Easy Setup で直接公開か CDN 経由かを選び、対象サービスと許可する国を指定します。監査モードを選ぶと、通信を維持したまま遮断予定件数を確認できます。想定どおりであれば `sudo geofilter --apply` で遮断を有効にします。管理用 SSH を対象にする場合は、現在の接続を保ったまま、別セッションで新規ログインを確認します。

直接公開する Web サーバーでは、対応する AI・検索クローラーの公式 IP を国別判定の前に通せます。CDN 経由の通信ではサーバーから見える接続元が CDN になるため、閲覧者の国別制限は CDN 側で設定します。ルールの順番や対象ポートは [設定例](tools/geofilter.example.toml)、コマンドは[日本語マニュアル](packaging/geofilter.ja.8)で確認できます。

## 適用前に通信を確認する（v0.7.0）

`main` のソースには `--simulate` が入っています。上記の公開パッケージ v0.6.0-2 には含まれていません。v0.7.0 をソースからビルドしてインストールした環境で、送信元を実際の管理元 IP に置き換えて実行してください。

```sh
sudo geofilter --simulate --from=192.0.2.10 --port=22
sudo geofilter --simulate --from=asn:10010 --protocol=udp --port=443
geofilter --simulate --help
```

適用中の設定と変更案で、最初に一致するルールを比較できます。別の変更案は `--config=/path/to/config.toml` で指定します。照会中に接続やデータ取得、設定変更は行いません。ASN の照会には検証済みのローカルデータが必要です。「判定不能」の場合は通過を確認できていません。

## ソースから確認する

Linux と Python 3.11 以上で実行できます。テストには Git も使用します。

- バージョンの確認は `python3 tools/geoip-web.py --version`
- テストの実行は `python3 -m unittest discover -s tests`

<details>
<summary>配布パッケージをソースからビルドする</summary>

リポジトリのルートで、Ubuntu は `sh packaging/build.sh deb`、AlmaLinux は `sh packaging/build.sh rpm` を実行します。ビルドには Ubuntu で `dpkg-deb`、AlmaLinux で `rpm-build`、`systemd-rpm-macros`、`/usr/bin/python3.12` が必要です。生成先は `.tmp/packages/` です。

</details>

## ライセンスと国別データ

GeoFilter は [GNU GPL バージョン3のみ](LICENSE)（`GPL-3.0-only`）です。オフラインテストで使用する[国別データ2点](benchmarks/2026-11-28/inputs)は DB-IP が提供する2026年10月版・11月版の IP to Country Lite です。配布元のまま収録しています。[IP Geolocation by DB-IP](https://db-ip.com/) · [データの配布元](https://db-ip.com/db/download/ip-to-country-lite) · [データのライセンス CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
