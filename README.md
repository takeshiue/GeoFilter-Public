# GeoFilter

[English](README.en.md)

GeoFilter は、Linux サーバーが受け付ける TCP・UDP 通信を、接続元の国や IP アドレスに応じて制限するツールです。指定したポートで接続元を照合し、Linux の nftables で判定します。既存のファイアウォールと併用できます。

## 配布パッケージからインストールする

[GeoFilter 0.6.0 のリリース](https://github.com/takeshiue/GeoFilter-Public/releases/tag/v0.6.0-2) に AlmaLinux 8・9・10 共通の RPM、Ubuntu 24.04 用の DEB、ソース RPM、SHA-256 一覧を用意しています。

**AlmaLinux（非公開期間中）**　このリポジトリを読めるアカウントで GitHub CLI（`gh`）にログインしてから、次をまとめて実行してください。RPM の取得からインストールまで行い、一時ファイルは終了時に片付けます。

```sh
(
  pkgdir=$(mktemp -d) || exit 1
  trap 'rm -rf -- "$pkgdir"' EXIT
  gh release download v0.6.0-2 -R takeshiue/GeoFilter-Public -p '*.noarch.rpm' -D "$pkgdir" &&
    sudo dnf install "$pkgdir/geofilter-0.6.0-2.noarch.rpm"
)
```

**AlmaLinux（リポジトリ公開後）**　同じ RPM を固定 URL から直接インストールできます。

```sh
sudo dnf install https://github.com/takeshiue/GeoFilter-Public/releases/download/v0.6.0-2/geofilter-0.6.0-2.noarch.rpm
```

インストールしたバージョンは `geofilter --version` で確認できます。[GitHub CLI の認証](https://cli.github.com/manual/gh_auth_login)

## ソースからパッケージを作る場合

アプリのバージョンは **0.6.0**、パッケージの版は **0.6.0-2** です。以下をリポジトリのルートで実行します。

**Ubuntu 24.04**（deb のビルドには `dpkg-deb` を使用）

```sh
sh packaging/build.sh deb
sudo apt install ./.tmp/packages/geofilter_0.6.0-2_all.deb
```

**AlmaLinux 8・9・10**（3環境共通の RPM）

```sh
sudo dnf install rpm-build systemd-rpm-macros /usr/bin/python3.12
sh packaging/build.sh rpm
sudo dnf install ./.tmp/packages/geofilter-0.6.0-2.noarch.rpm
```

## 最初は監査モードで確認する

```sh
sudo geofilter --easy-setup
sudo geofilter --status
```

Easy Setup で直接公開か CDN 経由かを選び、対象サービスと許可する国を指定します。監査モードを選ぶと、通信を維持したまま遮断予定件数を確認できます。想定どおりであれば `sudo geofilter --apply` で遮断を有効にします。管理用 SSH を対象にする場合は、現在の接続を保ったまま、別セッションで新規ログインを確認します。

直接公開する Web サーバーでは、対応する AI・検索クローラーの公式 IP を国別判定の前に通せます。CDN 経由の通信ではサーバーから見える接続元が CDN になるため、閲覧者の国別制限は CDN 側で設定します。ルールの順番や対象ポートは [設定例](tools/geofilter.example.toml)、コマンドは[日本語マニュアル](packaging/geofilter.ja.8)で確認できます。

## ソースから確認する

Linux と Python 3.11 以上で実行できます。テストには Git も使用します。

```sh
python3 tools/geoip-web.py --version
python3 -m unittest discover -s tests
```

## ライセンスと国別データ

GeoFilter は [GNU GPL バージョン3のみ](LICENSE)（`GPL-3.0-only`）です。オフラインテストで使用する[国別データ2点](benchmarks/2026-11-28/inputs)は DB-IP が提供する2026年10月版・11月版の IP to Country Lite です。配布元のまま収録しています。[IP Geolocation by DB-IP](https://db-ip.com/) · [データの配布元](https://db-ip.com/db/download/ip-to-country-lite) · [データのライセンス CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
