# ADR-007: 3OS実WebView E2Eとテスト専用機能

- 状態: WebdriverIO embedded方式を暫定採用。6対象環境での最新runtime gateは未完了
- 決定日: 2026-11-27

## 背景

AC-05 / AC-22は、ブラウザ上のUI試験だけでは確認できないTauri IPC、WebView sandbox/CSP、本番バイナリからのautomation機能除外を検証する。対象候補はWindows / Ubuntuのx64・ARM64とmacOS arm64・x64であり、native WebViewとOS別の起動方法を使う。

Tauri公式の[WebDriver資料](https://v2.tauri.app/develop/tests/webdriver/)はWebdriverIOと`@wdio/tauri-service`のembedded方式を案内している。旧式の直接`tauri-driver`利用はmacOSを対象にできないため、全OS共通方式として採用しない。

## 決定

- 固定版のWebdriverIO 9.31.9と`@wdio/tauri-service` 1.5.0を使い、`driverProvider: "embedded"`でアプリを起動する。local runner、`maxInstances: 1`、固定command / Mocha timeoutを用いる。外部driver serviceやブラウザだけのmockを実WebView証拠にしない。
- テスト専用Rust依存`tauri-plugin-wdio` / `tauri-plugin-wdio-webdriver`はoptional dependencyとし、`security-test` featureだけで有効化する。登録commandも同featureでcompileし、テストcapabilityにのみ必要permissionを付与する。
- automation用のglobal Tauri APIと別capabilityは`tauri.security-test.conf.json`だけに置く。通常の`tauri.conf.json`はdefault capabilityのみを参照し、global Tauri APIを有効にしない。
- WDIO specは合成攻撃HTMLと合成SecretStore値を使用する。`iframe.spec.mjs`は実WebView内でsandbox fixture、loopback通信probe、DOM境界と限定的なaccessibility条件を試し、`secrets.spec.mjs`はOS storeの合成値を保存・読出・削除する。実provider、利用者メール、実資格情報は使わない。
- WebDriver試験とは別にOS-level file-access監査を実行する。WDIO成功だけでファイルアクセス条件、全descendant process coverage、AC-05を合格にしない。runner固有監査が失敗・未実行の場合も、UI試験をskipして成功へ置き換えない。
- full CIでは通常production binaryをbuildし、WebDriver除外検査を行ってからsecurity-test appをbuildする。`check-production-build.mjs`は実buildと同じdefault feature graphからWDIOとTauri `devtools` featureを除外し、capability/config（window `devtools`をtrueにしない）、global API設定、生成binary中のWebDriver / 合成SecretStore識別子、テスト用Store要求環境変数、合成username/passwordを検査する。Web Inspector APIはlocked Tauri 2.12.4でrelease時に`devtools` featureを必要とする。Web Inspectorのtoggle permission名自体はfeature無効でも生成ACLに残りうるため、binary文字列だけを根拠にしない。テスト専用の`allow-secret-store-probe`だけを拒否し、将来の正規app command permissionを一律には禁止しない。将来production SecretStore adapterを導入する場合も必要なkeyring依存を禁止せず、テストprobeの登録・識別子漏出を検出する。

## 現行設定

| 項目 | 選択 |
|---|---|
| WDIO / local runner / Mocha | 9.31.9 |
| Tauri service / plugin | 1.5.0 |
| Tauri driver provider | embedded |
| Rust test-only Cargo feature | `security-test` |
| Tauri test config / capability | `tauri.security-test.conf.json` / `security-test` |
| 起動binary | `MAIL_CLIENT_WDIO_BINARY`、未指定ならnative release binary |
| production guard | `pnpm run check:production-security` |

## 検証と制限

- 2026-11-27のローカルWindows ARM64で、ARM64 MSVC / Clang環境からsecurity-test appをbuildし、`iframe.spec.mjs`と`secrets.spec.mjs`の2 WDIO specが成功した。synthetic Credential Manager値の保存・読出・削除は`MAIL_CLIENT_REQUIRE_SECRET_STORE=1`で実行し、hostile iframe試験ではloopback probe request 0件を確認。このworktreeの実行であり、Procmon file-access audit、hosted CI、AC-05全条件の証明ではない。
- 2026-12-03、current source `e54566a`をnative Windows ARM64で再検証。security-test app build後、`MAIL_CLIENT_REQUIRE_SECRET_STORE=1`付きWDIO実行で2 spec成功し、hostile fixture由来loopback requestは0件、required SecretStore specは合成値の保存・読出・削除を完了した。これはローカル実WebViewの回帰証拠であり、Procmon file-access auditやAC-05全条件の合格ではない。
- 2026-12-05、current worktreeのproduction guardをUbuntu 24.04 WSL1 ARM64 native-filesystem copyで実行。Node 26.13.1 / Rust 1.99.1 `aarch64-unknown-linux-gnu`でrelease binary build、default Cargo feature graph、Tauri config、binary marker検査が成功。既存のbounded WSL1 sendfile shimをbuild中のみ利用し、temporary source / target copyのcleanupを確認。これはWSL1 user-mode evidenceであり、Linux kernel / hosted runner validationではない。
- Hosted native workflowはproduction build除外検査と実WebView/security試験のstepを持つ。statusに記録された過去のfull runでは複数native runnerのWebView試験実績があるが、Run 72は4 runnerの当時のsourceに限る。より新しい未コミット変更や全6環境の最新runtime成功を示さない。
- WindowsではProcmon UI操作・前面window条件などfile-audit側の失敗により、実WebView specの全assertionへ到達しないrunがある。macOS / Windowsのfile-access process coverageも未証明である。これらをWebDriver方式そのものの合格やAC-05の合格と読み替えない。
- `iframe.spec.mjs`のDOM・keyboard確認はfixture UIに対する限定試験であり、製品のメール閲覧UX、全screen reader、IME、最小サポートOS、全OS/architecture matrixを証明しない。
- production guardは設定・feature graph・binary marker検査であり、任意のOS/WebView debug server socketが存在しないこと、署名済み配布物、installer、改変update拒否の証拠ではない。AC-22は別のrelease試験を要する。
- 現在の未コミット変更を含む6環境のall/full CIは未確認。成功証跡はcommit SHA、runner / OS、実行したsecurity specとOS-level監査結果に結び付けて記録する。

## 結果と再評価条件

embedded方式を全OSの標準desktop E2E候補とし、macOSを理由にWebDriver試験を省略しない。対象環境でembedded serviceが起動しない、IPC/capabilityがproductionと混同される、またはproduction guardがplugin / permission / markerを検出できない場合は、OS別harnessへの切替または採用保留をADR化する。代替方式でも同じACと本番除外gateを維持する。

## 根拠

- [Tauri WebDriver testing](https://v2.tauri.app/develop/tests/webdriver/)
- [Tauri manual WebDriver setup](https://v2.tauri.app/develop/tests/webdriver/manual-setup/)
- [CI / release計画: WebView E2E](../03-ci-release.md)
- [受け入れ基準: AC-05 / AC-22 / AC-23](../02-acceptance-tests.md)
