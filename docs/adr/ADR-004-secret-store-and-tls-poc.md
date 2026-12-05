# ADR-004: SecretStoreとTLS拒否のPoC

- 状態: 暫定。TLS異常系、Linux Secret ServiceとWindows ARM64 Credential Managerの合成値保存・読出・削除、SecretStore adapterの明示的拒否応答を確認。macOSと実OS storeのlock / 拒否は未確認
- 決定日: 2026-10-20

## 背景

AC-06は不正証明書、ホスト名不一致、STARTTLS拒否で認証情報を送らないこと、およびOS資格情報ストアが利用できない場合に平文保存しないことを求める。Phase 00のPoCでは実provider資格情報やメールサーバを使わない。

## 決定

- `keyring` 3.6.3をOS資格情報ストア候補として選び、Linuxは同期Secret Service、macOSはKeychain、WindowsはCredential Managerのnative backendを明示する。
- keyring依存と全PoC commandは`security-test` featureのときだけ有効化する。Linux backendは`sync-secret-service`のみとし、keyutilsとのcomboやmock backendへfallbackしない。
- Linux Secret Service通信は`crypto-rust`を明示し、OpenSSLのnative library要件を避ける。backendが無い・ロック・拒否の場合はエラーを返し、ファイル保存経路を実装しない。
- security-test専用IPCは固定service名と検証済みの合成test IDを使う。書き込み値はテスト用合成文字列に限り、通常buildにはcommand/permissionを含めない。
- TLS PoCはrustls 0.23.37とtokio-rustls 0.26.6を使い、テストごとに生成する自己署名localhost証明書をローカルloopbackだけで使う。既定の証明書検証を無効化しない。
- 認証相当の合成payloadはTLS handshakeが成功してからのみ書く。信頼されない証明書と信頼済み証明書のhostname mismatchの両方でhandshake失敗と、server側受信byte数0を確認する。
- 合成SMTP peerがSTARTTLSを拒否した場合、認証相当payloadを送らずに終了することもloopbackで確認する。

## 検証方法と現在の証拠

| 確認 | 結果 |
|---|---|
| TLS不正証明書 / hostname mismatch / STARTTLS拒否 | `src-tauri/tests/security/tls_auth_boundary.rs`の3ケースすべてでloopback peerの認証相当payload受信0を確認。2026-12-03、native Windows ARM64でcurrent source `e54566a`を`cargo test -j 1 -p mail-client --features security-test --test tls_auth_boundary --locked`により3/3再確認 |
| Linux Secret Service | GNOME Keyring daemonを一時起動したLinux WebView試験で合成secretの保存・読み出し・削除・削除後の未登録エラーを確認。2026-11-29に、session busが利用できない隔離子プロセスでstore失敗が明示エラーとなり、一時HOME配下にファイルを作らないLinux unit testを追加・実行。2026-12-05に現在のRust sourceをworkspace root Cargo.lock込みでnative filesystemへ隔離コピーし、Ubuntu 24.04 ARM64 WSL1 / Rust `aarch64-unknown-linux-gnu` 1.99.1で`cargo test -j 1 -p mail-client --features security-test --lib --locked` 4/4、同feature Clippy `-D warnings`、fmt check成功。新しいfake denial/input testsと実keyring呼出しのmissing-DBus fail-closed testを再確認。temporary copy / targetは削除。filesystem監視は未確認、WSL1はLinux kernel上の証拠ではない |
| Windows ARM64 Credential Manager | 2026-11-27に続き、2026-12-03、native Windows ARM64でcurrent source `e54566a`のsecurity-test appをbuild。`MAIL_CLIENT_REQUIRE_SECRET_STORE=1 pnpm exec wdio run .\wdio.security.conf.mjs`で2 spec成功し、WebDriverから合成値の保存・読出・削除・削除後read errorを確認。store不能をskip扱いしない。Procmon file auditやOS storeのlock / 拒否試験ではない |
| SecretStore拒否処理 | 2026-12-05、keyring operationをsecurity-test-only trait境界へ分け、store/read/deleteの`access denied`を明示エラーへ変換し、他操作やfallbackを呼ばないunit tests 2件をnative Windows ARM64で実行。2026-12-05 follow-upでは空・65文字・path風・space・underscore・non-ASCIIの合成IDをKeyring entry作成前に拒否するtestを追加。security-test lib tests 3/3、Clippy `-D warnings`、fmt check成功。続いてsecurity-test appをbuildし、`MAIL_CLIENT_REQUIRE_SECRET_STORE=1`付きWDIO `secrets.spec.mjs` 1/1成功（Credential Managerで合成値保存・読出・削除・削除後read error）。拒否はfake backendのadapter contract試験であり、実Windows Credential Managerのaccess-denied/lockを再現したものではない |
| CIでのOS store success gate | native workflowにLinux Secret ServiceのDBus service起動確認を追加し、Linux / macOS / Windowsで保存・読み出し・削除に失敗した場合はCIを失敗させる設定。actionlint 1.7.12でworkflow検査成功。2026-12-02の[Run 690](https://github.com/65537i/mail-client-plan/actions/runs/46932463256)（`3d05536`、hosted `ubuntu-24.04-arm`、full）で、GNOME Keyring unlock・`org.freedesktop.secrets`待機後に`MAIL_CLIENT_REQUIRE_SECRET_STORE=1`の`secrets.spec.mjs`が成功し、合成値の保存・読出・削除・削除後read errorを確認。同runでSecret Service fail-closed unit test 1件も成功。同sourceのWindows / macOS / Linux x64 runnerは未実行 |
| 通常buildへのtest依存 | `keyring`、TLS PoC依存、IPC commandは`security-test` featureに限定。2026-12-05の拒否contract refactor後もnative Windows ARM64で`pnpm run check:production-security`成功し、default dependency graph・production capability・binary markerからtest専用要素が除外されることを再確認 |
| 平文fallback | 実装にファイルbackendを持たせず、OS store呼出し失敗は明示エラーとする |

## 未達・制限

- Linux成功系は一時展開したDebian GNOME Keyring daemonと、hosted Linux ARM64 runnerのRun 690で確認。ロック状態・アクセス拒否・削除失敗の実証は未完了。
- 2026-11-29のLinux fail-closed unit testは存在しないsession-bus socketを使う限定試験。ローカル実行環境はUbuntu 24.04 ARM64 WSL1（`Linux version 4.4.0-26100-Microsoft`）で、Linux kernel上の実行ではない。Run 690でhosted Linux ARM64 runner上でも成功したが、実際のGNOME Keyring locked / access-denied動作とOS-level filesystem監査によるfallback不在は別途未確認。
- 2026-12-05の4/4 rerunもWSL1 user-modeに限り、実Linux kernelやGNOME Keyring lock/access-deniedの検証ではない。Windows Credential Manager拒否はfake adapter contract試験のみ。
- Windows ARM64の保存・読出・削除はこのローカル実行で確認したが、hosted CI再実行、Windows store lock / 拒否・削除失敗、filesystem監査は未確認。macOS Keychainの実保存・lock・拒否・削除も未確認。
- 2026-12-05の拒否contract testは合成fake backendであり、Windows/macOS/Linuxの実OS storeが返すlock・access-denied・削除失敗の挙動を証明しない。Windows実ストア成功系は同日WebDriverで再確認したが、hosted CI matrixと他OSは未確認。
- CI runner上のkeyring success gateはLinux ARM64のRun 690でのみ確認。Windows / macOS / Linux x64 runnerでの同gateの実行が必要。
- SMTPテストは最小の合成STARTTLS peer/clientであり、実IMAP/SMTP adapterの統合検証ではない。将来のprotocol adapterでもTLS handshake完了前に認証情報を取得・送信しない契約テストが必要。
- Rustls local server testはTLS-before-authentication境界のPoCであり、将来のmail adapterの統合検証に置き換える必要がある。
- 無資格情報の利用者環境やロックされたOS storeでは保存を成功扱いせず、利用者に失敗を通知する。平文fallback・自動再試行は行わない。

## 再評価条件

いずれかのbackendが平文または不意な代替storeへfallbackする、証明書検証失敗前に認証相当payloadが届く、またはOS別のロック挙動が設計要件と異なる場合は候補採用を保留し、適合するbackendへ変更する。
