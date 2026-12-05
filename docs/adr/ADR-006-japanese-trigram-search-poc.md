# ADR-006: 日本語trigram検索PoC

- 状態: 暫定。SQLite FTS5 trigramで日本語部分一致・NFKC・account scopeをローカルfixtureで確認。実データ規模とPhase 07統合は未検証
- 決定日: 2026-10-20

## 背景

FTS5 `unicode61` tokenizerは日本語の一般的な部分文字列検索を提供しない。AC-18では3文字以上の日本語部分一致、正規化、account scope、短いqueryの制限をPhase 00で試作する。Phase 07の10万件性能基準は別途実データ相当fixtureで確認する。

## 選択肢

- FTS5 `unicode61`: 日本語の連続文字列を適切な単語境界へ分けないため、部分一致候補として不採用。
- 通常の`LIKE '%query%'`: 小規模PoCには使えるが、無制限の全行scanになるため検索の主経路にはしない。
- FTS5 `trigram`: 3文字以上の部分一致候補として採用し、SQLite同梱版で検証する。

## 決定

- Rust PoCを`search-poc` Cargo feature下に置き、bundled SQLiteのFTS5 trigram virtual tableで検索する。本番default buildにはPoCのrusqlite / normalization依存を含めない。
- index投入時とquery時にUnicode NFKCおよび空白整理を行う。日本語・全角英数・半角カタカナの入力を同じ正規化形で照合できることをfixtureで確認する。
- queryを二重引用符で囲んだparameterized MATCH句として生成し、FTS演算子として解釈させず文字列部分一致にする。account IDも別parameterでDB条件に含める。
- canonical search documentに`normalization_version`を保存する。旧versionだけをaccount scope付きtransactionで再正規化し、FTS trigger経由で再索引するPoC helperを置く。
- trigram MATCHは正規化後3 Unicode scalar value未満を受け付けず、明示的なエラーにする。1〜2文字はNFKC後の文字列をliteral LIKEとして検索するtest-only PoC helperへ分岐し、account + folder scope必須、入力256 UTF-8 bytes、候補10,000 rows、返却200 rowsに上限を設ける。上限超過時は明示エラーまたは`truncated`状態を返し、UIや取消 / timeoutは未実装。

## 実験条件と結果

| 確認 | 結果 |
|---|---|
| 日本語の中間substring | `東京でメールを読む`から`東京で`・`メール`がヒット |
| NFKC | 全角英数`ＡＢＣ`を`ABC`、半角カタカナ`ﾒｰﾙ`を`メール`で照合 |
| 濁点・ASCII大小文字 | 索引 / queryの両方向で分解表記`カ` + combining dakutenと`ガ`を照合。`Rust mail search`を`MAIL`で照合 |
| 非ASCII大小文字・アクセント | 索引`Äpfel` / `äpfel`はquery `ÄPFEL` / `äpfel`のどちらでもヒット。一方`café`と`cafe`は互いに一致せずaccentを区別 |
| trigram長境界 | 3 Unicode scalar value（多byteの日本語2文字+emoji）を照合し、2 emojiはquery前処理で拒否 |
| NFKC展開と最小長 | 1文字の互換文字`㍿`が`株式会社`へ展開したqueryを正規化後の4文字として照合 |
| 空白整理 | 文書の改行・tabを含む空白列とqueryのtabを単一空白へ正規化して照合 |
| account scope | 同じ本文を持つ異なるaccountのfixtureをaccount条件で分離 |
| 複合条件・検索対象 | account scopeとtext queryを同時適用し、選択account内のsubject / body一致のみ返す |
| folder / sender / 期間 | 別metadata tableをFTS rowidでjoinし、account scope必須のうえfolder ID、正規化sender（trim + ASCII lowercase完全一致）、`[from, before)`半開区間の受信日時を個別・同時に適用。別accountの同名folderを分離し、SQL断片を含むfolder IDはparameterとして扱い0件 |
| query plan | `EXPLAIN QUERY PLAN`でscope付き検索がFTS `VIRTUAL TABLE INDEX`と`message_meta_scope`を使い、metadata full scanを行わないことを確認。optional条件の`? IS NULL OR ...`を避け、存在する固定predicateだけをSQLへ連結し、filter値は引き続き全てbind。normalization versionのMAX / stale-row queryは`message_search_documents_reindex_scope(account_id, normalization_version, id)`を使用し、canonical document全scanなし |
| trigram queryの短い長さ | 正規化後1〜2文字と空白のみのqueryをMATCH前に拒否。結合濁点により正規化前3 scalar valueから2文字へ縮むqueryも拒否 |
| 短いquery fallback | NFKC後1〜2文字、最大256 UTF-8 bytes、必須account + folder scope。metadata index上で候補を10,001件まで数え、10,000件超は拒否。literal LIKEの`%` / `_` / `!`をescapeし、返却は200件まで、続きがあれば`truncated=true`。account / folder分離、scope / result capを合成fixtureで確認。`EXPLAIN QUERY PLAN`でscope count / LIKE queryの両方が`message_meta_scope` indexを使い、canonical documentsの全scanがないことを確認。UI、cancel / timeout、製品DBは未実装 |
| 短いquery scope snapshot | scope countとLIKE結果取得を同じread transactionにまとめ、二つのstatementが同じSQLite snapshotを使う。scope超過時はtransactionを破棄し、connectionがautocommitへ戻ることをfixtureで確認。製品repositoryや並行同期との統合は未実装 |
| normalization version | canonical documentでversion 1を保持。synthetic old-version文書のNFKC / whitespace再正規化がaccount単位で行われ、FTS triggerが更新されること、他account不変、再実行no-op、integrity check成功を確認。2件中2件目の更新失敗時はfile-backed transactionで1件目のcanonical文書とFTS postingもrollbackされ、再試行とclose / reopen後の検索・integrityを確認。account内にcurrentより新しいversionがあればtyped errorで拒否し、その文書を変更せず別accountのstale reindexを許可。version guard / stale-row選択向けcomposite indexのquery planも検証。schema migration / 製品DB upgradeは未実装 |
| 再索引中のchild強制終了 | file-backed WAL fixtureでaccount-aのstale文書2件とaccount-b文書を用意し、childが最初のaccount-a文書を更新した未commit transaction中に`Child::kill`。reopen後にaccount-a両文書のcanonical値、FTS結果、versionがrollbackし、account-bは不変。account-a限定の再索引を再試行して2件成功、検索とrank-1 integrity checkが回復し、再実行はno-op。これは一時fixture内のSQLite transactionとchild terminationの検証であり、電源断 / OS crash / storage failure、製品migrationを証明しない |
| 外部content型FTS5・同期 | FTS5はcanonical `message_search_documents`を`content` / `content_rowid`として参照。Rust helperがNFKC正規化済みdocumentをinsert/updateし、FTS5のinsert/update/delete triggerが索引postingを同期。metadataとdocumentをcomposite account-scoped foreign keyで結び、metadata削除時の`ON DELETE CASCADE`からFTS delete triggerへ連鎖。更新後のcanonical document内容と部分一致結果を確認し、`integrity-check` rank 1で外部contentと索引一致を検査 |
| 未取得本文 | `body_indexed=0`の合成documentは本文文字列を保持せず、subject検索だけがヒットし本文固有語は0件。本文取得後の同一transaction updateでbodyを正規化保存し`body_indexed=1`へ遷移、FTS同期後に本文固有語がヒット。これは検索indexの契約と表示用状態を保持するPoCで、UIへの表示は未実装 |
| account検索データ削除 | account scope付きtransaction helperがmetadataを削除し、composite FK cascadeから外部content documentとFTS postingsを削除。foreign key enforcementはconnectionで明示的に有効化。合成fixtureで複数messageが削除され、別accountの検索結果・row countsは維持。再実行と未知accountはfalse / no-op。FTS integrity check成功 |
| account-scoped document ownership | 複合foreign keyにより存在しないmessage IDと、他accountのmessage IDを参照するsearch document insertを拒否。両方ともFTS posting / existing documentを変更せず、rank-1 integrity checkは成功 |
| 書込み失敗時の整合性（AC-19関連PoC） | fixture挿入helperはmetadata / canonical search documentを同一transactionで保存し、trigger / SQL errorを呼出し元へ返す。合成`BEFORE INSERT`拒否triggerで`ConstraintViolation`、metadata rollback、既存message保持、transaction終了後のintegrity check、trigger除去後の再挿入成功を確認。account cleanup中に合成`BEFORE DELETE`拒否triggerが発生した場合もmetadata / search documents / FTS postingsすべてrollbackされ、全アカウントの検索とrank-1 integrity checkが維持される。trigger除去後の再cleanup成功も確認。metadataが所属しているのにcanonical documentが欠落する場合、更新helperは通常の対象なし`Ok(false)`ではなく`QueryReturnedNoRows` errorを返す。不整合を自動修復せず、別accountの正常文書を保持 |
| canonical文書からの再構築 | account-aのFTS postingだけを合成で削除。rank-1 `integrity-check`が不整合を検出し、account-a検索はmiss / account-bは保持。FTS5 `rebuild` command後は両accountの検索が復元し、canonical文書は不変、rank-1 checkが再び成功 |
| FTS構文・引用符 | `OR`を含む文字列と引用符を含むsubstringをquoted literal queryとして検索 |
| current Windows ARM64実行 | `cargo fmt --all -- --check`、`cargo test -j 1 -p mail-client --features search-poc --test japanese_trigram_search --locked`（34 passed / benchmark 1 ignored）、同target Clippy `-D warnings`成功。release benchmarkは別途実行 |
| current Linux ARM64実行 | Ubuntu 24.04 WSL1 / `aarch64-unknown-linux-gnu`上でworkspace root manifest / lockfile、`src-tauri`、`dist`をWSL native filesystemの一時copyへ配置。`CARGO_BUILD_JOBS=1`と既存repo外sendfile shimでfmt、同search suite（34 passed / benchmark 1 ignored）、feature付きClippy `-D warnings`成功。temporary source copyのcleanupを確認。これはWSL1 user-mode evidenceでありLinux kernel / hosted runnerの検証ではない |
| Windows ARM64再検証 | 2026-12-03 UTC、current worktreeをnative Windows ARM64で9/9成功。対象integration testのfeature付きClippyも`-D warnings`で成功。2026-12-03 UTC（folder / sender / 期間追加後）は10/10、Clippy、`cargo fmt --all --check`成功。2026-12-05 UTCはquery-plan guard追加後11/11、Clippy、fmt成功。同日、更新 / 削除同期tests 3件追加後に14 passed（benchmark 1 ignored）、Clippy `-D warnings`、fmt成功。triggerはDELETE / account UPDATE時のみ発火するがbenchmarkは未再測定 |
| Windows ARM64書込み失敗再検証 | 2026-12-05 UTC、挿入rollback / 更新不整合errorの2 tests追加後、上記integration testは16 passed / benchmark 1 ignored。`cargo fmt --all -- --check`、`cargo clippy -j 1 -p mail-client --features search-poc --test japanese_trigram_search --locked -- -D warnings`成功。in-memory合成fixtureのみで、Linux / x64 / macOSとbenchmarkは今回未再実行 |
| Windows ARM64 external-content FTS再検証 | 2026-12-05 UTC、standalone FTS tableをexternal-content `message_search_documents` + insert/update/delete triggersへ変更。account cleanupと失敗時rollback、書込み拒否rollback、missing document拒否、body-not-fetched境界、複数accountのinsert/update/deleteとFTS5 rebuildで`integrity-check` rank 1が成功。上記integration testは20 passed / benchmark 1 ignored。in-memory合成fixtureのみ。trigger増加後のbenchmarkは未測定。 |
| Windows ARM64 account-scoped FK再検証 | 2026-12-05 UTC、SQLite `foreign_keys=ON`とmetadata / search documentのcomposite `(id, account_id)` FK `ON DELETE CASCADE`を追加。存在しないmessageと別account所属messageへのdocument紐付け拒否、cascade cleanup、FTS integrityを確認。上記integration testは21 passed / benchmark 1 ignored。 |
| Windows ARM64 file-backed rebuild再検証 | 2026-12-05 UTC、合成file-backed SQLite DBでcanonical documentを保持したままFTS posting欠損を注入し、connection close後のreopenでも検索欠損とrank-1 `integrity-check`検出を確認。FTS5 `rebuild`後に両accountの結果が戻り、さらにclose / reopenした後も検索結果とintegrity checkが維持される。current Windows ARM64 integration testは22 passed / benchmark 1 ignored、fmtとClippy `-D warnings`成功。これは同一プロセス内のfile-backed reopen検証であり、kill / crash recovery、製品DB/migration、disk-full / commit失敗や他OSを検証しない。 |
| Windows ARM64 file-backed cleanup rollback再検証 | 2026-12-05 UTC、file-backed DBでaccount-aの複数messageをcleanup中、合成BEFORE DELETE triggerがcascade document削除を拒否するケースを追加。transaction失敗を明示し、3 metadata / 3 canonical documents、両accountのFTS検索結果とrank-1 integrity checkが維持され、connection close / reopen後も同じ状態が残ることを確認。current integration testは23 passed / benchmark 1 ignored、fmtとClippy `-D warnings`成功。一時DBとsidecarをcleanup。合成SQL拒否のrollback確認であり、disk-full / commit failure、process crash、製品DB/migrationや他OSの証拠ではない。 |
| Windows ARM64 SQLite容量上限 rollback再検証 | 2026-12-05 UTC、file-backed DBを`VACUUM`後、SQLite `max_page_count`を現在のpage countに制限し、1 MiB body updateで実SQLite `SQLITE_FULL`を発生させる合成容量fixtureを追加。update helperがerrorを返し、canonical subject/bodyと旧FTS queryが保持され、新subject/body queryは0件。close / reopen後も原文・検索・rank-1 integrity checkが維持される。検索test 24 passed / benchmark 1 ignored、fmtとClippy `-D warnings`成功。一時DB/sidecar cleanup。これはSQLite page limitによる容量上限試験で、OSの実disk-full / filesystem ENOSPC、process crash、製品DB/migrationを検証しない。 |
| Windows / WSL1 ARM64 WAL process-exit / forced child termination recovery再検証 | 2026-12-05 UTC、`journal_mode=WAL` / `synchronous=FULL`のfile-backed fixtureで子processが検索文書とFTS triggerを更新し、通常exitまたは未commit transactionを保持したまま`std::process::Child::kill`で強制終了した後にreopenすると、旧canonical subject / FTS結果が維持され、新結果は現れないことを確認。childはtransaction更新後に専用ready markerを作成して待機し、親はmarker確認後にkillする。別実行ではtransactionをcommit後、`wal_autocheckpoint=0`のままprocess exitし、32 byte超の未checkpoint WALが残ることを確認。parent reopen後はcommit済みcanonical subject / FTS結果が復元し、rank-1 integrity checkが成功。native Windows ARM64 / WSL1 Linux ARM64の検索suiteは33 passed / benchmark 1 ignored、fmtとClippy `-D warnings`成功。専用一時DB名・temp directory・symlink拒否を検査し、DB sidecarとready markerをcleanup。これはchild process terminationとSQLite recoveryの合成試験であり、電源断 / OS crash / storage hardware failure / 親process kill、製品repositoryやnative Linux kernel / hosted runnerでの証明ではない。 |
| Linux ARM64 current-worktree再検証 | 2026-12-05 UTC、Ubuntu 24.04 WSL1 / aarch64 / Rust 1.99.1 `aarch64-unknown-linux-gnu`上で、workspace root `Cargo.toml` / `Cargo.lock`、`src-tauri`、`dist`をWSL native filesystemのunique一時copyへ配置。`CARGO_BUILD_JOBS=1`、既存repo外shim（通常file宛てsendfileを`ENOSYS`へ委譲）で`cargo fmt --all -- --check`、最新normalization-version/reindex-index query-plan testsを含む検索test 33 passed / benchmark 1 ignored、feature付きClippy `-D warnings`成功。temporary source copyの削除を確認し、再利用build targetはWSLのuser-local Cargo cacheに保持。lockfile / sourceは変更せず。WSL1 user-mode evidenceでありLinux kernel / hosted runner再検証ではない。 |
| Linux ARM64再検証 | 2026-12-05 UTC、Ubuntu 24.04 WSL1 / Rust 1.99.1 `aarch64-unknown-linux-gnu`でworkspace root manifest / lockfile / `src-tauri` / `dist`をWSL native filesystemの一時copyへ置き、既存repo外shim（通常ファイル宛てsendfileだけを`ENOSYS`にし、socket等は元関数へ委譲）を実行中に適用。`cargo fmt --all -- --check`、`cargo test -j 1 -p mail-client --features search-poc --test japanese_trigram_search --locked`（11 passed、benchmark 1 ignored）、同targetのClippy `-D warnings`が成功。shimなしの先行試行は`schemars` / `indexmap`依存のcompile errorで停止。temporary copy / target cleanupを確認し、manifest / lockfileは変更なし。WSL1 ARM64 user-mode evidenceであり、Linux kernel / hosted runner上の検証ではない |
| 10万件性能PoC | 2026-12-05 UTC、native Windows ARM64 release testで10万件（各body 10KiB）・100個のaccount/folder/sender/期間scope付きqueryを1 pass計測。固定predicate compiler版のp95 246.8ms、SQLite file 1,932,673,024 bytes。temporary DBを8GiB上限・SQLite cache 8MiBで制限し、計測後削除。実行: `cargo test --release -j 1 -p mail-client --features search-poc --test japanese_trigram_search --locked ac18_benchmark_100k_messages_and_100_scoped_queries -- --ignored --nocapture` |
| normalization version付きexternal-content FTSの10万件性能再測定 | 2026-12-05 UTC、current native Windows ARM64 release testで10万件（各body 10KiB）と100 scoped queryを1 pass測定。canonical document / insert trigger / account FK / `normalization_version=1` / reindex scope indexを含むschemaでp95 179.5ms、DB 1,932,664,832 bytes（471,842 pages × 4,096 bytes）。SQLite database cap 8GiB、cache 8MiB。host RAM 6,435,831,808 bytes（約6GiB、設計baseline 8GiB未満）。temporary DB cleanup確認。旧schemaの246.8msと直前schemaの154.6msは別schemaの一回測定であり性能変化を主張しない。 |
| Windows ARM64 normalization version再索引PoC | 2026-12-05 UTC、canonical search documentに`normalization_version`を保存し、account-scoped transaction helperで旧version文書だけをNFKC / whitespace正規化して再索引するテストを追加。legacy rowの前半幅・互換文字と空白が検索不能、reindex後にnormalized queryでヒットし、別accountは維持、反復reindexはno-op、rank-1 FTS integrity check成功を確認。検索suite 25 passed / benchmark 1 ignored、fmtとClippy `-D warnings`成功。test-only PoCであり製品migration / schema upgradeは未実装。 |

## 未達・制限

- performance fixtureは固定の合成日本語段落を反復した各一回のlocal runで、RAM約6GiBのWindows ARM64端末（設計上のbaseline 8GiB未満）を使用した。旧schemaでp95 246.8ms、reindex index追加前のschemaで154.6ms、追加後で179.5msを観測したが、schemaの異なる単発測定間で性能変化を主張しない。baseline機での反復可能な性能証明や実メール分布の代表性もないためAC-18性能基準全体の合格とは扱わない。測定DB sizeはfixture固有で、実DBの増加量を示さない。
- 複合fixtureはaccount・folder ID・sender完全一致・受信日時半開区間と全文検索の組合せに限る。sender表示名 / 部分一致、IDNや非ASCII local part、timezone境界、flag / 添付有無等の条件、製品用structured query contract・AST・UIは検証していない。external-content FTSの同期・integrity check・canonical documentからのrebuild、未取得本文の非索引化、account-scoped foreign key、挿入原子性・更新 / 削除同期・account検索データ削除はPoC test内のhelper / triggerとfixtureに限る。file-backed databaseでclose / reopenを挟むFTS欠損検出・再構築の永続性、合成delete拒否時のaccount cleanup rollback、SQLite `max_page_count`による`SQLITE_FULL`時のcanonical document / FTS rollback、WALの未commit更新後に通常終了または`Child::kill`でchildを強制終了した場合のrollbackをWindows ARM64とWSL1 Linux ARM64で確認したが、電源断 / OS crash / storage failure、親process kill、OS-level disk full / filesystem ENOSPC、実commit failure、製品DB schema / migration、アカウント削除時の原本/blob/WAL/backup消去方針は未検証。挿入helperは共有参照を保つためrusqliteの`unchecked_transaction`を使い、nested transactionはSQL errorとして拒否する。FTS5 external-content形式の動作を限定fixtureで確認しただけで、製品の保存・検索実装やAC-19全体の合格を示さない。
- normalization versionの保存とaccount-scoped stale reindexはPoC schema / helperに追加した。製品migration・既存DB upgrade・Unicode全般の照合契約、FTS同期transaction、structured query AST、cancel/timeout/件数上限はPhase 07で実装する。今回の結合濁点・ASCII / `Ä`大小文字・`café`のaccent区別・Unicode scalar length・互換文字展開確認は限定fixtureであり、Unicode全般の大小文字・正規化・grapheme単位の保証ではない。
- 1〜2文字queryはPoC helperでscope / row capを設けたが、製品UIの範囲表示、`truncated`案内、cancel / timeout、実DBでのquery-plan / latency検証は未実装。上限なしのLIKE scanへ置き換えてはならない。
- 検索対象はindex済みsubject/bodyとし、添付OCRは対象外。未取得本文の扱いはPhase 07で明示する。
- Windows ARM64での再検証はPoCのOS / architecture別証拠であり、性能測定・製品DB / IPC / UI接続・全OS matrix・AC-18完了を示さない。

## 再評価条件

日本語fixtureで部分一致が欠落する、NFKCが意図しない別語衝突を生む、account scopeがDBで強制できない、または性能基準を満たさない場合は、tokenizer・正規化・index構造を再評価する。性能失敗を無制限LIKE scanで隠さない。
