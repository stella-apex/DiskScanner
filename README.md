# DiskScanner

特定のドライブやファイルサーバー (UNC パス `\\server\share` / ネットワークドライブ) のフォルダ・ファイルサイズを最高速で走査し、リストとサイズマップ (Treemap) で可視化・削除できる **純ネイティブ Windows デスクトップアプリ（単体 `.exe` / ブラウザ不要）** です。

## ダウンロード
[Releases](https://github.com/stella-apex/DiskScanner/releases/latest) から **`DiskScanner.exe`**（約 100 KB・単体実行可能）をダウンロードしてダブルクリックするだけで起動します。

## 主な機能
- **超高速スキャンエンジン**
  - **NTFS `$MFT` 直接シーケンシャル読み込み（管理者実行時）**: ローカル NTFS ドライブを 4 MB 単位で直読みし、数秒〜十数秒で全ファイル・フォルダを解析。
  - **完全ロックフリー並列 `NtQueryDirectoryFile`（exFAT / 非管理者 / UNC・NAS）**: `IOCTL_STORAGE_QUERY_PROPERTY` で SSD / HDD / NAS(SMB) を自動判別し、最適なスレッド数（HDD: 4 / SSD: 最大24 / NAS・SMB: 標準64、最大128）と DFS 局所性スケジューリングで高速走査。
  - 長いパス (`\\?\`, `\\?\UNC\`) 対応、シンボリックリンク・ジャンクションのループ回避。
- **リアルタイム詳細進捗表示**
  - 実進捗バー（0〜100%）、推定残り時間（ETA）、完了/発見フォルダ数、ファイル数、走査速度 (`files/s`)、現在走査中フォルダを表示。
- **ダークモード ネイティブ UI（リスト & GDI+ Treemap 同時表示）**
  - **フォルダ一覧**: ドリルダウン、カラムソート、インライン絞込、チェックボックス複数選択。
  - **全体検索 / 大容量ファイル**: 名前・拡張子・最小サイズ・種別でドライブ全体から高速検索。
  - **サイズマップ (Squarified Treemap)**: 拡張子カテゴリ別に色分けされた 2 階層マップ。クリック連動、ダブルクリックでズームイン、右クリックメニュー対応。
  - **モダンなフォルダ選択ダイアログ**: エクスプローラー形式（PC・ドライブ容量バー・ネットワーク対応）の選択画面。
- **安全な削除機能**
  - 単体・複数一括削除に対応。ローカルドライブは「ごみ箱へ移動（推奨）」と「完全削除」を選択可能（UNC 共有は警告付きで完全削除）。
  - 読み取り専用・隠し・システム属性の自動解除、一時ロックへの自動リトライ、「管理者で再起動」ボタンを搭載。削除後は再スキャンなしでツリー・マップを即時更新。

## リポジトリ構成（開発ファイル一式）
```text
DiskScanner/
├── src/
│   └── DiskScannerNative.cs   # アプリ本体（Win32/MFTスキャナー + WinForms/GDI+ UI）
├── assets/
│   ├── DiskScanner.ico        # 専用マルチ解像度アイコン (16〜256px)
│   └── DiskScanner_256.png    # アイコンプレビュー画像
├── build.ps1                  # DiskScanner.exe ビルドスクリプト (csc.exe)
├── generate_icon.ps1          # 専用アイコン再生成スクリプト
├── .gitignore
├── LICENSE                    # MIT License
└── README.md
```

## 開発・ビルド・テスト手順
Windows 標準の `.NET Framework 4.x`（`csc.exe`）のみでビルドでき、Visual Studio や外部パッケージは不要です。

```powershell
# 1. リポジトリを取得
git clone https://github.com/stella-apex/DiskScanner.git
cd DiskScanner

# 2. DiskScanner.exe をビルド（assets/DiskScanner.ico が無い場合は自動生成）
powershell -ExecutionPolicy Bypass -File build.ps1

# 3. セルフテストを実行（終了コード 0 で正常）
.\DiskScanner.exe --selftest

# アイコンのみ再生成したい場合
powershell -ExecutionPolicy Bypass -File generate_icon.ps1
```

## ライセンス
MIT License — Copyright (c) 2026 stella-apex
