# CryptoFinder: find your lost crypto wallets (beginner guide)

CryptoFinder is one PowerShell script that searches **your own** Windows PC, USB sticks, external and old
drives, cloud folders and browsers for crypto wallets, seed phrases (12/24 words), private keys, exchange
accounts and password-manager vaults. It then makes an easy-to-read report.

- **Offline**: it never connects to the internet.
- **Read-only**: it never changes, moves or deletes your files. It only *copies* what it finds into a results folder.
- **Nothing is hidden**: seeds, keys and passwords are shown in full in the report. Treat the results
  folder like cash.

---

## 1. Before you start (5 minutes)

1. **Plug in every old drive you have**: USB sticks, external disks, SD cards, an old computer's drive in a
   USB-SATA adapter. Old wallets are very often on old drives.
2. **Get a USB stick for the results** (ideally encrypted: right-click the drive in File Explorer >
   *Turn on BitLocker*). Avoid saving results to OneDrive/Dropbox/Google Drive folders, because they would upload your
   secrets to the internet. The script warns you if you pick one.
3. **Close your browsers** (Chrome, Edge, Brave, Opera, Firefox). The script can read their history while they are
   open, but closing them gives more complete results.
4. Optional: install **7-Zip** (from 7-zip.org) if you have `.rar` or `.7z` archives. ZIP files are searched
   without it.

## 2. Download and unblock

1. Save `CryptoFinder.ps1` somewhere simple, for example `C:\CryptoFinder\CryptoFinder.ps1`.
2. Right-click the file > **Properties** > at the bottom tick **Unblock** (if you see it) > **OK**.
   Windows adds a "downloaded from the internet" mark that can stop scripts from running.

## 3. Run it as Administrator

1. Click Start, type **PowerShell**, right-click **Windows PowerShell** > **Run as administrator** > **Yes**.
2. Type these two lines (press Enter after each):

   ```powershell
   cd C:\CryptoFinder
   powershell -ExecutionPolicy Bypass -File .\CryptoFinder.ps1
   ```

   `-ExecutionPolicy Bypass` only applies to this one run; it does not change any Windows setting.

If you forget to run as Administrator, the script offers to restart itself as Administrator. Administrator rights
let it read other Windows accounts and protected folders, so it finds more.

## 4. The menus, step by step

At every question you can just press **Enter** to accept the suggested answer (marked with `>`).

| Step | What it asks | What to choose |
|---|---|---|
| Welcome | Explains what will happen | Press Enter |
| Step 1 | Where to save the results | **2** (a USB/other drive) is safest. **1** = your Desktop. **3** = type any folder |
| Step 2 | Fast or Deep scan | Start with **1 Fast** (minutes). If you don't find what you need, run **2 Deep** (hours) |
| Step 3 | What to scan | Enter = everything (A, B and C), or type e.g. `A,C` |
| Step 4 | The list of drives / folders / browser profiles found | Type a number to switch an item on/off. Type **R** after plugging in another drive. Enter to continue |
| Ready | A summary | Press Enter (or Y) to start |

**The three segments**

- **[A] Drives**: every local disk, USB stick, external disk and CD/DVD, including inside ZIP files (and RAR/7z if
  7-Zip is installed). It also checks installed wallet / password-manager programs, Windows Credential Manager
  (names only), KeePass "recent files" and Windows "Recent items" (this can reveal a file like `seed.txt` that
  was on a drive you no longer have plugged in).
- **[B] Cloud and network**: OneDrive, Google Drive, Dropbox, iCloud Drive, MEGA, Box and mapped network drives.
  Cloud files that are "online-only" are checked **by name only** unless you say yes when asked, because opening
  them makes the cloud app download them.
- **[C] Browsers**: Chrome, Edge, Brave, Opera, Opera GX, Vivaldi and Firefox, every profile. It finds visits and
  bookmarks for exchanges, wallets, block explorers and password managers; sites that have **saved logins** (it
  never reads the passwords); and wallet / password-manager extensions such as MetaMask, Phantom, Coinbase Wallet,
  Trust Wallet, Bitwarden or 1Password. Extension vault data is copied so it can be opened later with your password.

**Fast vs Deep**

- **Fast**: file and folder names (e.g. `wallet.dat`, `seed.txt`, `UTC--...`, `*.kdbx`), known wallet folders
  (Electrum, Bitcoin Core, Exodus, Atomic, MetaMask...), and wallet files recognised by their content even if
  renamed (`.dat`, `.wallet`, `.bak`).
- **Deep**: everything in Fast, **plus it reads inside** text files, Word, Excel, PowerPoint, OpenOffice, PDF, RTF
  and files inside ZIP archives (up to 20 MB each) looking for: 12/15/18/21/24-word seed phrases (English and
  Portuguese, checked with the official BIP39 checksum), Electrum seeds, private keys (WIF, xprv), Bitcoin and
  Ethereum addresses, Ethereum keystores, 2FA secrets, password-manager exports and exchange names.
  It does **not** read text inside pictures (no OCR): photos/screenshots are found by their **name** only.

**During the scan**: press **S** to skip the current drive, **Q** to stop and save a report of what was found so
far. Ctrl+C also saves a partial report.

## 5. The results

Inside the results folder (e.g. `E:\CryptoFinder_20261201_153000`):

| File / folder | What it is |
|---|---|
| `Report.html` | The report. It opens automatically at the end. Start with **Most likely finds** |
| `findings.csv` | The same list for Excel |
| `scan.log` | Technical log (errors, skipped folders) |
| `Copies\A_Drives\D\...` | Copies of the files found, in the same folder structure as the original (`D` = drive letter). Files found inside a ZIP are extracted next to the copied ZIP in `<name>.zip__extracted` |
| `Browsers\Chrome\<user>_<profile>\` | Copies of browser history/bookmarks and extension vault data |

Each finding has a confidence level:

- **High**: almost certainly what you are looking for (a seed phrase with a valid checksum, a confirmed
  `wallet.dat`, a private key with a valid checksum, a MetaMask vault...).
- **Medium**: worth checking (a file named "seed", 12 seed words with a wrong checksum, addresses...).
- **Low**: hints (mentions of an exchange, folder names, disk images to mount and scan).

## 6. What to do with what you find

The report's **Next steps** section explains each case in plain language. In short:

- **Seed phrase**: restore it in the official wallet app (Electrum or Sparrow for Bitcoin; MetaMask for Ethereum).
- **Electrum wallet file**: open it in Electrum (File > Open) and type its password.
- **wallet.dat**: load it into Bitcoin Core (File > Open/Restore Wallet).
- **MetaMask / extension vault**: open the extension with your password, or use MetaMask's official Vault
  Decryptor with the copied vault.
- **Exchange**: go to the exchange's official website and use "Forgot password".
- **KeePass / Bitwarden / 1Password**: open the vault with its official app and search for "seed", "wallet", "bitcoin".
- **Disk images (.vhd/.vhdx)**: double-click to mount them as a drive and run CryptoFinder again.

Always work with the **copies**, keep the originals untouched until your coins are safe, then move the coins to a
new wallet with a new seed written on paper.

> **Never share seed words, keys or this report with anyone**, including people who say they are "support" or a
> "recovery service". No real service ever asks for your seed phrase. When you are done, delete the results folder.

## 7. Advanced use (optional)

```powershell
# No menus: deep scan of drives and browsers, results on drive E:
powershell -ExecutionPolicy Bypass -File .\CryptoFinder.ps1 -ScanType Deep -Segments A,C -Output E:\Results

# Only one folder or old drive
powershell -ExecutionPolicy Bypass -File .\CryptoFinder.ps1 -ScanType Deep -Segments A -Path "F:\Old PC"

# Dry run: show what would be scanned, change nothing
powershell -ExecutionPolicy Bypass -File .\CryptoFinder.ps1 -Segments A,B,C -WhatIf
```

Other options: `-ExcludeDrive E,F`, `-IncludeOnlineOnlyFiles`, `-MaxFileSizeMB 50`, `-NoCopy`, `-NoOpenReport`,
`-NonInteractive`. Lists of wallet folders, file-name patterns, extension IDs, exchanges and size limits are in
the **CONFIG** section at the top of the script and are easy to extend.

## 8. Good to know

- **Time**: a Fast scan checks roughly 500 to 1,500 files per second; a Deep scan is several times slower.
  Program folders (Program Files, ProgramData, Windows) are checked by name only, never by content.
- **Long folder names** (over 260 characters): PowerShell 7 handles them best. Windows PowerShell 5.1 tries a
  fallback and logs anything it could not read.
- **"Could not read" count**: usually system folders or files in use. Running as Administrator reduces it.
- **False alarms**: possible, especially Low/Medium items. The checksum checks make High items very reliable.

## 9. How it was tested

Checked on PowerShell 7.4 (Linux) with PSScriptAnalyzer (no errors; PowerShell 5.1 and 7 syntax/command
compatibility rules pass), 54 unit tests for the detection logic, and end-to-end scans of a sample "drive" with a
renamed `wallet.dat`, a seed in a `.docx`, a seed inside a ZIP inside a ZIP, MetaMask in a second Chrome profile,
an access-denied folder, a broken/looping link, a damaged ZIP and a disconnected drive.
Not yet run on a real Windows PC: the Windows-only parts (drive list, admin restart, registry/Credential
Manager checks, OneDrive/Google Drive detection, the built-in Windows SQLite for full browser history) need a first
real run. If something looks wrong, the `scan.log` file shows what happened.
