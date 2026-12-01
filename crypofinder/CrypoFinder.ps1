<#
.SYNOPSIS
    CryptoFinder - helps you find YOUR OWN lost crypto wallets, seed phrases, keys,
    exchange accounts and password-manager vaults on this computer and attached drives.

.DESCRIPTION
    A step-by-step, menu-driven scanner for Windows 10/11.
      * Runs 100% OFFLINE. It never connects to the internet.
      * READ-ONLY on your data. It never changes, moves or deletes anything it scans.
        It only reads, and copies what it finds into a results folder you choose.
      * Nothing is masked: seeds, keys and passwords appear in FULL in the report,
        so keep the results folder private (ideally on an encrypted USB drive).

    Three scan segments (pick any):
      [A] Local drives + USB/external drives (including inside ZIP/RAR/7z archives)
      [B] Network shares and cloud-sync folders (OneDrive, Google Drive, Dropbox, iCloud, MEGA, Box)
      [C] Browsers: history, bookmarks, saved-login sites and wallet / password-manager extensions

    Two scan depths:
      Fast : file names, folder names, known wallet locations, wallet file signatures (.dat/.wallet)
      Deep : everything in Fast, plus searching INSIDE files (text, Word, Excel, PDF, archives)
             for seed phrases, private keys, addresses, exchange names and password exports.

.PARAMETER ScanType
    Fast or Deep. If omitted you will be asked.

.PARAMETER Segments
    One or more of A, B, C. If omitted you will be asked.

.PARAMETER Output
    Folder for the results. Default: Desktop\CryptoFinder_<date-time>.

.PARAMETER Path
    Advanced: scan only these folders/drives in Segment A (instead of all drives).

.PARAMETER ExcludeDrive
    Advanced: drive letters to leave out of Segment A, e.g. -ExcludeDrive E,F

.PARAMETER IncludeOnlineOnlyFiles
    Also read the contents of cloud "online-only" files. WARNING: this makes OneDrive /
    Google Drive / Dropbox DOWNLOAD those files. Off by default.

.PARAMETER MaxFileSizeMB
    Deep scan: biggest file (in MB) whose contents are searched. Default 20.

.PARAMETER NoCopy
    List findings only; do not copy files into the results folder.

.PARAMETER NoOpenReport
    Do not open the HTML report automatically at the end.

.PARAMETER NonInteractive
    Never ask questions; use parameters and defaults.

.PARAMETER WhatIf
    Dry run: show what would be scanned, then exit without scanning or writing anything.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\CryptoFinder.ps1
    Starts the friendly step-by-step menus.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\CryptoFinder.ps1 -ScanType Deep -Segments A,C -Output E:\Results
    Runs without menus: deep scan of drives and browsers, results to E:\Results.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\CryptoFinder.ps1 -Segments A,B,C -WhatIf
    Shows which drives, folders and browser profiles would be scanned.

.NOTES
    Version 1.0. Works in Windows PowerShell 5.1 and PowerShell 7.x.
    Press S during a scan to skip the current drive/folder, Q to stop and save a partial report.
    Ctrl+C also saves a partial report.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Interactive console tool; coloured output is intended.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only writes into its own results folder; -WhatIf is handled globally as a dry run.')]
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('Fast', 'Deep')]
    [string]$ScanType,

    # A, B and/or C. "A,C" also works when run with powershell -File.
    [string[]]$Segments,

    [string]$Output,

    [string[]]$Path,

    [string[]]$ExcludeDrive,

    [switch]$IncludeOnlineOnlyFiles,

    [ValidateRange(0, 4096)]
    [int]$MaxFileSizeMB = 0,

    [switch]$NoCopy,

    [switch]$NoOpenReport,

    [switch]$NonInteractive
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

# =====================================================================================
#  CONFIG  -  everything you may want to tweak lives here
# =====================================================================================
$script:Config = @{
    Version              = '1.0'

    # Deep scan: biggest file whose CONTENTS are searched (MB). -MaxFileSizeMB overrides.
    MaxContentMB         = 20
    # Wallet signature check (wallet.dat renamed etc.): biggest file checked (MB).
    MaxSignatureMB       = 512
    # Biggest single file copied into the results folder (MB). Bigger files are listed only.
    MaxCopyMB            = 500
    # Biggest total size of a wallet / extension FOLDER copied (MB).
    MaxFolderCopyMB      = 500
    # Keep at least this much free space on the results drive (MB).
    ReserveFreeMB        = 1024
    # Max number of the same kind of hit reported per file (e.g. 5000 addresses in a CSV).
    MaxHitsPerType       = 25
    # Archives inside archives: how many levels deep to look (ZIP only).
    MaxArchiveDepth      = 2
    # Also look for Portuguese BIP39 seed phrases.
    UsePortugueseBip39   = $true
    # Also look for old (2011-2014) Electrum 12-word seeds.
    UseOldElectrumWords  = $true

    # Folder NAMES that are never entered (anywhere).
    ExcludeDirNames      = @('$Recycle.Bin', 'System Volume Information', 'Windows.old', '$WINDOWS.~BT', '$WINDOWS.~WS',
                             '$SysReset', 'node_modules', '.git', '.svn', '__pycache__', 'site-packages', 'WinSxS',
                             'Config.Msi', 'MSOCache', 'Recovery')
    # Folder PATH endings that are never entered (lower case, backslashes).
    ExcludePathEndings   = @('\program files\windowsapps', '\programdata\package cache', '\programdata\microsoft\windows defender',
                             '\appdata\local\microsoft\windowsapps', '\bitcoin\blocks', '\bitcoin\chainstate', '\bitcoin\indexes',
                             '\litecoin\blocks', '\litecoin\chainstate', '\dogecoin\blocks', '\dogecoin\chainstate',
                             '\ethereum\geth\chaindata', '\appdata\local\temp\cryptofinder')
    # Deep scan does not read file CONTENTS under these path parts (program files: slow and full of
    # false alarms). File NAMES there are still checked.
    ContentSkipPathParts = @('\program files\', '\program files (x86)\', '\programdata\', '\appdata\local\programs\',
                             '\appdata\local\microsoft\', '\appdata\roaming\microsoft\', '\windows\')
    # A folder called "Windows" directly on a drive root is skipped (system files).
    SkipRootWindowsDir   = $true
}

# ---- Known wallet / app data locations ----------------------------------------------
# Marker = a path fragment (lower case). A marker ending in '\' is a FOLDER: the whole folder is
# reported once and copied. A marker without a trailing '\' is a FILE path ending.
# Old drives and backups are covered too, because markers match anywhere in a path
# (e.g. D:\Old PC\Users\Ana\AppData\Roaming\Electrum\wallets\).
$script:KnownLocations = @(
    @{ Marker = '\bitcoin\wallets\';                     Name = 'Bitcoin Core / Bitcoin Knots wallets folder'; Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\bitcoin\testnet3\wallets\';            Name = 'Bitcoin Core testnet wallets folder';         Category = 'Wallet file';      Confidence = 'Low' }
    @{ Marker = '\electrum\wallets\';                    Name = 'Electrum wallets folder';                     Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\electrum-ltc\wallets\';                Name = 'Electrum-LTC wallets folder';                 Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\electroncash\wallets\';                Name = 'Electron Cash wallets folder';                Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\exodus\exodus.wallet\';                Name = 'Exodus wallet folder';                        Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\atomic\local storage\leveldb\';        Name = 'Atomic Wallet data';                          Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\walletwasabi\client\wallets\';         Name = 'Wasabi Wallet wallets folder';                Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\sparrow\wallets\';                     Name = 'Sparrow Wallet wallets folder';               Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\multibit\';                            Name = 'MultiBit Classic data folder';                Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\multibithd\';                          Name = 'MultiBit HD data folder';                     Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\litecoin\wallets\';                    Name = 'Litecoin Core wallets folder';                Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\dogecoin\wallets\';                    Name = 'Dogecoin Core wallets folder';                Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\dashcore\wallets\';                    Name = 'Dash Core wallets folder';                    Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\ethereum\keystore\';                   Name = 'Ethereum (geth/Mist) keystore folder';        Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\mycrypto\local storage\';              Name = 'MyCrypto desktop data';                       Category = 'Wallet file';      Confidence = 'Medium' }
    @{ Marker = '\myetherwallet\';                       Name = 'MyEtherWallet desktop data';                  Category = 'Wallet file';      Confidence = 'Medium' }
    @{ Marker = '\com.liberty.jaxx\indexeddb\';          Name = 'Jaxx Liberty wallet data';                    Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\jaxx\local storage\';                  Name = 'Jaxx (classic) wallet data';                  Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\coinomi\coinomi\wallets\';             Name = 'Coinomi wallets folder';                      Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\guarda\local storage\';                Name = 'Guarda desktop wallet data';                  Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\guarda\indexeddb\';                    Name = 'Guarda desktop wallet data';                  Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\ledger live\app.json';                 Name = 'Ledger Live accounts file (public info, helps identify accounts)'; Category = 'Wallet app data'; Confidence = 'Medium' }
    @{ Marker = '\@trezor\suite-desktop\indexeddb\';     Name = 'Trezor Suite data';                           Category = 'Wallet app data';  Confidence = 'Medium' }
    @{ Marker = '\monero\wallets\';                      Name = 'Monero GUI wallets folder';                   Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\daedalus mainnet\wallets\';            Name = 'Daedalus (Cardano) wallets folder';           Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\zcash\wallet.dat';                     Name = 'Zcash wallet file';                           Category = 'Wallet file';      Confidence = 'High' }
    @{ Marker = '\bither\';                              Name = 'Bither wallet data';                          Category = 'Wallet file';      Confidence = 'Medium' }
    @{ Marker = '\armory\';                              Name = 'Armory wallet data folder';                   Category = 'Wallet file';      Confidence = 'Medium' }
    @{ Marker = '\binance\local storage\';               Name = 'Binance desktop app data';                    Category = 'Exchange';         Confidence = 'Low' }
    # ---- password managers (local vaults / caches) ----
    @{ Marker = '\bitwarden\data.json';                  Name = 'Bitwarden desktop vault cache';               Category = 'Password manager'; Confidence = 'High' }
    @{ Marker = '\1password\data\';                      Name = '1Password local vault data';                  Category = 'Password manager'; Confidence = 'High' }
    @{ Marker = '\keepass\keepass.config.xml';           Name = 'KeePass settings (lists recently used databases)'; Category = 'Password manager'; Confidence = 'Medium' }
    @{ Marker = '\keepassxc\keepassxc.ini';              Name = 'KeePassXC settings (lists recently used databases)'; Category = 'Password manager'; Confidence = 'Medium' }
    @{ Marker = '\enpass\';                              Name = 'Enpass data folder';                          Category = 'Password manager'; Confidence = 'Medium' }
    @{ Marker = '\roboform\';                            Name = 'RoboForm data folder';                        Category = 'Password manager'; Confidence = 'Medium' }
    @{ Marker = '\safeincloud\';                         Name = 'SafeInCloud data folder';                     Category = 'Password manager'; Confidence = 'Medium' }
    @{ Marker = '\stickypassword\';                      Name = 'Sticky Password data folder';                 Category = 'Password manager'; Confidence = 'Medium' }
    @{ Marker = '\kaspersky password manager\';          Name = 'Kaspersky Password Manager data';             Category = 'Password manager'; Confidence = 'Medium' }
    @{ Marker = '\msecure\';                             Name = 'mSecure data folder';                         Category = 'Password manager'; Confidence = 'Medium' }
    @{ Marker = '\keeper\';                              Name = 'Keeper offline data';                         Category = 'Password manager'; Confidence = 'Low' }
    @{ Marker = '\dashlane\';                            Name = 'Dashlane data';                               Category = 'Password manager'; Confidence = 'Low' }
    @{ Marker = '\nordpass\';                            Name = 'NordPass data';                               Category = 'Password manager'; Confidence = 'Low' }
    @{ Marker = '\proton pass\';                         Name = 'Proton Pass data';                            Category = 'Password manager'; Confidence = 'Low' }
    @{ Marker = '\lastpass\';                            Name = 'LastPass data';                               Category = 'Password manager'; Confidence = 'Low' }
    @{ Marker = '\zoho vault\';                          Name = 'Zoho Vault data';                             Category = 'Password manager'; Confidence = 'Low' }
)

# ---- Browser extensions (Chrome Web Store IDs; Edge/Brave/Opera share most of them) ----
# Kind: Wallet or PasswordManager. Unknown extensions are also checked by their name.
$script:KnownExtensions = @(
    @{ Id = 'nkbihfbeogaeaoehlefnkodbefgpgknn'; Name = 'MetaMask';                Kind = 'Wallet' }
    @{ Id = 'ejbalbakoplchlghecdalmeeeajnimhm'; Name = 'MetaMask (Edge store)';   Kind = 'Wallet' }
    @{ Id = 'bfnaelmomeimhlpmgjnjophhpkkoljpa'; Name = 'Phantom';                 Kind = 'Wallet' }
    @{ Id = 'hnfanknocfeofbddgcijnmhnfnkdnaad'; Name = 'Coinbase Wallet';         Kind = 'Wallet' }
    @{ Id = 'egjidjbpglichdcondbcbdnbeeppgdph'; Name = 'Trust Wallet';            Kind = 'Wallet' }
    @{ Id = 'fhbohimaelbohpjbbldcngcnapndodjp'; Name = 'Binance Wallet';          Kind = 'Wallet' }
    @{ Id = 'aholpfdialjgjfhomihkjbmgjidlcdno'; Name = 'Exodus Web3 Wallet';      Kind = 'Wallet' }
    @{ Id = 'acmacodkjbdgmoleebolmdjonilkdbch'; Name = 'Rabby Wallet';            Kind = 'Wallet' }
    @{ Id = 'fnjhmkhhmkbjkkabndcnnogagogbneec'; Name = 'Ronin Wallet';            Kind = 'Wallet' }
    @{ Id = 'ibnejdfjmmkpcnlpebklmnkoeoihofec'; Name = 'TronLink';                Kind = 'Wallet' }
    @{ Id = 'dmkamcknogkgcdfhhbddcghachkejeap'; Name = 'Keplr';                   Kind = 'Wallet' }
    @{ Id = 'mcohilncbfahbmgdjkbpemcciiolgcge'; Name = 'OKX Wallet';              Kind = 'Wallet' }
    @{ Id = 'jiidiaalihmmhddjgbnbgdfflelocpak'; Name = 'Bitget Wallet';           Kind = 'Wallet' }
    @{ Id = 'bhhhlbepdkbapadjdnnojkbgioiodbic'; Name = 'Solflare';                Kind = 'Wallet' }
    @{ Id = 'aeachknmefphepccionboohckonoeemg'; Name = 'Coin98';                  Kind = 'Wallet' }
    @{ Id = 'afbcbjpbpfadlkmhmclhkeeodmamcflc'; Name = 'Math Wallet';             Kind = 'Wallet' }
    @{ Id = 'gojhcdgcpbpfigcaejpfhfegekdgiblk'; Name = 'Opera Crypto Wallet';     Kind = 'Wallet' }
    @{ Id = 'odbfpeeihdkbihmopkbjmoonfanlbfcl'; Name = 'Brave Crypto Wallets (legacy)'; Kind = 'Wallet' }
    @{ Id = 'aeblfdkhhhdcdjpifhhbdiojplfjncoa'; Name = '1Password';               Kind = 'PasswordManager' }
    @{ Id = 'nngceckbapebfimnlniiiahkandclblb'; Name = 'Bitwarden';               Kind = 'PasswordManager' }
    @{ Id = 'hdokiejnpimakedhajhdlcegeplioahd'; Name = 'LastPass';                Kind = 'PasswordManager' }
    @{ Id = 'fdjamakpfbbddfjaooikfcpapjohcfmg'; Name = 'Dashlane';                Kind = 'PasswordManager' }
    @{ Id = 'bfogiafebfohielmmehodmfbbebbbpei'; Name = 'Keeper';                  Kind = 'PasswordManager' }
    @{ Id = 'fooolghllnmhmmndgjiamiiodkpenpbb'; Name = 'NordPass';                Kind = 'PasswordManager' }
    @{ Id = 'ghmbeldphafepmbegfdlkpapadhbakde'; Name = 'Proton Pass';             Kind = 'PasswordManager' }
    @{ Id = 'pnlccmojcmeohlpggmfnbbiapkmbliob'; Name = 'RoboForm';                Kind = 'PasswordManager' }
    @{ Id = 'kmcfomidfpdkfieipokbalgegidffkal'; Name = 'Enpass';                  Kind = 'PasswordManager' }
)
# Firefox add-on IDs
$script:KnownFirefoxAddons = @(
    @{ Id = 'webextension@metamask.io';                 Name = 'MetaMask';      Kind = 'Wallet' }
    @{ Id = '{446900e4-71c2-419f-a6a7-df9c091e268b}';   Name = 'Bitwarden';     Kind = 'PasswordManager' }
    @{ Id = '{d634138d-c276-4fc8-924b-40a0ea21d284}';   Name = '1Password';     Kind = 'PasswordManager' }
    @{ Id = 'support@lastpass.com';                     Name = 'LastPass';      Kind = 'PasswordManager' }
    @{ Id = 'jid1-MnnxcxisBPnSXQ@jetpack';              Name = 'Privacy Badger (ignored)'; Kind = 'Ignore' }
)
# Extension / app names that look crypto or password-manager related (regex, case-insensitive)
$script:WalletNameRegex   = 'wallet|metamask|phantom|crypto|bitcoin|ethereum|web3|ledger|trezor|keplr|tronlink|solana|coinbase|binance|exodus|rabby|ronin|okx|bitget|coin98|electrum|monero|carteira'
$script:PwManagerNameRegex = '1password|bitwarden|lastpass|dashlane|keeper|nordpass|proton pass|roboform|enpass|keepass|password safe|psafe|sticky password|safeincloud|msecure|zoho vault|password manager|kaspersky password'

# ---- Exchanges and services (names searched in file names, file contents, browser history) ----
$script:Exchanges = @('Coinbase', 'Binance', 'Kraken', 'Bitstamp', 'Bitfinex', 'Gemini', 'KuCoin', 'OKX', 'OKEx', 'Bybit',
    'Mercado Bitcoin', 'MercadoBitcoin', 'Foxbit', 'NovaDAX', 'Blockchain.com', 'Blockchain.info', 'LocalBitcoins', 'Mt.Gox', 'MtGox',
    'Poloniex', 'Bittrex', 'Crypto.com', 'Huobi', 'HTX', 'Gate.io', 'Bitget', 'MEXC', 'Bitpanda', 'Bitso', 'Bitvavo', 'Uphold',
    'CEX.IO', 'Coinmama', 'Paxful', 'Bisq', 'HodlHodl', 'Swan Bitcoin', 'River Financial', 'BitPay', 'Luno', 'Nexo',
    'Celsius Network', 'BlockFi', 'FTX', 'Voyager Digital', 'Bitbank', 'BitcoinTrade', 'Braziliex', 'Walltime', 'Bitcoin Market', 'Coinext', 'BitPreco')

# Web domains: exchanges, wallets, explorers, password managers (used for browser history/bookmarks/saved logins).
$script:DomainGroups = @{
    'Exchange'         = @('coinbase.com', 'binance.com', 'binance.us', 'kraken.com', 'bitstamp.net', 'bitfinex.com', 'gemini.com',
                           'kucoin.com', 'okx.com', 'okex.com', 'bybit.com', 'mercadobitcoin.com.br', 'mercadobitcoin.net', 'foxbit.com.br',
                           'novadax.com.br', 'localbitcoins.com', 'mtgox.com', 'poloniex.com', 'bittrex.com', 'crypto.com', 'huobi.com',
                           'htx.com', 'gate.io', 'bitget.com', 'mexc.com', 'bitpanda.com', 'bitso.com', 'bitvavo.com', 'uphold.com',
                           'cex.io', 'coinmama.com', 'paxful.com', 'bisq.network', 'hodlhodl.com', 'strike.me', 'swanbitcoin.com',
                           'river.com', 'luno.com', 'nexo.com', 'nexo.io', 'celsius.network', 'blockfi.com', 'ftx.com', 'voyager.com',
                           'bitcointrade.com.br', 'braziliex.com', 'walltime.info', 'coinext.com.br', 'bitpreco.com', 'pro.coinbase.com')
    'Wallet site'      = @('blockchain.com', 'blockchain.info', 'electrum.org', 'bitcoin.org', 'bitcoincore.org', 'exodus.com', 'exodus.io',
                           'atomicwallet.io', 'wasabiwallet.io', 'sparrowwallet.com', 'ledger.com', 'trezor.io', 'metamask.io',
                           'myetherwallet.com', 'mycrypto.com', 'jaxx.io', 'coinomi.com', 'guarda.com', 'guarda.co', 'trustwallet.com',
                           'phantom.app', 'rabby.io', 'multibit.org', 'bitaddress.org', 'walletgenerator.net', 'iancoleman.io',
                           'keepkey.com', 'coldcard.com', 'blockstream.com', 'samouraiwallet.com', 'bluewallet.io', 'muun.com',
                           'breez.technology', 'phoenix.acinq.co', 'bitpay.com', 'mymonero.com', 'getmonero.org', 'daedaluswallet.io',
                           'armory.io', 'bitcoinarmory.com', 'bither.net', 'mycelium.com', 'unchained.com', 'keys.casa', 'nunchuk.io')
    'Block explorer'   = @('mempool.space', 'blockstream.info', 'blockchair.com', 'etherscan.io', 'bscscan.com', 'solscan.io',
                           'tronscan.org', 'btc.com', 'blockcypher.com', 'walletexplorer.com', 'oxt.me', 'bitinfocharts.com',
                           'live.blockcypher.com', 'explorer.btc.com', 'blockexplorer.com', 'polygonscan.com', 'arbiscan.io')
    'Password manager' = @('bitwarden.com', 'vault.bitwarden.com', 'lastpass.com', '1password.com', 'my.1password.com',
                           'dashlane.com', 'app.dashlane.com', 'keepersecurity.com', 'nordpass.com', 'pass.proton.me', 'roboform.com',
                           'enpass.io', 'keepass.info', 'keepassxc.org', 'zoho.com/vault', 'safeincloud.com', 'stickypassword.com')
}

# ---- Content keywords (Deep scan). Plain regex, case-insensitive. ----
$script:ContentKeywords = @(
    'seed phrase', 'seed words', 'recovery phrase', 'recovery words', 'secret recovery phrase', 'secret phrase', 'mnemonic',
    'backup phrase', 'private key', 'privkey', 'wallet password', 'wallet passphrase', 'passphrase', 'spending password',
    '25th word', '13th word', 'backup codes', 'recovery codes', '2fa', 'authenticator', 'xpub', 'wallet\.dat',
    'frase de recupera(\u00e7|c)(\u00e3|a)o', 'palavras de recupera(\u00e7|c)(\u00e3|a)o', 'frase semente', 'semente',
    'chave privada', 'senha da carteira', 'carteira bitcoin', 'carteira de bitcoin', 'c(\u00f3|o)digos? de backup', '24 palavras', '12 palavras'
)

# ---- File NAME rules (regex on the file name, case-insensitive). ----
# AnyExt = $true : applies to every file type. $false : only "document-like" file types (see DocLikeExtensions),
# so that e.g. bcrypt.dll or crypto.js inside programs are not reported.
$script:NameRules = @(
    @{ Regex = '^wallet\.dat$';                                       Category = 'Wallet file';       Confidence = 'High';   AnyExt = $true;  Reason = 'File named wallet.dat (Bitcoin Core / altcoin wallet)' }
    @{ Regex = '^(?!wallet\.dat$)wallet.*\.dat$|\.wallet\.dat$';                      Category = 'Wallet file';       Confidence = 'High';   AnyExt = $true;  Reason = 'Looks like a renamed/backup wallet.dat' }
    @{ Regex = '\.wallet$';                                           Category = 'Wallet file';       Confidence = 'Medium'; AnyExt = $true;  Reason = '.wallet file (MultiBit, Armory and others)' }
    @{ Regex = '^default_wallet(\.|$)';                               Category = 'Wallet file';       Confidence = 'High';   AnyExt = $true;  Reason = 'Electrum default wallet file name' }
    @{ Regex = '^electrum.*';                                         Category = 'Wallet file';       Confidence = 'Medium'; AnyExt = $false; Reason = 'File name starts with "electrum"' }
    @{ Regex = '^utc--\d{4}-\d{2}-\d{2}t';                            Category = 'Wallet file';       Confidence = 'High';   AnyExt = $true;  Reason = 'Ethereum keystore file (UTC--...)' }
    @{ Regex = '^keystore';                                           Category = 'Wallet file';       Confidence = 'Medium'; AnyExt = $true;  Reason = 'File name starts with "keystore"' }
    @{ Regex = '\.keys$';                                             Category = 'Wallet file';       Confidence = 'Low';    AnyExt = $true;  Reason = '.keys file (Monero wallet keys)' }
    @{ Regex = '\.(aes\.json|key\.json)$';                            Category = 'Wallet file';       Confidence = 'Medium'; AnyExt = $true;  Reason = 'Encrypted wallet/key backup name' }
    @{ Regex = 'seed|mnemonic|semente';                               Category = 'Seed phrase';       Confidence = 'Medium'; AnyExt = $false; Reason = 'File name mentions seed / mnemonic' }
    @{ Regex = 'recovery.?(phrase|words|seed|sheet|card)|backup.?(phrase|words|seed)|frase.?(de.?)?recupera|palavras'; Category = 'Seed phrase'; Confidence = 'Medium'; AnyExt = $false; Reason = 'File name mentions recovery phrase / words' }
    @{ Regex = 'priv(ate)?.?keys?|chave.?privada|paper.?wallet|(^|[^a-z])wif([^a-z]|$)';  Category = 'Private key';       Confidence = 'Medium'; AnyExt = $false; Reason = 'File name mentions private key / paper wallet' }
    @{ Regex = 'bitcoin|(^|[^a-z])btc([^a-z]|$)|satoshi';             Category = 'Keyword in name';   Confidence = 'Medium'; AnyExt = $false; Reason = 'File name mentions bitcoin / BTC' }
    @{ Regex = 'wallet|carteira';                                     Category = 'Keyword in name';   Confidence = 'Medium'; AnyExt = $false; Reason = 'File name mentions wallet / carteira' }
    @{ Regex = 'crypto|cripto|(^|[^a-z])(eth|ltc|xmr|doge|usdt)([^a-z]|$)|ethereum|litecoin|monero|blockchain'; Category = 'Keyword in name'; Confidence = 'Low'; AnyExt = $false; Reason = 'File name mentions crypto / a coin' }
    @{ Regex = 'ledger|trezor|keepkey|coldcard|exodus|metamask|jaxx|coinomi|armory|multibit|sparrow|wasabi|atomic.?wallet|trust.?wallet|phantom'; Category = 'Keyword in name'; Confidence = 'Medium'; AnyExt = $false; Reason = 'File name mentions a wallet app / hardware wallet' }
    @{ Regex = '\.(kdbx|kdb)$';                                       Category = 'Password manager';  Confidence = 'High';   AnyExt = $true;  Reason = 'KeePass password database' }
    @{ Regex = '\.(keyx)$';                                           Category = 'Password manager';  Confidence = 'High';   AnyExt = $true;  Reason = 'KeePass key file' }
    @{ Regex = '\.psafe3$';                                           Category = 'Password manager';  Confidence = 'High';   AnyExt = $true;  Reason = 'Password Safe database' }
    @{ Regex = '\.enpassdb$|^vault\.enpassdb';                        Category = 'Password manager';  Confidence = 'High';   AnyExt = $true;  Reason = 'Enpass vault' }
    @{ Regex = '\.1pux$|\.1pif$|^1password10\.sqlite$';               Category = 'Password manager';  Confidence = 'High';   AnyExt = $true;  Reason = '1Password export or local vault' }
    @{ Regex = '\.(rfp|rfo)$';                                        Category = 'Password manager';  Confidence = 'Medium'; AnyExt = $true;  Reason = 'RoboForm data file' }
    @{ Regex = 'emergency.?kit';                                      Category = 'Password manager';  Confidence = 'High';   AnyExt = $false; Reason = 'Looks like a 1Password Emergency Kit' }
    @{ Regex = '(^|[^a-z])(passwords?|senhas?|passwd|logins|credentials|bitwarden_export|lastpass|1password|keepass|dashlane|nordpass|vault)(?![a-z]).*\.(csv|json|xml|html?|txt|xlsx?|docx?)$'; Category = 'Password manager'; Confidence = 'Medium'; AnyExt = $true; Reason = 'Looks like a password list or password-manager export' }
    @{ Regex = '(2fa|two.?factor|backup.?codes?|recovery.?codes?|authenticator|codigos?.?(de.?)?backup)'; Category = '2FA / backup codes'; Confidence = 'Medium'; AnyExt = $false; Reason = 'File name mentions 2FA / backup codes' }
    @{ Regex = '\.(vhdx?|tibx?|mrimg|mrbak|vmdk|wim|v2i|gho|spf)$';   Category = 'Backup container';  Confidence = 'Low';    AnyExt = $true;  Reason = 'Disk image / backup archive: may contain wallets. Mount it (double-click a .vhd/.vhdx) and scan it again'; NoCopy = $true }
    @{ Regex = '\.(pst|ost|mbox)$';                                   Category = 'Mail store';        Confidence = 'Low';    AnyExt = $true;  Reason = 'Email mailbox file: search it in Outlook/Thunderbird for exchange or wallet emails'; NoCopy = $true }
)
# Exchange names in file names (built from $Exchanges): statements, exports, etc.
$script:ExchangeNameRegex = $null   # built at start-up

# Folder NAMES that are worth reporting (exact name match, case-insensitive)
$script:FolderNameRegex = '^(bitcoin|btc|crypto|cryptos|cripto|criptomoedas?|wallets?|carteiras?|seeds?|seed ?phrases?|mnemonics?|electrum|exodus|ledger ?live|trezor|metamask|chaves|keys|paper ?wallets?|cold ?storage|backup ?wallet)$'

# "Document-like" extensions for keyword name rules ('' = no extension)
$script:DocLikeExtensions = @('', '.txt', '.text', '.md', '.rtf', '.doc', '.docx', '.odt', '.pdf', '.xls', '.xlsx', '.ods', '.csv', '.tsv',
    '.json', '.xml', '.html', '.htm', '.png', '.jpg', '.jpeg', '.heic', '.heif', '.gif', '.bmp', '.tif', '.tiff', '.webp',
    '.zip', '.rar', '.7z', '.gz', '.tar', '.dat', '.wallet', '.key', '.keys', '.bak', '.old', '.backup', '.eml', '.msg',
    '.pages', '.numbers', '.one', '.kdbx', '.pptx', '.ppt', '.odp', '.log', '.ini', '.conf', '.cfg', '.asc', '.gpg', '.pgp',
    '.aes', '.enc', '.bin', '.db', '.sqlite', '.lnk', '.url', '.vcf', '.note', '.enex')

# Deep scan: how to read each extension
$script:TextExtensions   = @('.txt', '.text', '.md', '.csv', '.tsv', '.json', '.log', '.xml', '.html', '.htm', '.ini', '.cfg',
    '.conf', '.config', '.yaml', '.yml', '.eml', '.key', '.keys', '.asc', '.wallet', '.bak', '.old', '.backup', '.sql', '.note',
    '.enex', '.url', '.vcf', '.properties', '.list', '.lst', '.dat')
$script:ZipXmlExtensions = @('.docx', '.docm', '.xlsx', '.xlsm', '.pptx', '.odt', '.ods', '.odp')
$script:BinaryStringExtensions = @('.doc', '.xls', '.ppt', '.msg', '.wps', '.wpd', '.pages', '.numbers', '.one', '.bin', '')
$script:ArchiveExtensions = @('.zip', '.rar', '.7z')
# Files whose header is checked for wallet signatures (Bitcoin Core BDB/SQLite, Armory, MultiBit...)
$script:SignatureExtensionsFast = @('.dat', '.wallet', '.bak', '.old', '.backup')
$script:SignatureExtensionsDeep = @('.dat', '.wallet', '.bak', '.old', '.backup', '', '.db', '.sqlite', '.bin', '.bdb', '.json', '.tmp', '.copy')

# Browsers (relative to each user profile folder)
$script:BrowserDefinitions = @(
    @{ Name = 'Chrome';   Type = 'Chromium'; Rel = 'AppData\Local\Google\Chrome\User Data';                 RootIsProfile = $false }
    @{ Name = 'Edge';     Type = 'Chromium'; Rel = 'AppData\Local\Microsoft\Edge\User Data';                RootIsProfile = $false }
    @{ Name = 'Brave';    Type = 'Chromium'; Rel = 'AppData\Local\BraveSoftware\Brave-Browser\User Data';   RootIsProfile = $false }
    @{ Name = 'Vivaldi';  Type = 'Chromium'; Rel = 'AppData\Local\Vivaldi\User Data';                       RootIsProfile = $false }
    @{ Name = 'Chromium'; Type = 'Chromium'; Rel = 'AppData\Local\Chromium\User Data';                      RootIsProfile = $false }
    @{ Name = 'Opera';    Type = 'Chromium'; Rel = 'AppData\Roaming\Opera Software\Opera Stable';           RootIsProfile = $true }
    @{ Name = 'Opera GX'; Type = 'Chromium'; Rel = 'AppData\Roaming\Opera Software\Opera GX Stable';        RootIsProfile = $true }
    @{ Name = 'Firefox';  Type = 'Firefox';  Rel = 'AppData\Roaming\Mozilla\Firefox\Profiles';              RootIsProfile = $false }
)

# =====================================================================================
#  WORD LISTS (embedded, so the script works fully offline)
# =====================================================================================
# Official BIP39 English list (2048 words). Also used by Electrum 2.x+ seeds.
$script:Bip39English = @'
abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve
acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult
advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album
alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount
amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique
anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around
arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete
atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake
aware away awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner
bar barely bargain barrel base basic basket battle beach bean beauty because become beef before begin behave
behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird
birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat
body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass
brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush
bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter
buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe
canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual
cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal
certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest
chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil
claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth
cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine
come comfort comic common company concert conduct confirm congress connect consider control convince cook cool
copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle
craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch
crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard curious current curtain
curve cushion custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris
decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise
denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy
detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma
dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide
divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon
drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch
duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort
egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace
emerge emotion employ empower empty enable enact end endless endorse enemy energy enforce engage engine
enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase
erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example
excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect
expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame
family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal
fee feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find
fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip
float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork
fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost
frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage
garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant
gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue
goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape grass gravity
great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half
hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog
height hello helmet help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday hollow
home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred
hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image
imitate immense immune impact impose improve impulse inch include income increase index indicate indoor
industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane
insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory
jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk
just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife
knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn
lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens
leopard lesson letter level liar liberty library license life lift light like limb limit link lion liquid list
little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky
luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage
mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material
math matrix matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory
mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum
minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor
monkey monster month moon moral more morning mosquito mother motion motor mountain mouse move movie much
muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin narrow
nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news
next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now nuclear
number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer
office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option
orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside
oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper
parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear
peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano
picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate
play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position
possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty
prevent price pride primary print priority prison private prize problem process produce profit program project
promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy
purchase purity purpose purse push put puzzle pyramid quality quantum quarter question quick quit quiz quote
rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather
raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform
refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent
reopen repair repeat replace report require rescue resemble resist resource response result retire retreat
return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple
risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route
royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute same
sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene scheme school science
scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed
seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft
shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove
shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing
siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide
slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow soap soccer
social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source
south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split
spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage
stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool
story stove strategy street strike strong struggle student stuff stumble style subject submit subway success
such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise
surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol
symptom syrup system table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell
ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive
throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler
toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado
tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel
tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth
try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical ugly
umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown
unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless
usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor
venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village
vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage
wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel
weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width
wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood
wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra
zero zone zoo
'@ -split '\s+' | Where-Object { $_ }

# Official BIP39 Portuguese list (2048 words).
$script:Bip39Portuguese = @'
abacate abaixo abalar abater abduzir abelha aberto abismo abotoar abranger abreviar abrigar abrupto absinto
absoluto absurdo abutre acabado acalmar acampar acanhar acaso aceitar acelerar acenar acervo acessar acetona
achatar acidez acima acionado acirrar aclamar aclive acolhida acomodar acoplar acordar acumular acusador
adaptar adega adentro adepto adequar aderente adesivo adeus adiante aditivo adjetivo adjunto admirar adorar
adquirir adubo adverso advogado aeronave afastar aferir afetivo afinador afivelar aflito afluente afrontar
agachar agarrar agasalho agenciar agilizar agiota agitado agora agradar agreste agrupar aguardar agulha
ajoelhar ajudar ajustar alameda alarme alastrar alavanca albergue albino alcatra aldeia alecrim alegria
alertar alface alfinete algum alheio aliar alicate alienar alinhar aliviar almofada alocar alpiste alterar
altitude alucinar alugar aluno alusivo alvo amaciar amador amarelo amassar ambas ambiente ameixa amenizar
amido amistoso amizade amolador amontoar amoroso amostra amparar ampliar ampola anagrama analisar anarquia
anatomia andaime anel anexo angular animar anjo anomalia anotado ansioso anterior anuidade anunciar anzol
apagador apalpar apanhado apego apelido apertada apesar apetite apito aplauso aplicada apoio apontar aposta
aprendiz aprovar aquecer arame aranha arara arcada ardente areia arejar arenito aresta argiloso argola arma
arquivo arraial arrebate arriscar arroba arrumar arsenal arterial artigo arvoredo asfaltar asilado aspirar
assador assinar assoalho assunto astral atacado atadura atalho atarefar atear atender aterro ateu atingir
atirador ativo atoleiro atracar atrevido atriz atual atum auditor aumentar aura aurora autismo autoria autuar
avaliar avante avaria avental avesso aviador avisar avulso axila azarar azedo azeite azulejo babar babosa
bacalhau bacharel bacia bagagem baiano bailar baioneta bairro baixista bajular baleia baliza balsa banal
bandeira banho banir banquete barato barbado baronesa barraca barulho baseado bastante batata batedor batida
batom batucar baunilha beber beijo beirada beisebol beldade beleza belga beliscar bendito bengala benzer
berimbau berlinda berro besouro bexiga bezerro bico bicudo bienal bifocal bifurcar bigorna bilhete bimestre
bimotor biologia biombo biosfera bipolar birrento biscoito bisneto bispo bissexto bitola bizarro blindado
bloco bloquear boato bobagem bocado bocejo bochecha boicotar bolada boletim bolha bolo bombeiro bonde boneco
bonita borbulha borda boreal borracha bovino boxeador branco brasa braveza breu briga brilho brincar broa
brochura bronzear broto bruxo bucha budismo bufar bule buraco busca busto buzina cabana cabelo cabide cabo
cabrito cacau cacetada cachorro cacique cadastro cadeado cafezal caiaque caipira caixote cajado caju calafrio
calcular caldeira calibrar calmante calota camada cambista camisa camomila campanha camuflar canavial cancelar
caneta canguru canhoto canivete canoa cansado cantar canudo capacho capela capinar capotar capricho captador
capuz caracol carbono cardeal careca carimbar carneiro carpete carreira cartaz carvalho casaco casca casebre
castelo casulo catarata cativar caule causador cautelar cavalo caverna cebola cedilha cegonha celebrar celular
cenoura censo centeio cercar cerrado certeiro cerveja cetim cevada chacota chaleira chamado chapada charme
chatice chave chefe chegada cheiro cheque chicote chifre chinelo chocalho chover chumbo chutar chuva cicatriz
ciclone cidade cidreira ciente cigana cimento cinto cinza ciranda circuito cirurgia citar clareza clero clicar
clone clube coado coagir cobaia cobertor cobrar cocada coelho coentro coeso cogumelo coibir coifa coiote colar
coleira colher colidir colmeia colono coluna comando combinar comentar comitiva comover complexo comum concha
condor conectar confuso congelar conhecer conjugar consumir contrato convite cooperar copeiro copiador copo
coquetel coragem cordial corneta coronha corporal correio cortejo coruja corvo cosseno costela cotonete couro
couve covil cozinha cratera cravo creche credor creme crer crespo criada criminal crioulo crise criticar
crosta crua cruzeiro cubano cueca cuidado cujo culatra culminar culpar cultura cumprir cunhado cupido curativo
curral cursar curto cuspir custear cutelo damasco datar debater debitar deboche debulhar decalque decimal
declive decote decretar dedal dedicado deduzir defesa defumar degelo degrau degustar deitado deixar delator
delegado delinear delonga demanda demitir demolido dentista depenado depilar depois depressa depurar deriva
derramar desafio desbotar descanso desenho desfiado desgaste desigual deslize desmamar desova despesa destaque
desviar detalhar detentor detonar detrito deusa dever devido devotado dezena diagrama dialeto didata difuso
digitar dilatado diluente diminuir dinastia dinheiro diocese direto discreta disfarce disparo disquete
dissipar distante ditador diurno diverso divisor divulgar dizer dobrador dolorido domador dominado donativo
donzela dormente dorsal dosagem dourado doutor drenagem drible drogaria duelar duende dueto duplo duquesa
durante duvidoso eclodir ecoar ecologia edificar edital educado efeito efetivar ejetar elaborar eleger eleitor
elenco elevador eliminar elogiar embargo embolado embrulho embutido emenda emergir emissor empatia empenho
empinado empolgar emprego empurrar emulador encaixe encenado enchente encontro endeusar endossar enfaixar
enfeite enfim engajado engenho englobar engomado engraxar enguia enjoar enlatar enquanto enraizar enrolado
enrugar ensaio enseada ensino ensopado entanto enteado entidade entortar entrada entulho envergar enviado
envolver enxame enxerto enxofre enxuto epiderme equipar ereto erguido errata erva ervilha esbanjar esbelto
escama escola escrita escuta esfinge esfolar esfregar esfumado esgrima esmalte espanto espelho espiga esponja
espreita espumar esquerda estaca esteira esticar estofado estrela estudo esvaziar etanol etiqueta euforia
europeu evacuar evaporar evasivo eventual evidente evoluir exagero exalar examinar exato exausto excesso
excitar exclamar executar exemplo exibir exigente exonerar expandir expelir expirar explanar exposto expresso
expulsar externo extinto extrato fabricar fabuloso faceta facial fada fadiga faixa falar falta familiar
fandango fanfarra fantoche fardado farelo farinha farofa farpa fartura fatia fator favorita faxina fazenda
fechado feijoada feirante felino feminino fenda feno fera feriado ferrugem ferver festejar fetal feudal fiapo
fibrose ficar ficheiro figurado fileira filho filme filtrar firmeza fisgada fissura fita fivela fixador fixo
flacidez flamingo flanela flechada flora flutuar fluxo focal focinho fofocar fogo foguete foice folgado
folheto forjar formiga forno forte fosco fossa fragata fralda frango frasco fraterno freira frente fretar
frieza friso fritura fronha frustrar fruteira fugir fulano fuligem fundar fungo funil furador furioso futebol
gabarito gabinete gado gaiato gaiola gaivota galega galho galinha galocha ganhar garagem garfo gargalo garimpo
garoupa garrafa gasoduto gasto gata gatilho gaveta gazela gelado geleia gelo gemada gemer gemido generoso
gengiva genial genoma genro geologia gerador germinar gesso gestor ginasta gincana gingado girafa girino
glacial glicose global glorioso goela goiaba golfe golpear gordura gorjeta gorro gostoso goteira governar
gracejo gradual grafite gralha grampo granada gratuito graveto graxa grego grelhar greve grilo grisalho
gritaria grosso grotesco grudado grunhido gruta guache guarani guaxinim guerrear guiar guincho guisado gula
guloso guru habitar harmonia haste haver hectare herdar heresia hesitar hiato hibernar hidratar hiena hino
hipismo hipnose hipoteca hoje holofote homem honesto honrado hormonal hospedar humorado iate ideia idoso
ignorado igreja iguana ileso ilha iludido iluminar ilustrar imagem imediato imenso imersivo iminente imitador
imortal impacto impedir implante impor imprensa impune imunizar inalador inapto inativo incenso inchar incidir
incluir incolor indeciso indireto indutor ineficaz inerente infantil infestar infinito inflamar informal
infrator ingerir inibido inicial inimigo injetar inocente inodoro inovador inox inquieto inscrito inseto
insistir inspetor instalar insulto intacto integral intimar intocado intriga invasor inverno invicto invocar
iogurte iraniano ironizar irreal irritado isca isento isolado isqueiro italiano janeiro jangada janta jararaca
jardim jarro jasmim jato javali jazida jejum joaninha joelhada jogador joia jornal jorrar jovem juba judeu
judoca juiz julgador julho jurado jurista juro justa labareda laboral lacre lactante ladrilho lagarta lagoa
laje lamber lamentar laminar lampejo lanche lapidar lapso laranja lareira largura lasanha lastro lateral
latido lavanda lavoura lavrador laxante lazer lealdade lebre legado legendar legista leigo leiloar leitura
lembrete leme lenhador lentilha leoa lesma leste letivo letreiro levar leveza levitar liberal libido liderar
ligar ligeiro limitar limoeiro limpador linda linear linhagem liquidez listagem lisura litoral livro lixa
lixeira locador locutor lojista lombo lona longe lontra lorde lotado loteria loucura lousa louvar luar lucidez
lucro luneta lustre lutador luva macaco macete machado macio madeira madrinha magnata magreza maior mais
malandro malha malote maluco mamilo mamoeiro mamute manada mancha mandato manequim manhoso manivela manobrar
mansa manter manusear mapeado maquinar marcador maresia marfim margem marinho marmita maroto marquise marreco
martelo marujo mascote masmorra massagem mastigar matagal materno matinal matutar maxilar medalha medida
medusa megafone meiga melancia melhor membro memorial menino menos mensagem mental merecer mergulho mesada
mesclar mesmo mesquita mestre metade meteoro metragem mexer mexicano micro migalha migrar milagre milenar
milhar mimado minerar minhoca ministro minoria miolo mirante mirtilo misturar mocidade moderno modular moeda
moer moinho moita moldura moleza molho molinete molusco montanha moqueca morango morcego mordomo morena
mosaico mosquete mostarda motel motim moto motriz muda muito mulata mulher multar mundial munido muralha
murcho muscular museu musical nacional nadador naja namoro narina narrado nascer nativa natureza navalha
navegar navio neblina nebuloso negativa negociar negrito nervoso neta neural nevasca nevoeiro ninar ninho
nitidez nivelar nobreza noite noiva nomear nominal nordeste nortear notar noticiar noturno novelo novilho novo
nublado nudez numeral nupcial nutrir nuvem obcecado obedecer objetivo obrigado obscuro obstetra obter obturar
ocidente ocioso ocorrer oculista ocupado ofegante ofensiva oferenda oficina ofuscado ogiva olaria oleoso olhar
oliveira ombro omelete omisso omitir ondulado oneroso ontem opcional operador oponente oportuno oposto orar
orbitar ordem ordinal orfanato orgasmo orgulho oriental origem oriundo orla ortodoxo orvalho oscilar ossada
osso ostentar otimismo ousadia outono outubro ouvido ovelha ovular oxidar oxigenar pacato paciente pacote
pactuar padaria padrinho pagar pagode painel pairar paisagem palavra palestra palheta palito palmada palpitar
pancada panela panfleto panqueca pantanal papagaio papelada papiro parafina parcial pardal parede partida
pasmo passado pastel patamar patente patinar patrono paulada pausar peculiar pedalar pedestre pediatra pedra
pegada peitoral peixe pele pelicano penca pendurar peneira penhasco pensador pente perceber perfeito pergunta
perito permitir perna perplexo persiana pertence peruca pescado pesquisa pessoa petiscar piada picado piedade
pigmento pilastra pilhado pilotar pimenta pincel pinguim pinha pinote pintar pioneiro pipoca piquete piranha
pires pirueta piscar pistola pitanga pivete planta plaqueta platina plebeu plumagem pluvial pneu poda poeira
poetisa polegada policiar poluente polvilho pomar pomba ponderar pontaria populoso porta possuir postal pote
poupar pouso povoar praia prancha prato praxe prece predador prefeito premiar prensar preparar presilha
pretexto prevenir prezar primata princesa prisma privado processo produto profeta proibido projeto prometer
propagar prosa protetor provador publicar pudim pular pulmonar pulseira punhal punir pupilo pureza puxador
quadra quantia quarto quase quebrar queda queijo quente querido quimono quina quiosque rabanada rabisco rachar
racionar radial raiar rainha raio raiva rajada ralado ramal ranger ranhura rapadura rapel rapidez raposa
raquete raridade rasante rascunho rasgar raspador rasteira rasurar ratazana ratoeira realeza reanimar reaver
rebaixar rebelde rebolar recado recente recheio recibo recordar recrutar recuar rede redimir redonda reduzida
reenvio refinar refletir refogar refresco refugiar regalia regime regra reinado reitor rejeitar relativo
remador remendo remorso renovado reparo repelir repleto repolho represa repudiar requerer resenha resfriar
resgatar residir resolver respeito ressaca restante resumir retalho reter retirar retomada retratar revelar
revisor revolta riacho rica rigidez rigoroso rimar ringue risada risco risonho robalo rochedo rodada rodeio
rodovia roedor roleta romano roncar rosado roseira rosto rota roteiro rotina rotular rouco roupa roxo rubro
rugido rugoso ruivo rumo rupestre russo sabor saciar sacola sacudir sadio safira saga sagrada saibro salada
saleiro salgado saliva salpicar salsicha saltar salvador sambar samurai sanar sanfona sangue sanidade sapato
sarda sargento sarjeta saturar saudade saxofone sazonal secar secular seda sedento sediado sedoso sedutor
segmento segredo segundo seiva seleto selvagem semanal semente senador senhor sensual sentado separado sereia
seringa serra servo setembro setor sigilo silhueta silicone simetria simpatia simular sinal sincero singular
sinopse sintonia sirene siri situado soberano sobra socorro sogro soja solda soletrar solteiro sombrio sonata
sondar sonegar sonhador sono soprano soquete sorrir sorteio sossego sotaque soterrar sovado sozinho suavizar
subida submerso subsolo subtrair sucata sucesso suco sudeste sufixo sugador sugerir sujeito sulfato sumir suor
superior suplicar suposto suprimir surdina surfista surpresa surreal surtir suspiro sustento tabela tablete
tabuada tacho tagarela talher talo talvez tamanho tamborim tampa tangente tanto tapar tapioca tardio tarefa
tarja tarraxa tatuagem taurino taxativo taxista teatral tecer tecido teclado tedioso teia teimar telefone
telhado tempero tenente tensor tentar termal terno terreno tese tesoura testado teto textura texugo tiara
tigela tijolo timbrar timidez tingido tinteiro tiragem titular toalha tocha tolerar tolice tomada tomilho
tonel tontura topete tora torcido torneio torque torrada torto tostar touca toupeira toxina trabalho tracejar
tradutor trafegar trajeto trama trancar trapo traseiro tratador travar treino tremer trepidar trevo triagem
tribo triciclo tridente trilogia trindade triplo triturar triunfal trocar trombeta trova trunfo truque tubular
tucano tudo tulipa tupi turbo turma turquesa tutelar tutorial uivar umbigo unha unidade uniforme urologia urso
urtiga urubu usado usina usufruir vacina vadiar vagaroso vaidoso vala valente validade valores vantagem
vaqueiro varanda vareta varrer vascular vasilha vassoura vazar vazio veado vedar vegetar veicular veleiro
velhice veludo vencedor vendaval venerar ventre verbal verdade vereador vergonha vermelho verniz versar
vertente vespa vestido vetorial viaduto viagem viajar viatura vibrador videira vidraria viela viga vigente
vigiar vigorar vilarejo vinco vinheta vinil violeta virada virtude visitar visto vitral viveiro vizinho voador
voar vogal volante voleibol voltagem volumoso vontade vulto vuvuzela xadrez xarope xeque xeretar xerife xingar
zangado zarpar zebu zelador zombar zoologia zumbido
'@ -split '\s+' | Where-Object { $_ }

# Old Electrum (1.x, 2011-2014) seed word list (1626 words).
$script:OldElectrumWords = @'
like just love know never want time out there make look eye down only think heart back then into about more
away still them take thing even through long always world too friend tell try hand thought over here other
need smile again much cry been night ever little said end some those around mind people girl leave dream left
turn myself give nothing really off before something find walk wish good once place ask stop keep watch seem
everything wait got yet made remember start alone run hope maybe believe body hate after close talk stand own
each hurt help home god soul new many two inside should true first fear mean better play another gone change
use wonder someone hair cold open best any behind happen water dark laugh stay forever name work show sky
break came deep door put black together upon happy such great white matter fill past please burn cause enough
touch moment soon voice scream anything stare sound red everyone hide kiss truth death beautiful mine blood
broken very pass next forget tree wrong air mother understand lip hit wall memory sleep free high realize
school might skin sweet perfect blue kill breath dance against fly between grow strong under listen bring
sometimes speak pull person become family begin ground real small father sure feet rest young finally land
across today different guy line fire reason reach second slowly write eat smell mouth step learn three floor
promise breathe darkness push earth guess save song above along both color house almost sorry anymore brother
okay dear game fade already apart warm beauty heard notice question shine began piece whole shadow secret
street within finger point morning whisper child moon green story glass kid silence since soft yourself empty
shall angel answer baby bright dad path worry hour drop follow power war half flow heaven act chance fact
least tired children near quite afraid rise sea taste window cover nice trust lot sad cool force peace return
blind easy ready roll rose drive held music beneath hang mom paint emotion quiet clear cloud few pretty bird
outside paper picture front rock simple anyone meant reality road sense waste bit leaf thank happiness meet
men smoke truly decide self age book form alive carry escape damn instead able ice minute throw catch leg ring
course goodbye lead poem sick corner desire known problem remind shoulder suppose toward wave drink jump woman
pretend sister week human joy crack grey pray surprise dry knee less search bleed caught clean embrace future
king son sorrow chest hug remain sat worth blow daddy final parent tight also create lonely safe cross dress
evil silent bone fate perhaps anger class scar snow tiny tonight continue control dog edge mirror month
suddenly comfort given loud quickly gaze plan rush stone town battle ignore spirit stood stupid yours brown
build dust hey kept pay phone twist although ball beyond hidden nose taken fail float pure somehow wash wrap
angry cheek creature forgotten heat rip single space special weak whatever yell anyway blame job choose
country curse drift echo figure grew laughter neck suffer worse yeah disappear foot forward knife mess
somewhere stomach storm beg idea lift offer breeze field five often simply stuck win allow confuse enjoy
except flower seek strength calm grin gun heavy hill large ocean shoe sigh straight summer tongue accept crazy
everyday exist grass mistake sent shut surround table ache brain destroy heal nature shout sign stain choice
doubt glance glow mountain queen stranger throat tomorrow city either fish flame rather shape spin spread ash
distance finish image imagine important nobody shatter warmth became feed flesh funny lust shirt trouble
yellow attention bare bite money protect amaze appear born choke completely daughter fresh friendship gentle
probably six deserve expect grab middle nightmare river thousand weight worst wound barely bottle cream regret
relationship stick test crush endless fault itself rule spill art circle join kick mask master passion quick
raise smooth unless wander actually broke chair deal favorite gift note number sweat box chill clothes lady
mark park poor sadness tie animal belong brush consume dawn forest innocent pen pride stream thick clay
complete count draw faith press silver struggle surface taught teach wet bless chase climb enter letter melt
metal movie stretch swing vision wife beside crash forgot guide haunt joke knock plant pour prove reveal steal
stuff trip wood wrist bother bottom crawl crowd fix forgive frown grace loose lucky party release surely
survive teacher gently grip speed suicide travel treat vein written cage chain conversation date enemy however
interest million page pink proud sway themselves winter church cruel cup demon experience freedom pair pop
purpose respect shoot softly state strange bar birth curl dirt excuse lord lovely monster order pack pants
pool scene seven shame slide ugly among blade blonde closet creek deny drug eternity gain grade handle key
linger pale prepare swallow swim tremble wheel won cast cigarette claim college direction dirty gather ghost
hundred loss lung orange present swear swirl twice wild bitter blanket doctor everywhere flash grown knowledge
numb pressure radio repeat ruin spend unknown buy clock devil early false fantasy pound precious refuse sheet
teeth welcome add ahead block bury caress content depth despite distant marry purple threw whenever bomb dull
easily grasp hospital innocence normal receive reply rhyme shade someday sword toe visit asleep bought center
consider flat hero history ink insane muscle mystery pocket reflection shove silently smart soldier spot
stress train type view whether bus energy explain holy hunger inch magic mix noise nowhere prayer presence
shock snap spider study thunder trail admit agree bag bang bound butterfly cute exactly explode familiar fold
further pierce reflect scent selfish sharp sink spring stumble universe weep women wonderful action ancient
attempt avoid birthday branch chocolate core depress drunk especially focus fruit honest match palm perfectly
pillow pity poison roar shift slightly thump truck tune twenty unable wipe wrote coat constant dinner drove
egg eternal flight flood frame freak gasp glad hollow motion peer plastic root screen season sting strike team
unlike victim volume warn weird attack await awake built charm crave despair fought grant grief horse limit
message ripple sanity scatter serve split string trick annoy blur boat brave clearly cling connect fist forth
imagination iron jock judge lesson milk misery nail naked ourselves poet possible princess sail size snake
society stroke torture toss trace wise bloom bullet cell check cost darling during footstep fragile hallway
hardly horizon invisible journey midnight mud nod pause relax shiver sudden value youth abuse admire blink
breast bruise constantly couple creep curve difference dumb emptiness gotta honor plain planet recall rub ship
slam soar somebody tightly weather adore approach bond bread burst candle coffee cousin crime desert flutter
frozen grand heel hello language level movement pleasure powerful random rhythm settle silly slap sort spoken
steel threaten tumble upset aside awkward bee blank board button card carefully complain crap deeply discover
drag dread effort entire fairy giant gotten greet illusion jeans leap liquid march mend nervous nine replace
rope spine stole terror accident apple balance boom childhood collect demand depression eventually faint glare
goal group honey kitchen laid limb machine mere mold murder nerve painful poetry prince rabbit shelter shore
shower soothe stair steady sunlight tangle tease treasure uncle begun bliss canvas cheer claw clutch commit
crimson crystal delight doll existence express fog football gay goose guard hatred illuminate mass math mourn
rich rough skip stir student style support thorn tough yard yearn yesterday advice appreciate autumn bank beam
bowl capture carve collapse confusion creation dove feather girlfriend glory government harsh hop inner loser
moonlight neighbor neither peach pig praise screw shield shimmer sneak stab subject throughout thrown tower
twirl wow army arrive bathroom bump cease cookie couch courage dim guilt howl hum husband insult led lunch
mock mostly natural nearly needle nerd peaceful perfection pile price remove roam sanctuary serious shiny
shook sob stolen tap vain void warrior wrinkle affection apologize blossom bounce bridge cheap crumble
decision descend desperately dig dot flip frighten heartbeat huge lazy lick odd opinion process puzzle quietly
retreat score sentence separate situation skill soak square stray taint task tide underneath veil whistle
anywhere bedroom bid bloody burden careful compare concern curtain decay defeat describe double dreamer driver
dwell evening flare flicker grandma guitar harm horrible hungry indeed lace melody monkey nation object
obviously rainbow salt scratch shown shy stage stun third tickle useless weakness worship worthless afternoon
beard boyfriend bubble busy certain chin concrete desk diamond doom drawn due felicity freeze frost garden
glide harmony hopefully hunt jealous lightning mama mercy peel physical position pulse punch quit rant respond
salty sane satisfy savior sheep slept social sport tuck utter valley wolf aim alas alter arrow awaken beaten
belief brand ceiling cheese clue confidence connection daily disguise eager erase essence everytime expression
fan flag flirt foul fur giggle glorious ignorance law lifeless measure mighty muse north opposite paradise
patience patient pencil petal plate ponder possibly practice slice spell stock strife strip suffocate suit
tender tool trade velvet verse waist witch aunt bench bold cap certainly click companion creator dart delicate
determine dish dragon drama drum dude everybody feast forehead former fright fully gas hook hurl invite juice
manage moral possess raw rebel royal scale scary several slight stubborn swell talent tea terrible thread
torment trickle usually vast violence weave acid agony ashamed awe belly blend blush character cheat common
company coward creak danger deadly defense define depend desperate destination dew duck dusty embarrass engine
example explore foe freely frustrate generation glove guilty health hurry idiot impossible inhale jaw kingdom
mention mist moan mumble mutter observe ode pathetic pattern pie prefer puff rape rare revenge rude scrape
spiral squeeze strain sunset suspend sympathy thigh throne total unseen weapon weary
'@ -split '\s+' | Where-Object { $_ }

# =====================================================================================
#  STATE + START-UP
# =====================================================================================
$script:IsWin = ([IO.Path]::DirectorySeparatorChar -eq '\')
$script:IsCore = ($PSVersionTable.PSEdition -eq 'Core')
$script:Latin1 = [Text.Encoding]::GetEncoding(28591)

function Initialize-CryptoFinderData {
    # Builds lookup tables and compiled regexes from the CONFIG section. Safe to call more than once.
    # Windows PowerShell 5.1 does not load the ZIP classes by default.
    try { Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop } catch { $null = $_ }
    $opts = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'

    $script:Bip39Index = @{}
    for ($i = 0; $i -lt $script:Bip39English.Count; $i++) { $script:Bip39Index[$script:Bip39English[$i]] = $i }
    $script:Bip39PtIndex = @{}
    for ($i = 0; $i -lt $script:Bip39Portuguese.Count; $i++) { $script:Bip39PtIndex[$script:Bip39Portuguese[$i]] = $i }
    $script:OldElectrumSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($w in $script:OldElectrumWords) { [void]$script:OldElectrumSet.Add($w) }

    # Fast pre-filter: 10+ words of 3-8 letters separated only by spaces, new lines, numbers or
    # punctuation (all BIP39 words are 3-8 letters). Each candidate is then checked word by word.
    $sep = '[\s\d.,;:)(\[\]\-_/|#*"''=]+'
    $script:SeedCandidateRegex = New-Object Text.RegularExpressions.Regex ("(?<![A-Za-z\u00c0-\u00ff])(?:[A-Za-z]{3,8}$sep){9,}[A-Za-z]{3,8}(?![A-Za-z\u00c0-\u00ff])", [Text.RegularExpressions.RegexOptions]::CultureInvariant)
    # A line made of exactly 12 lower-case words (old Electrum seeds are written like this)
    $script:TwelveWordLineRegex = New-Object Text.RegularExpressions.Regex ('(?m)^[ \t]*(?:[a-z]+[ \t]+){11}[a-z]+[ \t]*\r?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

    # Keys, addresses and other patterns
    $b58 = '[1-9A-HJ-NP-Za-km-z]'
    $script:RxWif      = New-Object Text.RegularExpressions.Regex ("(?<![1-9A-HJ-NP-Za-km-z])(?:5[HJK]$b58{49}|[KL]$b58{51})(?![1-9A-HJ-NP-Za-km-z])")
    $script:RxExtKey   = New-Object Text.RegularExpressions.Regex ("(?<![1-9A-HJ-NP-Za-km-z])(?:[xyztuvYZUV]prv|[xyztuvYZUV]pub)$b58{100,112}(?![1-9A-HJ-NP-Za-km-z])")
    $script:RxBtcLegacy = New-Object Text.RegularExpressions.Regex ("(?<![1-9A-HJ-NP-Za-km-z])[13]$b58{25,34}(?![1-9A-HJ-NP-Za-km-z])")
    $script:RxBech32   = New-Object Text.RegularExpressions.Regex ('(?<![a-z0-9])bc1[ac-hj-np-z02-9]{11,71}(?![a-z0-9])', $opts)
    $script:RxEth      = New-Object Text.RegularExpressions.Regex ('(?<![0-9a-zA-Z])0x[0-9a-fA-F]{40}(?![0-9a-zA-Z])')
    $script:RxHex64    = New-Object Text.RegularExpressions.Regex ('(?<![0-9a-zA-Z])(?:0x)?[0-9a-fA-F]{64}(?![0-9a-zA-Z])')
    $script:RxOtpAuth  = New-Object Text.RegularExpressions.Regex ('otpauth://[a-z]+/[^\s"''<>]{3,300}', $opts)
    $script:RxKeyWordNear = New-Object Text.RegularExpressions.Regex ('priv|secret|key|chave|wallet|carteira|wif', $opts)
    $script:RxPwExportHeader = New-Object Text.RegularExpressions.Regex ('^\W{0,3}(url|name|title|origin|login_uri|website|account|nome)\W{0,3}[,;\t].{0,200}(username|login_username|user|email|login|usuario)\W{0,3}[,;\t].{0,200}(password|login_password|pass|senha)', ($opts -bor [Text.RegularExpressions.RegexOptions]::Multiline))

    $kw = ($script:ContentKeywords) -join '|'
    $script:RxKeywords = New-Object Text.RegularExpressions.Regex ("(?<![a-z])(?:$kw)(?![a-z])", $opts)
    # Case-sensitive in file contents ("Kraken", "KRAKEN"), so ordinary words are not counted
    $exVariants = @($script:Exchanges | ForEach-Object { [regex]::Escape($_); [regex]::Escape($_.ToUpperInvariant()) } | Select-Object -Unique) -join '|'
    $script:RxExchanges = New-Object Text.RegularExpressions.Regex ("(?<![A-Za-z0-9])(?:$exVariants)(?![A-Za-z0-9])", [Text.RegularExpressions.RegexOptions]::CultureInvariant)
    $exName = ($script:Exchanges | ForEach-Object { [regex]::Escape(($_ -replace '[ .]', '')) -replace '\\ ', '' }) -join '|'
    $script:ExchangeNameRegex = New-Object Text.RegularExpressions.Regex ("(?:$exName)", $opts)

    # File-name rules
    $script:CompiledNameRules = @()
    $all = @()
    foreach ($r in $script:NameRules) {
        $script:CompiledNameRules += , @{ Rx = (New-Object Text.RegularExpressions.Regex ($r.Regex, $opts)); Rule = $r }
        $all += "(?:$($r.Regex))"
    }
    $all += "(?:$exName)"
    $script:NameQuickRegex = New-Object Text.RegularExpressions.Regex (($all -join '|'), ($opts -bor [Text.RegularExpressions.RegexOptions]::Compiled))
    $script:FolderNameRx = New-Object Text.RegularExpressions.Regex ($script:FolderNameRegex, $opts)

    # Domains
    $script:DomainCategory = @{}
    $doms = @()
    foreach ($g in $script:DomainGroups.Keys) {
        foreach ($d in $script:DomainGroups[$g]) { $script:DomainCategory[$d.ToLowerInvariant()] = $g; $doms += [regex]::Escape($d) }
    }
    $script:RxCryptoUrl = New-Object Text.RegularExpressions.Regex ("^[a-z\-]+://(?:[a-z0-9\-]+\.)*(?<d>$($doms -join '|'))(?=[/:?#]|$)", $opts)
    $script:RxCryptoUrlKeyword = New-Object Text.RegularExpressions.Regex ('bitcoin|crypto|wallet|metamask|seed.?phrase|mnemonic|electrum|ethereum|blockchain|carteira|cripto|coinbase|binance|ledger|trezor|exodus|private.?key|chave.?privada', $opts)
    $script:RxWalletName = New-Object Text.RegularExpressions.Regex ($script:WalletNameRegex, $opts)
    $script:RxPwManagerName = New-Object Text.RegularExpressions.Regex ($script:PwManagerNameRegex, $opts)

    # Lookup sets
    $script:DocLikeSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($e in $script:DocLikeExtensions) { [void]$script:DocLikeSet.Add($e) }
    $script:ExcludeNameSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($e in $script:Config.ExcludeDirNames) { [void]$script:ExcludeNameSet.Add($e) }
    $script:ExtById = @{}
    foreach ($e in $script:KnownExtensions) { $script:ExtById[$e.Id] = $e }

    # Extension-data markers so that wallet extensions are also found on OLD drives / backups
    $script:AllMarkers = @()
    foreach ($k in $script:KnownLocations) { $script:AllMarkers += , $k }
    foreach ($e in $script:KnownExtensions) {
        $cat = 'Browser extension'
        $conf = 'High'
        if ($e.Kind -eq 'PasswordManager') { $cat = 'Password manager'; $conf = 'Medium' }
        $script:AllMarkers += , @{ Marker = "\local extension settings\$($e.Id)\"; Name = "$($e.Name) browser extension data (vault)"; Category = $cat; Confidence = $conf }
        $script:AllMarkers += , @{ Marker = "\indexeddb\chrome-extension_$($e.Id)_0.indexeddb.leveldb\"; Name = "$($e.Name) browser extension data (IndexedDB)"; Category = $cat; Confidence = $conf }
    }
    $script:FolderMarkers = @($script:AllMarkers | Where-Object { $_.Marker.EndsWith('\') })
    $script:FileMarkerLeafSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($m in ($script:AllMarkers | Where-Object { -not $_.Marker.EndsWith('\') })) { [void]$script:FileMarkerLeafSet.Add(($m.Marker -split '\\')[-1]) }
    $script:FastExtSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($e in ($script:SignatureExtensionsFast + $script:ArchiveExtensions)) { [void]$script:FastExtSet.Add($e) }
    $script:FileMarkers = @($script:AllMarkers | Where-Object { -not $_.Marker.EndsWith('\') })
}

function Initialize-ScanState {
    param([string]$OutputDir, [string]$Mode = 'Fast')
    $script:State = [ordered]@{
        OutputDir        = $OutputDir
        Mode             = $Mode
        StartTime        = Get-Date
        EndTime          = $null
        Segment          = ''
        CurrentFolder    = ''
        Files            = [long]0
        Folders          = [long]0
        Errors           = New-Object 'System.Collections.Generic.List[object]'
        ErrorCount       = 0
        Roots            = New-Object 'System.Collections.Generic.List[object]'
        Browsers         = New-Object 'System.Collections.Generic.List[object]'
        StopRequested    = $false
        SkipRoot         = $false
        Partial          = $false
        ReportWritten    = $false
        CopyEnabled      = $true
        CopyAsked        = $false
        CopiedBytes      = [long]0
        CopiedFiles      = 0
        CopiedFolders    = New-Object 'System.Collections.Generic.List[object]'
        CopiedMap        = @{}
        IncludePlaceholders = $false
        CloudRoots       = New-Object 'System.Collections.Generic.List[string]'
        ExcludedFull     = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        SevenZip         = $null
        SevenZipMissingCount = 0
        Settings         = [ordered]@{}
        LastProgress     = [Diagnostics.Stopwatch]::StartNew()
        KeyCheckCounter  = 0
        Interactive      = $false
        SqliteOk         = $null
        MarkerSeen       = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        FolderNameSeen   = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        TempDir          = ''
        MaxContentBytes  = [long]$script:Config.MaxContentMB * 1MB
    }
    $script:Findings = New-Object 'System.Collections.Generic.List[object]'
    $script:FindingKeys = New-Object 'System.Collections.Generic.HashSet[string]'
    $script:LogWriter = $null
}

# =====================================================================================
#  SMALL HELPERS (console, log, paths)
# =====================================================================================
function Write-CFLog {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($null -ne $script:LogWriter) {
        try { $script:LogWriter.WriteLine($line) } catch { $null = $_ }
    }
}

function Write-ScanError {
    param([string]$Where, $ErrorRecord)
    $msg = ''
    if ($ErrorRecord -is [Management.Automation.ErrorRecord]) { $msg = $ErrorRecord.Exception.Message }
    elseif ($ErrorRecord -is [Exception]) { $msg = $ErrorRecord.Message }
    else { $msg = [string]$ErrorRecord }
    $msg = ($msg -replace '\s+', ' ').Trim()
    $script:State.ErrorCount++
    if ($script:State.Errors.Count -lt 2000) { $script:State.Errors.Add([pscustomobject]@{ Path = $Where; Message = $msg }) }
    Write-CFLog "$Where :: $msg" 'ERROR'
}

function Write-Title { param([string]$Text) Write-Host ''; Write-Host ('=' * 78) -ForegroundColor DarkCyan; Write-Host ("  $Text") -ForegroundColor Cyan; Write-Host ('=' * 78) -ForegroundColor DarkCyan }
function Write-Info  { param([string]$Text) Write-Host "  $Text" }
function Write-Good  { param([string]$Text) Write-Host "  $Text" -ForegroundColor Green }
function Write-Warn  { param([string]$Text) Write-Host "  ! $Text" -ForegroundColor Yellow }
function Write-Bad   { param([string]$Text) Write-Host "  X $Text" -ForegroundColor Red }

function Format-Size {
    param([double]$Bytes)
    if ($Bytes -lt 0) { return '' }
    if ($Bytes -ge 1TB) { return ('{0:N1} TB' -f ($Bytes / 1TB)) }
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N0} KB' -f ($Bytes / 1KB)) }
    return ('{0:N0} bytes' -f $Bytes)
}

function Format-Elapsed {
    param([TimeSpan]$Span)
    return ('{0:00}:{1:00}:{2:00}' -f [math]::Floor($Span.TotalHours), $Span.Minutes, $Span.Seconds)
}

function ConvertTo-IoPath {
    # Windows PowerShell 5.1 (.NET Framework) needs the \\?\ prefix for paths longer than 260 chars.
    # PowerShell 7 (.NET) handles long paths by itself.
    param([string]$LiteralPath)
    if (-not $script:IsWin -or $script:IsCore) { return $LiteralPath }
    if ($LiteralPath.Length -lt 248 -or $LiteralPath.StartsWith('\\?\')) { return $LiteralPath }
    if ($LiteralPath.StartsWith('\\')) { return '\\?\UNC\' + $LiteralPath.Substring(2) }
    return '\\?\' + $LiteralPath
}

function Get-DisplayPath {
    param([string]$LiteralPath)
    if ($LiteralPath.StartsWith('\\?\UNC\')) { return '\\' + $LiteralPath.Substring(8) }
    if ($LiteralPath.StartsWith('\\?\')) { return $LiteralPath.Substring(4) }
    return $LiteralPath
}

function Get-NormalizedLowerPath {
    # Lower-case, backslash path used for marker / exclusion matching (works on test machines too).
    param([string]$LiteralPath)
    return $LiteralPath.Replace('/', '\').ToLowerInvariant()
}

function Get-SafeName {
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return '_' }
    $bad = [IO.Path]::GetInvalidFileNameChars() + [char[]]':*?"<>|\/'
    $sb = New-Object Text.StringBuilder
    foreach ($ch in $Name.ToCharArray()) { if ($bad -contains $ch) { [void]$sb.Append('_') } else { [void]$sb.Append($ch) } }
    $s = $sb.ToString().Trim().TrimEnd('.')
    if ($s -eq '' -or $s -eq '..') { $s = '_' }
    if ($s.Length -gt 120) { $s = $s.Substring(0, 120) }
    return $s
}

function Test-StopRequested {
    # Checks the keyboard now and then: Q = stop and save, S = skip the current drive/folder.
    if ($script:State.StopRequested) { return $true }
    $script:State.KeyCheckCounter++
    if (($script:State.KeyCheckCounter % 200) -ne 0) { return $false }
    if (-not $script:State.Interactive) { return $false }
    try {
        while ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            if ($k.Key -eq 'Q') {
                $script:State.StopRequested = $true
                $script:State.Partial = $true
                Write-Host ''
                Write-Warn 'Stopping now. A partial report with everything found so far will be saved...'
                return $true
            }
            if ($k.Key -eq 'S') {
                $script:State.SkipRoot = $true
                Write-Host ''
                Write-Warn 'Skipping the rest of this drive/folder...'
            }
        }
    } catch { $null = $_ }
    return $script:State.StopRequested
}

function Update-ScanProgress {
    param([switch]$Force)
    if (-not $Force -and $script:State.LastProgress.ElapsedMilliseconds -lt 400) { return }
    $script:State.LastProgress.Restart()
    $el = Format-Elapsed ((Get-Date) - $script:State.StartTime)
    $hits = $script:Findings.Count
    $status = 'Files checked: {0:N0}   Findings: {1:N0}   Elapsed: {2}   (S = skip this drive, Q = stop and save)' -f $script:State.Files, $hits, $el
    $cur = $script:State.CurrentFolder
    if ($cur.Length -gt 110) { $cur = '...' + $cur.Substring($cur.Length - 107) }
    try { Write-Progress -Id 1 -Activity $script:State.Segment -Status $status -CurrentOperation $cur } catch { $null = $_ }
}

function Get-FileBytes {
    # Reads up to MaxBytes from a file, even if another program has it open.
    param([string]$LiteralPath, [long]$MaxBytes)
    $fs = $null
    try {
        $fs = New-Object IO.FileStream ((ConvertTo-IoPath $LiteralPath), [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $len = [long][math]::Min($fs.Length, $MaxBytes)
        $buf = New-Object byte[] $len
        $read = 0
        while ($read -lt $len) {
            $n = $fs.Read($buf, $read, [int]($len - $read))
            if ($n -le 0) { break }
            $read += $n
        }
        if ($read -lt $len) { $tmp = New-Object byte[] $read; [Array]::Copy($buf, $tmp, $read); $buf = $tmp }
        return , $buf
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

# =====================================================================================
#  CRYPTO MATH (checksums so that real keys/seeds score higher than random text)
# =====================================================================================
function Get-Sha256 {
    param([byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return , $sha.ComputeHash($Bytes) } finally { $sha.Dispose() }
}

function ConvertFrom-Base58 {
    param([string]$Text)
    $alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    $digits = New-Object 'System.Collections.Generic.List[int]'
    foreach ($c in $Text.ToCharArray()) {
        $carry = $alphabet.IndexOf($c)
        if ($carry -lt 0) { return $null }
        for ($j = 0; $j -lt $digits.Count; $j++) {
            $carry += $digits[$j] * 58
            $digits[$j] = $carry -band 0xff
            $carry = $carry -shr 8
        }
        while ($carry -gt 0) { $digits.Add($carry -band 0xff); $carry = $carry -shr 8 }
    }
    $lead = 0
    foreach ($c in $Text.ToCharArray()) { if ($c -eq '1') { $lead++ } else { break } }
    $res = New-Object byte[] ($lead + $digits.Count)
    for ($k = 0; $k -lt $digits.Count; $k++) { $res[$res.Length - 1 - $k] = [byte]$digits[$k] }
    return , $res
}

function Test-Base58Check {
    # True if the last 4 bytes are the double-SHA256 checksum of the rest. Returns the payload or $null.
    param([string]$Text)
    $b = ConvertFrom-Base58 $Text
    if ($null -eq $b -or $b.Length -lt 5) { return $null }
    $payload = New-Object byte[] ($b.Length - 4)
    [Array]::Copy($b, $payload, $payload.Length)
    $h = Get-Sha256 (Get-Sha256 $payload)
    for ($i = 0; $i -lt 4; $i++) { if ($h[$i] -ne $b[$b.Length - 4 + $i]) { return $null } }
    return , $payload
}

function Test-Bech32Address {
    param([string]$Address)
    $a = $Address.ToLowerInvariant()
    $pos = $a.LastIndexOf('1')
    if ($pos -lt 1 -or $pos + 7 -gt $a.Length) { return $false }
    $hrp = $a.Substring(0, $pos)
    $charset = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
    $values = New-Object 'System.Collections.Generic.List[int]'
    foreach ($c in $hrp.ToCharArray()) { $values.Add(([int]$c) -shr 5) }
    $values.Add(0)
    foreach ($c in $hrp.ToCharArray()) { $values.Add(([int]$c) -band 31) }
    foreach ($c in $a.Substring($pos + 1).ToCharArray()) {
        $v = $charset.IndexOf($c)
        if ($v -lt 0) { return $false }
        $values.Add($v)
    }
    $gen = @(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    [long]$chk = 1
    foreach ($v in $values) {
        $top = $chk -shr 25
        $chk = (($chk -band 0x1ffffff) -shl 5) -bxor $v
        for ($i = 0; $i -lt 5; $i++) { if ((($top -shr $i) -band 1) -eq 1) { $chk = $chk -bxor $gen[$i] } }
    }
    return ($chk -eq 1 -or $chk -eq 0x2bc830a3)
}

function Test-Bip39Checksum {
    # Words must be lower case. Index = word -> number hashtable (English or Portuguese).
    param([string[]]$Words, [hashtable]$Index)
    $n = $Words.Count
    if (@(12, 15, 18, 21, 24) -notcontains $n) { return $false }
    $sb = New-Object Text.StringBuilder
    foreach ($w in $Words) {
        if (-not $Index.ContainsKey($w)) { return $false }
        [void]$sb.Append([Convert]::ToString([int]$Index[$w], 2).PadLeft(11, '0'))
    }
    $bits = $sb.ToString()
    $entBits = [int]($n * 11 * 32 / 33)
    $csBits = $n * 11 - $entBits
    $ent = New-Object byte[] ($entBits / 8)
    for ($i = 0; $i -lt $ent.Length; $i++) { $ent[$i] = [Convert]::ToByte($bits.Substring($i * 8, 8), 2) }
    $hash = Get-Sha256 $ent
    $hbits = [Convert]::ToString([int]$hash[0], 2).PadLeft(8, '0')
    return ($bits.Substring($entBits, $csBits) -eq $hbits.Substring(0, $csBits))
}

function Get-ElectrumSeedType {
    # Electrum 2.x+ seeds carry their version in HMAC-SHA512("Seed version", seed).
    param([string[]]$Words)
    $norm = ($Words -join ' ').ToLowerInvariant().Normalize([Text.NormalizationForm]::FormKD)
    $hmac = New-Object Security.Cryptography.HMACSHA512 (, [Text.Encoding]::UTF8.GetBytes('Seed version'))
    try { $h = $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($norm)) } finally { $hmac.Dispose() }
    $hex = ([BitConverter]::ToString($h, 0, 2)).Replace('-', '').ToLowerInvariant()
    if ($hex.StartsWith('100')) { return 'segwit' }
    if ($hex.StartsWith('101')) { return '2FA' }
    if ($hex.StartsWith('102')) { return '2FA segwit' }
    if ($hex.StartsWith('01')) { return 'standard' }
    return $null
}

# =====================================================================================
#  CONTENT DETECTION (seed phrases, keys, addresses, keywords)
# =====================================================================================
function New-Hit {
    param([string]$Category, [string]$Confidence, [string]$Reason, [string]$Snippet = '', [switch]$NoCopy)
    return [pscustomobject]@{ Category = $Category; Confidence = $Confidence; Reason = $Reason; Snippet = $Snippet; NoCopy = [bool]$NoCopy }
}

function Get-ContextLine {
    param([string]$Text, [int]$Index, [int]$Length)
    $start = $Text.LastIndexOf("`n", [math]::Max(0, [math]::Min($Index, $Text.Length - 1)))
    if ($start -lt 0) { $start = 0 } else { $start++ }
    $end = $Text.IndexOf("`n", [math]::Min($Index + $Length, $Text.Length))
    if ($end -lt 0) { $end = $Text.Length }
    if ($Index - $start -gt 150) { $start = $Index - 150 }
    if ($end - ($Index + $Length) -gt 150) { $end = $Index + $Length + 150 }
    return ($Text.Substring($start, $end - $start) -replace '\s+', ' ').Trim()
}

function Get-DistinctCount {
    param([string[]]$Words)
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($w in $Words) { [void]$set.Add($w) }
    return $set.Count
}

function Get-SeedRunHit {
    # Scores one run of consecutive word-list words. Returns $null or a hit.
    # A random 12-word window passes the BIP39 checksum 1 time in 16, so windows inside longer runs must
    # look like a real seed (mostly different words) and the run must not be much longer than a seed.
    param([string[]]$Words, [hashtable]$Index, [string]$Language)
    $n = $Words.Count
    if ($n -ge 12 -and $n -le 30) {
        foreach ($len in 24, 21, 18, 15, 12) {
            if ($len -gt $n) { continue }
            for ($i = 0; $i -le $n - $len; $i++) {
                $win = $Words[$i..($i + $len - 1)]
                if ($len -ne $n -and (Get-DistinctCount $win) -lt [math]::Ceiling($len * 0.8)) { continue }
                if (Test-Bip39Checksum -Words $win -Index $Index) {
                    if ($n -le $len + 2) {
                        return (New-Hit 'Seed phrase' 'High' "$Language BIP39 seed phrase, $len words, checksum VALID" ($win -join ' '))
                    }
                    return (New-Hit 'Seed phrase' 'Medium' "$len $Language BIP39 words with a valid checksum inside a longer run of $n list words: check by eye" ($Words -join ' '))
                }
            }
        }
        if ($Language -eq 'English' -and ($n -eq 12 -or $n -eq 13) -and (Get-DistinctCount $Words) -ge 10) {
            # Electrum 2.x+ seeds: the version is hidden in HMAC-SHA512 of the words (1 in 256 random chance, so exact runs only)
            for ($i = 0; $i -le $n - 12; $i++) {
                $win = $Words[$i..($i + 11)]
                $t = Get-ElectrumSeedType $win
                if ($t) { return (New-Hit 'Seed phrase' 'High' "Electrum seed ($t), 12 words, version check VALID" ($win -join ' ')) }
            }
        }
    }
    if ($n -gt 30) {
        return (New-Hit 'Seed phrase' 'Low' "Long list of $n $Language BIP39 words (probably a word-list file, e.g. inside a wallet program)" (($Words | Select-Object -First 30) -join ' '))
    }
    # Not checksum-valid: ignore repetitive runs such as XML tag names ("style style name text...")
    if ((Get-DistinctCount $Words) -lt [math]::Ceiling($n * 0.7)) { return $null }
    if ($n -ge 12) {
        $note = 'checksum does not match: a word may be misspelled, missing or out of order'
        if (@(12, 15, 18, 21, 24) -notcontains $n) { $note = 'not a standard length' }
        return (New-Hit 'Seed phrase' 'Medium' "$n $Language BIP39 words in a row ($note)" ($Words -join ' '))
    }
    return (New-Hit 'Seed phrase' 'Low' "Partial seed? $n $Language BIP39 words in a row" ($Words -join ' '))
}

function Find-SeedPhrases {
    # Finds BIP39 (English, optionally Portuguese) and Electrum seed phrases in text.
    param([string]$Text)
    $hits = New-Object 'System.Collections.Generic.List[object]'
    $langs = @(@{ Name = 'English'; Index = $script:Bip39Index })
    if ($script:Config.UsePortugueseBip39) { $langs += , @{ Name = 'Portuguese'; Index = $script:Bip39PtIndex } }
    foreach ($m in $script:SeedCandidateRegex.Matches($Text)) {
        if ($hits.Count -ge $script:Config.MaxHitsPerType) { break }
        $tokens = @([regex]::Matches($m.Value.ToLowerInvariant(), '[a-z]+') | ForEach-Object { $_.Value })
        foreach ($lang in $langs) {
            $run = New-Object 'System.Collections.Generic.List[string]'
            for ($i = 0; $i -le $tokens.Count; $i++) {
                if ($i -lt $tokens.Count -and $lang.Index.ContainsKey($tokens[$i])) { $run.Add($tokens[$i]); continue }
                if ($run.Count -ge 10) {
                    $h = Get-SeedRunHit -Words $run.ToArray() -Index $lang.Index -Language $lang.Name
                    if ($null -ne $h) {
                        $dupe = $false
                        foreach ($e in $hits) { if ($e.Snippet -eq $h.Snippet) { $dupe = $true } }
                        if (-not $dupe) { $hits.Add($h) }
                    }
                }
                $run.Clear()
            }
        }
    }
    Write-Output -NoEnumerate -InputObject $hits
}

function Find-CryptoContent {
    # Returns a list of hits found in a block of text.
    param([string]$Text, [string]$FileName = '')
    $hits = New-Object 'System.Collections.Generic.List[object]'
    if ([string]::IsNullOrEmpty($Text)) { Write-Output -NoEnumerate -InputObject $hits; return }
    $max = $script:Config.MaxHitsPerType

    # --- Seed phrases
    foreach ($h in (Find-SeedPhrases -Text $Text)) { $hits.Add($h) }
    if ($script:Config.UseOldElectrumWords) {
        $count = 0
        foreach ($m in $script:TwelveWordLineRegex.Matches($Text)) {
            if ($count -ge $max) { break }
            $words = @($m.Value.Trim() -split '\s+')
            $allOld = $true; $allBip = $true
            foreach ($w in $words) {
                if (-not $script:OldElectrumSet.Contains($w)) { $allOld = $false }
                if (-not $script:Bip39Index.ContainsKey($w)) { $allBip = $false }
            }
            if ($allOld -and -not $allBip) {
                $hits.Add((New-Hit 'Seed phrase' 'Medium' 'Possible OLD Electrum (1.x) 12-word seed' ($words -join ' ')))
                $count++
            }
        }
    }

    # --- Private keys (WIF)
    $count = 0
    foreach ($m in $script:RxWif.Matches($Text)) {
        if ($count -ge $max) { break }
        $p = Test-Base58Check $m.Value
        if ($null -ne $p -and $p[0] -eq 0x80) {
            $hits.Add((New-Hit 'Private key' 'High' 'Bitcoin private key (WIF format, checksum VALID)' $m.Value)); $count++
        }
    }
    # --- Extended keys (xprv/xpub...)
    $count = 0; $pubs = New-Object 'System.Collections.Generic.List[string]'
    foreach ($m in $script:RxExtKey.Matches($Text)) {
        if ($count -ge $max) { break }
        $p = Test-Base58Check $m.Value
        if ($null -eq $p) { continue }
        if ($m.Value.Substring(1, 3) -eq 'prv') {
            $hits.Add((New-Hit 'Private key' 'High' "Extended PRIVATE key ($($m.Value.Substring(0,4)), checksum VALID) - controls a whole wallet" $m.Value)); $count++
        } elseif (-not $pubs.Contains($m.Value)) { $pubs.Add($m.Value) }
    }
    if ($pubs.Count -gt 0) {
        $hits.Add((New-Hit 'Address' 'Medium' "$($pubs.Count) extended PUBLIC key(s) (xpub/ypub/zpub): shows a wallet's balance, cannot spend" (($pubs | Select-Object -First $max) -join "`n")))
    }

    # --- Wallet file contents
    if ($Text -match '"crypto"\s*:|"Crypto"\s*:') {
        if ($Text -match '"ciphertext"' -and $Text -match '"kdf"') {
            $hits.Add((New-Hit 'Wallet file' 'High' 'Ethereum keystore (encrypted private key JSON). Needs its password' ($Text.Substring(0, [math]::Min(400, $Text.Length)))))
        }
    }
    if ($Text.TrimStart().StartsWith('QklFMQ')) {
        $hits.Add((New-Hit 'Wallet file' 'High' 'Encrypted Electrum wallet file (opens in Electrum with its password)' ''))
    }
    if ($Text -match '"seed_version"\s*:' -and ($Text -match '"keystore"' -or $Text -match '"wallet_type"')) {
        $hits.Add((New-Hit 'Wallet file' 'High' 'Electrum wallet file (not encrypted) - may contain the seed in clear text' ''))
    }

    # --- Addresses
    $addr = New-Object 'System.Collections.Generic.List[string]'
    foreach ($m in $script:RxBtcLegacy.Matches($Text)) {
        if ($addr.Count -ge $max) { break }
        $p = Test-Base58Check $m.Value
        if ($null -ne $p -and $p.Length -eq 21 -and ($p[0] -eq 0 -or $p[0] -eq 5) -and -not $addr.Contains($m.Value)) { $addr.Add($m.Value) }
    }
    foreach ($m in $script:RxBech32.Matches($Text)) {
        if ($addr.Count -ge $max) { break }
        if ((Test-Bech32Address $m.Value) -and -not $addr.Contains($m.Value)) { $addr.Add($m.Value) }
    }
    if ($addr.Count -gt 0) {
        $hits.Add((New-Hit 'Address' 'Medium' "$($addr.Count) valid Bitcoin address(es) - check balances on a block explorer" ($addr -join "`n")))
    }
    $eth = New-Object 'System.Collections.Generic.List[string]'
    foreach ($m in $script:RxEth.Matches($Text)) { if ($eth.Count -ge $max) { break }; if (-not $eth.Contains($m.Value)) { $eth.Add($m.Value) } }
    if ($eth.Count -gt 0) {
        $hits.Add((New-Hit 'Address' 'Low' "$($eth.Count) Ethereum-style address(es) (0x...)" ($eth -join "`n")))
    }

    # --- 64-hex values (possible raw private keys)
    $near = New-Object 'System.Collections.Generic.List[string]'; $far = 0
    foreach ($m in $script:RxHex64.Matches($Text)) {
        if ($near.Count -ge $max) { break }
        $ctxStart = [math]::Max(0, $m.Index - 80)
        $ctx = $Text.Substring($ctxStart, $m.Index - $ctxStart)
        if ($script:RxKeyWordNear.IsMatch($ctx)) { $near.Add((Get-ContextLine $Text $m.Index $m.Length)) } else { $far++ }
    }
    if ($near.Count -gt 0) {
        $hits.Add((New-Hit 'Private key' 'Medium' "$($near.Count) 64-character hex value(s) next to the word key/private/wallet: possible raw private key" ($near -join "`n")))
    }

    # --- 2FA secrets
    $otp = @($script:RxOtpAuth.Matches($Text) | Select-Object -First $max | ForEach-Object { $_.Value })
    if ($otp.Count -gt 0) { $hits.Add((New-Hit '2FA / backup codes' 'High' "$($otp.Count) 2FA secret(s) (otpauth:// link) - can restore an authenticator" ($otp -join "`n"))) }

    # --- Password-manager exports
    $pm = $script:RxPwExportHeader.Match($Text)
    if ($pm.Success) {
        # Show the header plus the rows that mention crypto / exchange / password-manager sites (in full)
        $rows = New-Object 'System.Collections.Generic.List[string]'
        $rows.Add((Get-ContextLine $Text $pm.Index $pm.Length))
        foreach ($line in ($Text -split "\r?\n")) {
            if ($rows.Count -gt $max) { break }
            if ($line -match 'https?://' -and ($script:RxExchanges.IsMatch($line) -or $script:RxCryptoUrlKeyword.IsMatch($line) -or $script:RxCryptoUrl.IsMatch(($line -replace '^.*?(https?://)', '$1')))) { $rows.Add($line.Trim()) }
        }
        $extra = ''
        if ($rows.Count -gt 1) { $extra = " $($rows.Count - 1) row(s) are for crypto/exchange/password-manager sites (shown below)." }
        $hits.Add((New-Hit 'Password manager' 'High' ("Password export / password list (columns: $($pm.Value.Substring(0,[math]::Min(80,$pm.Value.Length))))." + $extra) ($rows -join "`n")))
    }

    # --- Keywords (one summary hit per file)
    $kwCounts = @{}; $firstKw = $null
    foreach ($m in $script:RxKeywords.Matches($Text)) {
        $k = $m.Value.ToLowerInvariant()
        if ($kwCounts.ContainsKey($k)) { $kwCounts[$k]++ } else { $kwCounts[$k] = 1 }
        if ($null -eq $firstKw) { $firstKw = $m }
        if ($kwCounts.Count -gt 40) { break }
    }
    if ($kwCounts.Count -gt 0) {
        $list = ($kwCounts.Keys | Sort-Object | ForEach-Object { "$_ ($($kwCounts[$_]))" }) -join ', '
        $conf = 'Low'
        $strong = @($kwCounts.Keys | Where-Object { $_ -match 'seed (phrase|words)|recovery (phrase|words)|private key|privkey|chave privada|frase|wallet pass|senha da carteira|backup phrase|secret (recovery )?phrase|25th word|13th word|wallet\.dat' })
        if ($strong.Count -gt 0) { $conf = 'Medium' }
        $hits.Add((New-Hit 'Keyword mention' $conf "Mentions: $list" (Get-ContextLine $Text $firstKw.Index $firstKw.Length)))
    }
    # --- Exchanges (one summary hit per file)
    $exCounts = @{}; $firstEx = $null
    foreach ($m in $script:RxExchanges.Matches($Text)) {
        $k = $m.Value
        $found = $null
        foreach ($key in $exCounts.Keys) { if ($key -ieq $k) { $found = $key } }
        if ($found) { $exCounts[$found]++ } else { $exCounts[$k] = 1 }
        if ($null -eq $firstEx) { $firstEx = $m }
        if ($exCounts.Count -gt 30) { break }
    }
    if ($exCounts.Count -gt 0) {
        $list = ($exCounts.Keys | Sort-Object | ForEach-Object { "$_ ($($exCounts[$_]))" }) -join ', '
        $hits.Add((New-Hit 'Exchange' 'Low' "Mentions exchange(s): $list" (Get-ContextLine $Text $firstEx.Index $firstEx.Length)))
    }
    Write-Output -NoEnumerate -InputObject $hits
}

function Find-WalletSignature {
    # Recognises wallet files by their content, even when renamed. Header = first bytes of the file.
    param([byte[]]$Header, [string]$LiteralPath, [long]$Size)
    $hits = New-Object 'System.Collections.Generic.List[object]'
    if ($null -eq $Header -or $Header.Length -lt 16) { Write-Output -NoEnumerate -InputObject $hits; return }
    $isBdb = ($Header[12] -eq 0x62 -and $Header[13] -eq 0x31 -and $Header[14] -eq 0x05 -and $Header[15] -eq 0x00) -or
             ($Header[12] -eq 0x00 -and $Header[13] -eq 0x05 -and $Header[14] -eq 0x31 -and $Header[15] -eq 0x62)
    $headStr = $script:Latin1.GetString($Header, 0, [math]::Min(64, $Header.Length))
    $isSqlite = $headStr.StartsWith('SQLite format 3')
    if ($headStr.StartsWith([string][char]0xBA + 'WALLET')) {
        $hits.Add((New-Hit 'Wallet file' 'High' 'Armory wallet file (by content signature)' ''))
    }
    if ($isBdb -or $isSqlite) {
        $markers = @('mkey', 'ckey', 'keymeta', 'defaultkey', 'bestblock', 'minversion', 'walletdescriptor', 'hdchain', 'orderposnext')
        $found = @()
        try {
            $bytes = Get-FileBytes -LiteralPath $LiteralPath -MaxBytes ([long]$script:Config.MaxSignatureMB * 1MB)
            $s = $script:Latin1.GetString($bytes)
            foreach ($mk in $markers) { if ($s.IndexOf($mk, [StringComparison]::Ordinal) -ge 0) { $found += $mk } }
        } catch { Write-ScanError $LiteralPath $_ }
        $kind = 'Berkeley DB'
        if ($isSqlite) { $kind = 'SQLite' }
        if ($found.Count -ge 2) {
            $enc = ''
            if ($found -contains 'mkey') { $enc = ' It is ENCRYPTED (needs the wallet password).' }
            $hits.Add((New-Hit 'Wallet file' 'High' ("Bitcoin Core-style wallet ($kind) confirmed by content: " + ($found -join ', ') + '.' + $enc) ''))
        } elseif ($isBdb -and $found.Count -eq 1) {
            $hits.Add((New-Hit 'Wallet file' 'Medium' "Berkeley DB file with wallet marker '$($found[0])' - possibly a wallet" ''))
        }
    }
    if ($headStr.Contains('org.bitcoin.production') -or $headStr.Contains('org.bitcoin.test')) {
        $hits.Add((New-Hit 'Wallet file' 'High' 'MultiBit / bitcoinj wallet file (by content signature)' ''))
    }
    if ($headStr.StartsWith('QklFMQ')) {
        $hits.Add((New-Hit 'Wallet file' 'High' 'Encrypted Electrum wallet file (by content signature)' ''))
    }
    Write-Output -NoEnumerate -InputObject $hits
}

# =====================================================================================
#  TEXT EXTRACTION (Deep scan)
# =====================================================================================
function ConvertFrom-BytesToText {
    # Decodes bytes to text: handles UTF-8/UTF-16 BOMs; binary data is reduced to readable strings.
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { return [Text.Encoding]::UTF8.GetString($Bytes, 3, $Bytes.Length - 3) }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2) }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) { return [Text.Encoding]::BigEndianUnicode.GetString($Bytes, 2, $Bytes.Length - 2) }
    # Count zero bytes in a sample to tell text from binary / UTF-16 without BOM
    $sample = [math]::Min($Bytes.Length, 8192)
    $zeroEven = 0; $zeroOdd = 0
    for ($i = 0; $i -lt $sample; $i++) { if ($Bytes[$i] -eq 0) { if ($i % 2 -eq 0) { $zeroEven++ } else { $zeroOdd++ } } }
    if ($zeroOdd -gt $sample * 0.3 -and $zeroEven -lt $sample * 0.05) { return [Text.Encoding]::Unicode.GetString($Bytes) }
    if (($zeroEven + $zeroOdd) -gt $sample * 0.01) { return (Get-BinaryStrings $Bytes) }
    return [Text.Encoding]::UTF8.GetString($Bytes)
}

function Get-BinaryStrings {
    # Pulls readable text (ASCII/Latin-1 and UTF-16) out of binary files such as old .doc/.xls.
    param([byte[]]$Bytes)
    $sb = New-Object Text.StringBuilder
    $a = $script:Latin1.GetString($Bytes)
    foreach ($m in [regex]::Matches($a, '[\x20-\x7E\xC0-\xFF\t\r\n]{4,}')) { [void]$sb.AppendLine($m.Value) }
    $u = [Text.Encoding]::Unicode.GetString($Bytes)
    foreach ($m in [regex]::Matches($u, '[\x20-\x7E\u00C0-\u00FF\t\r\n]{4,}')) { [void]$sb.AppendLine($m.Value) }
    return $sb.ToString()
}

function ConvertFrom-XmlToText {
    param([string]$Xml)
    $t = $Xml -replace '</w:p>|<w:br\s*/>|<w:cr\s*/>|</a:p>|</text:p>|</text:h>|<text:line-break\s*/>|</si>|</row>|</table:table-row>', "`n"
    $t = $t -replace '<w:tab\s*/>|</c>|</table:table-cell>|<text:s\s*/>|<text:tab\s*/>', ' '
    $t = $t -replace '<[^>]+>', ''
    return [Net.WebUtility]::HtmlDecode($t)
}

function Get-ZipXmlText {
    # Text from Office Open XML (docx/xlsx/pptx) and OpenDocument (odt/ods/odp) files.
    param([byte[]]$Bytes)
    $sb = New-Object Text.StringBuilder
    $ms = New-Object IO.MemoryStream (, $Bytes)
    $zip = $null
    try {
        $zip = New-Object IO.Compression.ZipArchive ($ms, [IO.Compression.ZipArchiveMode]::Read)
        foreach ($e in $zip.Entries) {
            $n = $e.FullName
            if ($n -match '^(word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml|xl/sharedStrings\.xml|xl/worksheets/sheet\d+\.xml|ppt/slides/slide\d+\.xml|ppt/notesSlides/notesSlide\d+\.xml|content\.xml)$') {
                if ($e.Length -gt 50MB) { continue }
                $sr = New-Object IO.StreamReader ($e.Open(), [Text.Encoding]::UTF8)
                try { [void]$sb.AppendLine((ConvertFrom-XmlToText $sr.ReadToEnd())) } finally { $sr.Dispose() }
            }
        }
    } finally {
        if ($null -ne $zip) { $zip.Dispose() }
        $ms.Dispose()
    }
    return $sb.ToString()
}

function ConvertFrom-PdfLiteral {
    param([string]$s)
    $s = $s -replace '\\(\r?\n)', ''
    $s = [regex]::Replace($s, '\\([0-7]{1,3})', { param($m) [string][char]([Convert]::ToInt32($m.Groups[1].Value, 8) -band 0xFF) })
    $s = $s -replace '\\n', "`n" -replace '\\r', "`r" -replace '\\t', ' ' -replace '\\([()\\])', '$1'
    return $s
}

function Get-PdfText {
    # Best-effort PDF text: inflates compressed streams and collects text-showing operators.
    # Scanned PDFs (images) and PDFs with custom font encodings will not give readable text (no OCR).
    param([byte[]]$Bytes)
    $raw = $script:Latin1.GetString($Bytes)
    $chunks = New-Object 'System.Collections.Generic.List[string]'
    $rx = [regex]'(?s)<<(?<dict>(?:(?!>>\s*stream).){0,2000}?)>>\s*stream\r?\n'
    $pos = 0
    while ($true) {
        $m = $rx.Match($raw, $pos)
        if (-not $m.Success) { break }
        $start = $m.Index + $m.Length
        $end = $raw.IndexOf('endstream', $start, [StringComparison]::Ordinal)
        if ($end -lt 0) { break }
        $pos = $end + 9
        $dict = $m.Groups['dict'].Value
        if ($dict -match '/Subtype\s*/Image|/DCTDecode|/JPXDecode|/FontFile') { continue }
        $data = $raw.Substring($start, $end - $start)
        if ($dict -match '/FlateDecode') {
            try {
                $b = $script:Latin1.GetBytes($data)
                if ($b.Length -gt 2) {
                    $in = New-Object IO.MemoryStream ($b, 2, ($b.Length - 2))
                    $ds = New-Object IO.Compression.DeflateStream ($in, [IO.Compression.CompressionMode]::Decompress)
                    $out = New-Object IO.MemoryStream
                    try {
                        $buf = New-Object byte[] 65536
                        while (($n = $ds.Read($buf, 0, $buf.Length)) -gt 0) { $out.Write($buf, 0, $n); if ($out.Length -gt 50MB) { break } }
                    } catch { $null = $_ }
                    $chunks.Add($script:Latin1.GetString($out.ToArray()))
                    $ds.Dispose(); $out.Dispose()
                }
            } catch { $null = $_ }
        } elseif ($dict -notmatch '/Filter') {
            $chunks.Add($data)
        }
    }
    $sb = New-Object Text.StringBuilder
    foreach ($c in $chunks) {
        if ($c -notmatch 'T[jJ*]|BT') { [void]$sb.AppendLine($c); continue }
        foreach ($tm in [regex]::Matches($c, '(?s)\[(?<arr>.*?)\]\s*TJ|\((?<lit>(?:\\.|[^\\)])*)\)\s*(?:Tj|''|")|(?<nl>T\*|Td|TD|ET)')) {
            if ($tm.Groups['arr'].Success) {
                foreach ($part in [regex]::Matches($tm.Groups['arr'].Value, '\((?<s>(?:\\.|[^\\)])*)\)|(?<k>-?\d+(?:\.\d+)?)')) {
                    if ($part.Groups['s'].Success) { [void]$sb.Append((ConvertFrom-PdfLiteral $part.Groups['s'].Value)) }
                    elseif ([double]$part.Groups['k'].Value -lt -200) { [void]$sb.Append(' ') }
                }
            } elseif ($tm.Groups['lit'].Success) {
                [void]$sb.Append((ConvertFrom-PdfLiteral $tm.Groups['lit'].Value))
            } else {
                [void]$sb.Append("`n")
            }
        }
    }
    # Also keep plain text that sits outside streams (some simple PDFs)
    [void]$sb.AppendLine(($raw -replace '(?s)stream\r?\n.*?endstream', ' '))
    return $sb.ToString()
}

function Get-RtfText {
    param([string]$Rtf)
    $t = [regex]::Replace($Rtf, "\\'([0-9a-fA-F]{2})", { param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) })
    $t = $t -replace '\\par[d]?\b', "`n" -replace '\\line\b', "`n" -replace '\\tab\b', ' '
    $t = $t -replace '\\[a-zA-Z]+-?\d* ?', '' -replace '[{}]', ''
    return $t
}

function Get-TextFromBytes {
    # Picks the right extractor for a file type.
    param([byte[]]$Bytes, [string]$Extension)
    $ext = $Extension.ToLowerInvariant()
    if ($script:ZipXmlExtensions -contains $ext) { return (Get-ZipXmlText $Bytes) }
    if ($ext -eq '.pdf') { return (Get-PdfText $Bytes) }
    if ($ext -eq '.rtf') { return (Get-RtfText ([Text.Encoding]::UTF8.GetString($Bytes))) }
    if ($script:BinaryStringExtensions -contains $ext -and $ext -ne '') { return (Get-BinaryStrings $Bytes) }
    return (ConvertFrom-BytesToText $Bytes)
}

function Test-ContentScannable {
    param([string]$Extension, [long]$Size)
    if ($Size -le 0) { return $false }
    $ext = $Extension.ToLowerInvariant()
    if ($ext -eq '') { return ($Size -le 2MB) }
    return ($script:TextExtensions -contains $ext -or $script:ZipXmlExtensions -contains $ext -or $ext -eq '.pdf' -or $ext -eq '.rtf' -or $script:BinaryStringExtensions -contains $ext)
}

# =====================================================================================
#  NAME / LOCATION RULES (Fast + Deep)
# =====================================================================================
function Get-NameHits {
    param([string]$Name, [string]$Extension)
    $hits = New-Object 'System.Collections.Generic.List[object]'
    if (-not $script:NameQuickRegex.IsMatch($Name)) { Write-Output -NoEnumerate -InputObject $hits; return }
    $docLike = $script:DocLikeSet.Contains($Extension)
    foreach ($cr in $script:CompiledNameRules) {
        $r = $cr.Rule
        if (-not $r.AnyExt -and -not $docLike) { continue }
        if ($cr.Rx.IsMatch($Name)) {
            $noCopy = $false
            if ($r.ContainsKey('NoCopy')) { $noCopy = [bool]$r.NoCopy }
            $hits.Add((New-Hit $r.Category $r.Confidence $r.Reason '' -NoCopy:$noCopy))
        }
    }
    if ($docLike) {
        $m = $script:ExchangeNameRegex.Match(($Name -replace '[ ._\-]', ''))
        if ($m.Success) {
            $conf = 'Low'
            if ($Name -match 'statement|extrato|history|hist(o|\u00f3)rico|transactions?|transa(c|\u00e7)(o|\u00f5)es|export|report|relat(o|\u00f3)rio|trades?|ledger|account|conta|tax|imposto|ir20\d\d|2fa|backup') { $conf = 'Medium' }
            $hits.Add((New-Hit 'Exchange' $conf "File name mentions exchange '$($m.Value)'" ''))
        }
    }
    Write-Output -NoEnumerate -InputObject $hits
}

# =====================================================================================
#  FINDINGS + COPYING
# =====================================================================================
function Add-Finding {
    param(
        [string]$Segment, [string]$Category, [string]$Confidence, [string]$Path, [string]$Reason,
        [string]$Snippet = '', [string]$Source = 'File', [long]$Size = -1, $Created = $null, $Modified = $null,
        [string]$CopiedPath = '', [string]$Sha256 = ''
    )
    $key = "$Path|$Category|$Reason|$Snippet"
    if (-not $script:FindingKeys.Add($key)) { return $null }
    $f = [pscustomobject][ordered]@{
        Id         = $script:Findings.Count + 1
        Confidence = $Confidence
        Category   = $Category
        Segment    = $Segment
        Path       = $Path
        Source     = $Source
        Size       = $Size
        Created    = $Created
        Modified   = $Modified
        Reason     = $Reason
        Snippet    = $Snippet
        CopiedPath = $CopiedPath
        Sha256     = $Sha256
    }
    $script:Findings.Add($f)
    Write-CFLog "FOUND [$Confidence] $Category :: $Path :: $Reason"
    if ($script:State.Interactive -and $Confidence -eq 'High') {
        $short = $Path
        if ($short.Length -gt 90) { $short = '...' + $short.Substring($short.Length - 87) }
        Write-Host ("  FOUND [High] {0}: {1}" -f $Category, $short) -ForegroundColor Green
    }
    return $f
}

function Get-RelativeCopyPath {
    # C:\Users\Ana\x.txt -> C\Users\Ana\x.txt ; \\srv\share\x -> UNC_srv_share\x ; /home/x -> root\home\x
    param([string]$LiteralPath)
    $p = Get-DisplayPath $LiteralPath
    if ($p -match '^([A-Za-z]):[\\/]*(.*)$') { $parts = @($Matches[1]) + @($Matches[2] -split '[\\/]') }
    elseif ($p -match '^\\\\([^\\]+)\\([^\\]+)\\?(.*)$') { $parts = @("UNC_$($Matches[1])_$($Matches[2])") + @($Matches[3] -split '\\') }
    else { $parts = @('root') + @($p -split '[\\/]') }
    $safe = @($parts | Where-Object { $_ -ne '' -and $_ -ne '.' -and $_ -ne '..' } | ForEach-Object { Get-SafeName $_ })
    return ($safe -join [IO.Path]::DirectorySeparatorChar)
}

function Get-UniquePath {
    param([string]$Target)
    if (-not (Test-Path -LiteralPath (ConvertTo-IoPath $Target))) { return $Target }
    $dir = [IO.Path]::GetDirectoryName($Target); $base = [IO.Path]::GetFileNameWithoutExtension($Target); $ext = [IO.Path]::GetExtension($Target)
    for ($i = 2; $i -lt 10000; $i++) {
        $c = Join-Path $dir ("{0} ({1}){2}" -f $base, $i, $ext)
        if (-not (Test-Path -LiteralPath (ConvertTo-IoPath $c))) { return $c }
    }
    return (Join-Path $dir ("{0}_{1}{2}" -f $base, [guid]::NewGuid().ToString('N'), $ext))
}

function Get-FileSha256 {
    param([string]$LiteralPath)
    $fs = $null; $sha = $null
    try {
        $fs = New-Object IO.FileStream ((ConvertTo-IoPath $LiteralPath), [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $sha = [Security.Cryptography.SHA256]::Create()
        return ([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '')
    } catch { Write-ScanError $LiteralPath $_; return '' }
    finally { if ($null -ne $fs) { $fs.Dispose() }; if ($null -ne $sha) { $sha.Dispose() } }
}

function Test-CopySpace {
    # Makes sure the results drive keeps some free space. Asks once if it gets low.
    param([long]$Bytes)
    if (-not $script:State.CopyEnabled) { return $false }
    try {
        $root = [IO.Path]::GetPathRoot($script:State.OutputDir)
        if ([string]::IsNullOrEmpty($root) -or $root.StartsWith('\\')) { return $true }
        $free = (New-Object IO.DriveInfo ($root)).AvailableFreeSpace
    } catch { return $true }
    if ($free - $Bytes -gt [long]$script:Config.ReserveFreeMB * 1MB) { return $true }
    if ($script:State.CopyAsked) { return $false }
    $script:State.CopyAsked = $true
    Write-Host ''
    Write-Warn ("The results drive is almost full ({0} free)." -f (Format-Size $free))
    if ($script:State.Interactive) {
        $c = Read-MenuChoice -Title 'What should I do?' -Options @('Stop copying files, but keep listing everything I find (recommended)', 'Keep copying anyway') -Default 0
        if ($c -eq 1) { return $true }
    }
    $script:State.CopyEnabled = $false
    Write-CFLog 'Copying disabled: results drive low on space' 'WARN'
    return $false
}

function Copy-FileToOutput {
    # Copies one file into Copies\<segment>\<original path>. Never overwrites. Returns @{Path;Sha256} or $null.
    param([string]$LiteralPath, [string]$SegmentFolder, [long]$Size = -1)
    if ($script:State.CopiedMap.ContainsKey($LiteralPath)) { return $script:State.CopiedMap[$LiteralPath] }
    if (-not $script:State.CopyEnabled) { return $null }
    foreach ($cf in $script:State.CopiedFolders) {
        # Already copied as part of a whole wallet folder: point to that copy
        if ($LiteralPath.StartsWith($cf.Source, [StringComparison]::OrdinalIgnoreCase)) {
            $inside = Join-Path $cf.Dest ($LiteralPath.Substring($cf.Source.Length))
            if (Test-Path -LiteralPath (ConvertTo-IoPath $inside)) {
                $res = @{ Path = $inside; Sha256 = (Get-FileSha256 $inside) }
                $script:State.CopiedMap[$LiteralPath] = $res
                return $res
            }
            return $null
        }
    }
    if ($Size -gt [long]$script:Config.MaxCopyMB * 1MB) { Write-CFLog "Not copied (too big: $(Format-Size $Size)): $LiteralPath" 'WARN'; return $null }
    if (-not (Test-CopySpace $Size)) { return $null }
    $dest = Join-Path (Join-Path (Join-Path $script:State.OutputDir 'Copies') $SegmentFolder) (Get-RelativeCopyPath $LiteralPath)
    try {
        $dir = [IO.Path]::GetDirectoryName($dest)
        [void][IO.Directory]::CreateDirectory((ConvertTo-IoPath $dir))
        $dest = Get-UniquePath $dest
        $src = $null; $dst = $null
        try {
            $src = New-Object IO.FileStream ((ConvertTo-IoPath $LiteralPath), [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            $dst = New-Object IO.FileStream ((ConvertTo-IoPath $dest), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $src.CopyTo($dst)
        } finally { if ($null -ne $src) { $src.Dispose() }; if ($null -ne $dst) { $dst.Dispose() } }
        try {
            [IO.File]::SetLastWriteTime((ConvertTo-IoPath $dest), [IO.File]::GetLastWriteTime((ConvertTo-IoPath $LiteralPath)))
        } catch { $null = $_ }
        $res = @{ Path = $dest; Sha256 = (Get-FileSha256 $dest) }
        $script:State.CopiedMap[$LiteralPath] = $res
        $script:State.CopiedFiles++
        if ($Size -gt 0) { $script:State.CopiedBytes += $Size }
        return $res
    } catch {
        Write-ScanError "Copy failed: $LiteralPath" $_
        return $null
    }
}

function Copy-FolderToOutput {
    # Copies a whole (small) folder such as Electrum\wallets or a MetaMask vault. Returns the destination or ''.
    param([string]$LiteralPath, [string]$DestinationDir)
    if (-not $script:State.CopyEnabled) { return '' }
    $total = [long]0
    $files = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($f in (New-Object IO.DirectoryInfo ((ConvertTo-IoPath $LiteralPath))).EnumerateFiles('*', [IO.SearchOption]::AllDirectories)) {
            $total += $f.Length
            $files.Add($f)
            if ($total -gt [long]$script:Config.MaxFolderCopyMB * 1MB) { Write-CFLog "Folder too big to copy fully: $LiteralPath" 'WARN'; break }
        }
    } catch { Write-ScanError $LiteralPath $_ }
    if ($files.Count -eq 0) { return '' }
    if (-not (Test-CopySpace $total)) { return '' }
    $baseIo = (ConvertTo-IoPath $LiteralPath).TrimEnd('\', '/')
    foreach ($f in $files) {
        try {
            $rel = $f.FullName.Substring($baseIo.Length).TrimStart('\', '/')
            $dest = Join-Path $DestinationDir $rel
            [void][IO.Directory]::CreateDirectory((ConvertTo-IoPath ([IO.Path]::GetDirectoryName($dest))))
            $dest = Get-UniquePath $dest
            $src = $null; $dst = $null
            try {
                $src = New-Object IO.FileStream ($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                $dst = New-Object IO.FileStream ((ConvertTo-IoPath $dest), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                $src.CopyTo($dst)
            } finally { if ($null -ne $src) { $src.Dispose() }; if ($null -ne $dst) { $dst.Dispose() } }
            $script:State.CopiedFiles++
            $script:State.CopiedBytes += $f.Length
        } catch { Write-ScanError "Copy failed: $($f.FullName)" $_ }
    }
    $script:State.CopiedFolders.Add(@{ Source = ((Get-DisplayPath $LiteralPath).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar); Dest = $DestinationDir })
    return $DestinationDir
}

function Save-ExtractedEntry {
    # Writes a file found INSIDE an archive next to the copied archive: <archive>__extracted\<entry path>
    param([byte[]]$Bytes, [string]$ArchiveCopyPath, [string]$EntryPath)
    if (-not $script:State.CopyEnabled -or [string]::IsNullOrEmpty($ArchiveCopyPath)) { return '' }
    try {
        $base = $ArchiveCopyPath + '__extracted'
        $parts = @($EntryPath -split '[\\/]' | Where-Object { $_ -ne '' -and $_ -ne '.' -and $_ -ne '..' } | ForEach-Object { Get-SafeName $_ })
        if ($parts.Count -eq 0) { $parts = @('entry') }
        $dest = Join-Path $base ($parts -join [IO.Path]::DirectorySeparatorChar)
        [void][IO.Directory]::CreateDirectory((ConvertTo-IoPath ([IO.Path]::GetDirectoryName($dest))))
        $dest = Get-UniquePath $dest
        [IO.File]::WriteAllBytes((ConvertTo-IoPath $dest), $Bytes)
        $script:State.CopiedFiles++
        return $dest
    } catch { Write-ScanError "Extract failed: $EntryPath" $_; return '' }
}

function Optimize-HitList {
    # Keeps the report readable: drops weak "name mentions wallet/bitcoin" hits when the same file
    # already has a High-confidence hit, and removes duplicate reasons.
    param($Hits)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $hasHigh = $false
    foreach ($h in $Hits) { if ($h.Confidence -eq 'High') { $hasHigh = $true } }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($h in $Hits) {
        if ($hasHigh -and $h.Category -eq 'Keyword in name') { continue }
        $k = $h.Category + '|' + $h.Snippet + '|' + ($h.Reason -replace '\s*\(.*$', '')
        if ($h.Reason -like 'Encrypted Electrum wallet file*') { $k = 'electrum-encrypted' }
        if ($seen.Add($k)) { $out.Add($h) }
    }
    Write-Output -NoEnumerate -InputObject $out
}

function Test-ShouldCopy {
    param($Hits, [bool]$NameMatched)
    foreach ($h in $Hits) {
        if ($h.NoCopy) { continue }
        if ($h.Confidence -eq 'High' -or $h.Confidence -eq 'Medium') { return $true }
        if ($NameMatched -and $h.Category -ne 'Keyword mention') { return $true }
    }
    return $false
}

# =====================================================================================
#  ARCHIVES (ZIP built in; RAR/7z only if 7-Zip is already installed)
# =====================================================================================
function Find-SevenZip {
    $c = @()
    if ($env:ProgramFiles) { $c += (Join-Path $env:ProgramFiles '7-Zip\7z.exe') }
    if (${env:ProgramFiles(x86)}) { $c += (Join-Path ${env:ProgramFiles(x86)} '7-Zip\7z.exe') }
    foreach ($p in $c) { if (Test-Path -LiteralPath $p) { return $p } }
    $cmd = Get-Command '7z.exe', '7z' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return $null
}

function Read-ArchiveEntryBytes {
    # Reader = a ZipArchiveEntry, or @{ Archive = <path>; Entry = <name> } for 7-Zip formats.
    param($Reader, [string]$DisplayPath)
    if ($Reader -is [IO.Compression.ZipArchiveEntry]) {
        $ms = New-Object IO.MemoryStream
        $s = $null
        try { $s = $Reader.Open(); $s.CopyTo($ms); return , $ms.ToArray() }
        catch { Write-ScanError $DisplayPath ('Could not read entry (password-protected or damaged?): ' + $_.Exception.Message); return $null }
        finally { if ($null -ne $s) { $s.Dispose() }; $ms.Dispose() }
    }
    if (-not $script:State.SevenZip) { return $null }
    $t = Join-Path $script:State.TempDir ([guid]::NewGuid().ToString('N'))
    try {
        [void][IO.Directory]::CreateDirectory($t)
        $null = & $script:State.SevenZip 'e' '-y' '-pCRYPTOFINDER-NO-PASSWORD' "-o$t" '--' $Reader.Archive $Reader.Entry 2>&1
        $f = Get-ChildItem -LiteralPath $t -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($f) { return , [IO.File]::ReadAllBytes($f.FullName) }
        Write-ScanError $DisplayPath 'Could not extract entry (password-protected or damaged?)'
        return $null
    } catch { Write-ScanError $DisplayPath $_; return $null }
    finally { Remove-Item -LiteralPath $t -Recurse -Force -ErrorAction SilentlyContinue }
}

function Invoke-EntryCheck {
    # Checks one archive entry (name, and contents in Deep mode). Returns hits.
    param([string]$EntryName, [long]$EntrySize, $Reader, [string]$DisplayPath, [bool]$Deep)
    $hits = New-Object 'System.Collections.Generic.List[object]'
    $leaf = ($EntryName -split '[\\/]')[-1]
    $ext = [IO.Path]::GetExtension($leaf).ToLowerInvariant()
    foreach ($h in (Get-NameHits -Name $leaf -Extension $ext)) { $hits.Add($h) }
    foreach ($mk in $script:AllMarkers) {
        $np = '\' + (Get-NormalizedLowerPath $EntryName)
        if ($np.Contains($mk.Marker)) { $hits.Add((New-Hit $mk.Category $mk.Confidence "Inside archive: $($mk.Name)" '')); break }
    }
    $bytes = $null
    if ($Deep -and $EntrySize -gt 0 -and $EntrySize -le [long]$script:State.MaxContentBytes) {
        $wantSig = $script:SignatureExtensionsDeep -contains $ext
        $wantText = Test-ContentScannable -Extension $ext -Size $EntrySize
        if ($wantSig -or $wantText) {
            $bytes = Read-ArchiveEntryBytes -Reader $Reader -DisplayPath $DisplayPath
            if ($null -ne $bytes -and $bytes.Length -gt 0) {
                if ($wantSig) {
                    $hdr = $bytes
                    $tmpSig = Join-Path $script:State.TempDir ([guid]::NewGuid().ToString('N'))
                    try {
                        [IO.File]::WriteAllBytes($tmpSig, $bytes)
                        foreach ($h in (Find-WalletSignature -Header $hdr -LiteralPath $tmpSig -Size $bytes.Length)) { $hits.Add($h) }
                    } catch { $null = $_ } finally { Remove-Item -LiteralPath $tmpSig -Force -ErrorAction SilentlyContinue }
                }
                if ($wantText) {
                    try { foreach ($h in (Find-CryptoContent -Text (Get-TextFromBytes -Bytes $bytes -Extension $ext) -FileName $leaf)) { $hits.Add($h) } } catch { $null = $_ }
                }
            }
        }
    }
    return @{ Hits = $hits; Bytes = $bytes; Extension = $ext }
}

function Invoke-ZipStreamScan {
    # Lists (and in Deep mode reads) the entries of a ZIP. Works on nested ZIPs via streams.
    param([IO.Stream]$Stream, [string]$DisplayPath, [string]$Segment, [bool]$Deep, [int]$Depth, [ref]$AnyHit, $Pending)
    $zip = $null
    try {
        $zip = New-Object IO.Compression.ZipArchive ($Stream, [IO.Compression.ZipArchiveMode]::Read, $true)
        foreach ($e in $zip.Entries) {
            if ($script:State.StopRequested -or $script:State.SkipRoot) { break }
            if ($e.FullName.EndsWith('/') -or $e.FullName.EndsWith('\')) { continue }
            $entryDisplay = "$DisplayPath > $($e.FullName)"
            $r = Invoke-EntryCheck -EntryName $e.FullName -EntrySize $e.Length -Reader $e -DisplayPath $entryDisplay -Deep $Deep
            if ($r.Hits.Count -gt 0) {
                $AnyHit.Value = $true
                $Pending.Add(@{ Display = $entryDisplay; EntryName = $e.FullName; Hits = (Optimize-HitList $r.Hits); Bytes = $r.Bytes; Size = $e.Length; Modified = $e.LastWriteTime.DateTime })
            }
            # Nested ZIP
            if ($r.Extension -eq '.zip' -and $Depth -lt $script:Config.MaxArchiveDepth -and $e.Length -le [long]$script:State.MaxContentBytes) {
                $inner = $r.Bytes
                if ($null -eq $inner) { $inner = Read-ArchiveEntryBytes -Reader $e -DisplayPath $entryDisplay }
                if ($null -ne $inner) {
                    $ms2 = New-Object IO.MemoryStream (, $inner)
                    try { Invoke-ZipStreamScan -Stream $ms2 -DisplayPath $entryDisplay -Segment $Segment -Deep $Deep -Depth ($Depth + 1) -AnyHit $AnyHit -Pending $Pending }
                    finally { $ms2.Dispose() }
                }
            }
        }
    } catch {
        Write-ScanError $DisplayPath ("ZIP could not be read (damaged or unsupported): " + $_.Exception.Message)
    } finally { if ($null -ne $zip) { $zip.Dispose() } }
}

function Invoke-ArchiveScan {
    param([IO.FileInfo]$File, [string]$DisplayPath, [string]$Segment, [string]$SegmentFolder, [bool]$Deep)
    $ext = $File.Extension.ToLowerInvariant()
    $pending = New-Object 'System.Collections.Generic.List[object]'
    $any = $false
    if ($ext -eq '.zip') {
        $fs = $null
        try {
            $fs = New-Object IO.FileStream ($File.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            Invoke-ZipStreamScan -Stream $fs -DisplayPath $DisplayPath -Segment $Segment -Deep $Deep -Depth 1 -AnyHit ([ref]$any) -Pending $pending
        } catch { Write-ScanError $DisplayPath $_ } finally { if ($null -ne $fs) { $fs.Dispose() } }
    } else {
        if (-not $script:State.SevenZip) { $script:State.SevenZipMissingCount++; return }
        $list = $null
        try { $list = & $script:State.SevenZip 'l' '-slt' '-ba' '-pCRYPTOFINDER-NO-PASSWORD' '--' $File.FullName 2>&1 } catch { Write-ScanError $DisplayPath $_; return }
        $entries = New-Object 'System.Collections.Generic.List[object]'
        $cur = $null
        foreach ($line in $list) {
            $l = [string]$line
            if ($l -match '^Path = (.*)$') { if ($cur) { $entries.Add($cur) }; $cur = @{ Path = $Matches[1]; Size = 0; Folder = $false } }
            elseif ($cur -and $l -match '^Size = (\d+)') { $cur.Size = [long]$Matches[1] }
            elseif ($cur -and $l -match '^Folder = \+') { $cur.Folder = $true }
            elseif ($cur -and $l -match '^Attributes = D') { $cur.Folder = $true }
        }
        if ($cur) { $entries.Add($cur) }
        if ($entries.Count -eq 0 -and (($list | Out-String) -match 'Wrong password|Can not open encrypted|Cannot open encrypted')) {
            Write-ScanError $DisplayPath 'Archive is password-protected; contents could not be listed'
            $nh = Get-NameHits -Name $File.Name -Extension $ext
            if ($nh.Count -gt 0) { [void](Add-Finding -Segment $Segment -Category 'Backup container' -Confidence 'Medium' -Path $DisplayPath -Reason 'Password-protected archive with a crypto-looking name: open it with 7-Zip and your password' -Size $File.Length) }
            return
        }
        foreach ($en in $entries) {
            if ($script:State.StopRequested -or $script:State.SkipRoot) { break }
            if ($en.Folder) { continue }
            $reader = @{ Archive = $File.FullName; Entry = $en.Path }
            $r = Invoke-EntryCheck -EntryName $en.Path -EntrySize $en.Size -Reader $reader -DisplayPath "$DisplayPath > $($en.Path)" -Deep $Deep
            if ($r.Hits.Count -gt 0) { $any = $true; $pending.Add(@{ Display = "$DisplayPath > $($en.Path)"; EntryName = $en.Path; Hits = (Optimize-HitList $r.Hits); Bytes = $r.Bytes; Size = $en.Size; Modified = $null }) }
        }
    }
    if (-not $any) { return }
    # Copy the archive itself once, then the matching entries next to it
    $copy = $null
    if (-not $NoCopy) { $copy = Copy-FileToOutput -LiteralPath $File.FullName -SegmentFolder $SegmentFolder -Size $File.Length }
    foreach ($p in $pending) {
        $extracted = ''
        $wantCopy = Test-ShouldCopy -Hits $p.Hits -NameMatched $true
        if ($copy -and $wantCopy -and $null -ne $p.Bytes) { $extracted = Save-ExtractedEntry -Bytes $p.Bytes -ArchiveCopyPath $copy.Path -EntryPath $p.EntryName }
        $cp = ''
        $hash = ''
        if ($extracted) { $cp = $extracted; $hash = Get-FileSha256 $extracted } elseif ($copy) { $cp = $copy.Path; $hash = $copy.Sha256 }
        foreach ($h in $p.Hits) {
            [void](Add-Finding -Segment $Segment -Category $h.Category -Confidence $h.Confidence -Path $p.Display -Reason $h.Reason -Snippet $h.Snippet -Source 'Inside archive' -Size $p.Size -Modified $p.Modified -CopiedPath $cp -Sha256 $hash)
        }
    }
}

# =====================================================================================
#  FILE + FOLDER WALKER
# =====================================================================================
$script:CloudAttrMask = 0x1000 -bor 0x40000 -bor 0x400000   # Offline | RecallOnOpen | RecallOnDataAccess

function Test-ExcludedDirectory {
    param([string]$DisplayPath, [string]$Name, [int]$Depth)
    if ($script:ExcludeNameSet.Contains($Name)) { return $true }
    if ($Depth -eq 0 -and $script:Config.SkipRootWindowsDir -and $Name -ieq 'Windows') { return $true }
    $low = (Get-NormalizedLowerPath $DisplayPath).TrimEnd('\')
    if ($script:State.ExcludedFull.Contains($low)) { return $true }
    foreach ($e in $script:Config.ExcludePathEndings) { if ($low.EndsWith($e)) { return $true } }
    return $false
}

function Invoke-DirectoryCheck {
    # Known wallet folders (copied as a whole) and folders with crypto-looking names.
    param([string]$DisplayPath, [string]$Segment, [string]$SegmentFolder)
    $low = (Get-NormalizedLowerPath $DisplayPath).TrimEnd('\') + '\'
    foreach ($mk in $script:FolderMarkers) {
        if ($low.EndsWith($mk.Marker) -and $script:State.MarkerSeen.Add($low)) {
            $dest = ''
            if (-not $NoCopy) {
                $destDir = Join-Path (Join-Path (Join-Path $script:State.OutputDir 'Copies') $SegmentFolder) (Get-RelativeCopyPath $DisplayPath)
                $dest = Copy-FolderToOutput -LiteralPath $DisplayPath -DestinationDir $destDir
            }
            [void](Add-Finding -Segment $Segment -Category $mk.Category -Confidence $mk.Confidence -Path $DisplayPath -Reason "Known location: $($mk.Name)" -Source 'Folder' -CopiedPath $dest)
            return
        }
    }
    $leaf = [IO.Path]::GetFileName($DisplayPath.TrimEnd('\', '/'))
    if ($leaf -and $script:FolderNameRx.IsMatch($leaf) -and $low -notmatch '\\program files|\\programdata\\|\\appdata\\local\\programs\\') {
        if ($script:State.FolderNameSeen.Add($low)) {
            [void](Add-Finding -Segment $Segment -Category 'Folder name' -Confidence 'Low' -Path $DisplayPath -Reason "Folder named '$leaf': worth opening and looking through" -Source 'Folder')
        }
    }
}

function Invoke-FileCheck {
    param([IO.FileInfo]$File, [string]$Segment, [string]$SegmentFolder, [bool]$Deep)
    $script:State.Files++
    $name = $File.Name
    $ext = $File.Extension.ToLowerInvariant()
    # Fast path: most files on a disk are of no interest in a Fast scan
    if (-not $Deep -and -not $script:NameQuickRegex.IsMatch($name) -and -not $script:FastExtSet.Contains($ext) -and -not $script:FileMarkerLeafSet.Contains($name)) { return }
    $disp = Get-DisplayPath $File.FullName
    $size = [long]$File.Length
    $hits = New-Object 'System.Collections.Generic.List[object]'
    $attr = [int]$File.Attributes
    $isPlaceholder = (($attr -band $script:CloudAttrMask) -ne 0)
    $canRead = (-not $isPlaceholder) -or $script:State.IncludePlaceholders

    # 1) name rules
    $nameHits = Get-NameHits -Name $name -Extension $ext
    foreach ($h in $nameHits) { $hits.Add($h) }
    $nameMatched = ($nameHits.Count -gt 0)
    # 2) known file locations
    if ($script:FileMarkerLeafSet.Contains($name)) {
        $low = Get-NormalizedLowerPath $disp
        foreach ($mk in $script:FileMarkers) {
            if ($low.EndsWith($mk.Marker)) { $hits.Add((New-Hit $mk.Category $mk.Confidence "Known location: $($mk.Name)" '')); $nameMatched = $true }
        }
    }
    # 3) wallet signatures (header)
    $sigSet = $script:SignatureExtensionsFast
    if ($Deep) { $sigSet = $script:SignatureExtensionsDeep }
    if ($canRead -and $sigSet -contains $ext -and $size -ge 16 -and $size -le [long]$script:Config.MaxSignatureMB * 1MB) {
        try {
            $hdr = Get-FileBytes -LiteralPath $File.FullName -MaxBytes 4096
            foreach ($h in (Find-WalletSignature -Header $hdr -LiteralPath $File.FullName -Size $size)) { $hits.Add($h) }
        } catch { Write-ScanError $disp $_ }
    }
    # 4) contents (Deep)
    $skipContent = $false
    if ($Deep) {
        $lowPath = Get-NormalizedLowerPath $disp
        foreach ($part in $script:Config.ContentSkipPathParts) { if ($lowPath.Contains($part)) { $skipContent = $true; break } }
    }
    if ($Deep -and -not $skipContent -and $canRead -and $size -le [long]$script:State.MaxContentBytes -and (Test-ContentScannable -Extension $ext -Size $size)) {
        try {
            $bytes = Get-FileBytes -LiteralPath $File.FullName -MaxBytes $script:State.MaxContentBytes
            $text = Get-TextFromBytes -Bytes $bytes -Extension $ext
            foreach ($h in (Find-CryptoContent -Text $text -FileName $name)) { $hits.Add($h) }
        } catch { Write-ScanError $disp $_ }
    }
    # 5) archives
    if ($script:ArchiveExtensions -contains $ext -and $canRead) {
        Invoke-ArchiveScan -File $File -DisplayPath $disp -Segment $Segment -SegmentFolder $SegmentFolder -Deep $Deep
    }
    if ($hits.Count -eq 0) { return }
    $hits = Optimize-HitList $hits

    $copy = $null
    $note = ''
    if ($isPlaceholder -and -not $script:State.IncludePlaceholders) { $note = ' [online-only cloud file: not opened or copied]' }
    elseif (-not $NoCopy -and (Test-ShouldCopy -Hits $hits -NameMatched $nameMatched)) {
        $copy = Copy-FileToOutput -LiteralPath $File.FullName -SegmentFolder $SegmentFolder -Size $size
    }
    $created = $null; $modified = $null
    try { $created = $File.CreationTime; $modified = $File.LastWriteTime } catch { $null = $_ }
    foreach ($h in $hits) {
        $cp = ''; $sha = ''
        if ($copy -and -not $h.NoCopy) { $cp = $copy.Path; $sha = $copy.Sha256 }
        [void](Add-Finding -Segment $Segment -Category $h.Category -Confidence $h.Confidence -Path $disp -Reason ($h.Reason + $note) -Snippet $h.Snippet -Source 'File' -Size $size -Created $created -Modified $modified -CopiedPath $cp -Sha256 $sha)
    }
}

function Get-DirectoryEntries {
    # Lists one folder. Falls back to Get-ChildItem with a \\?\ path for very long paths.
    param([string]$DirPath)
    try {
        $di = New-Object IO.DirectoryInfo ((ConvertTo-IoPath $DirPath))
        return , @($di.EnumerateFileSystemInfos())
    } catch [IO.PathTooLongException] {
        try { return , @(Get-ChildItem -LiteralPath ('\\?\' + $DirPath) -Force -ErrorAction Stop) } catch { throw }
    }
}

function Invoke-TreeScan {
    # Walks a folder tree without recursion limits, one try/catch per folder so nothing stops the scan.
    param([string]$Root, [string]$Segment, [string]$SegmentFolder, [bool]$Deep, [bool]$FollowCloudLinks = $false)
    $script:State.SkipRoot = $false
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push(@($Root, 0))
    while ($stack.Count -gt 0) {
        if (Test-StopRequested) { return 'Stopped' }
        if ($script:State.SkipRoot) { $script:State.SkipRoot = $false; return 'Skipped by user' }
        $item = $stack.Pop()
        $dir = [string]$item[0]; $depth = [int]$item[1]
        $script:State.CurrentFolder = $dir
        $script:State.Folders++
        Update-ScanProgress
        if ($depth -gt 0) { Invoke-DirectoryCheck -DisplayPath $dir -Segment $Segment -SegmentFolder $SegmentFolder }
        $entries = $null
        try { $entries = Get-DirectoryEntries $dir } catch {
            if ($depth -eq 0 -and -not (Test-Path -LiteralPath $dir)) { return 'Not available (disconnected?)' }
            Write-ScanError $dir $_
            continue
        }
        $subdirs = New-Object 'System.Collections.Generic.List[string]'
        foreach ($e in $entries) {
            if ($script:State.StopRequested) { break }
            try {
                if ($e -is [IO.DirectoryInfo]) {
                    $dDisp = Get-DisplayPath $e.FullName
                    if (Test-ExcludedDirectory -DisplayPath $dDisp -Name $e.Name -Depth $depth) { continue }
                    $a = [int]$e.Attributes
                    if (($a -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
                        # Junctions/symlinks are skipped (they loop or point elsewhere); cloud placeholders are followed.
                        $isCloud = (($a -band ($script:CloudAttrMask -bor 0x80000 -bor 0x100000)) -ne 0) -or $FollowCloudLinks
                        if (-not $isCloud) { Write-CFLog "Skipped link/junction: $dDisp" 'DEBUG'; continue }
                    }
                    if ($depth -lt 200) { $subdirs.Add($dDisp) }
                } else {
                    if (($script:State.Files % 50) -eq 0) { Update-ScanProgress }
                    if (Test-StopRequested) { break }
                    Invoke-FileCheck -File $e -Segment $Segment -SegmentFolder $SegmentFolder -Deep $Deep
                }
            } catch { Write-ScanError (Get-DisplayPath $e.FullName) $_ }
        }
        for ($i = $subdirs.Count - 1; $i -ge 0; $i--) { $stack.Push(@($subdirs[$i], ($depth + 1))) }
    }
    return 'Completed'
}

# =====================================================================================
#  SEGMENT A: LOCAL, USB AND EXTERNAL DRIVES  (+ system-wide checks)
# =====================================================================================
function Get-UserProfileFolders {
    # All user profile folders on the system drive (old accounts too).
    $list = New-Object 'System.Collections.Generic.List[string]'
    if (-not $script:IsWin) { if ($HOME) { $list.Add($HOME) }; return $list.ToArray() }
    $usersRoot = Join-Path $env:SystemDrive 'Users'
    try {
        foreach ($d in (Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction Stop)) {
            if (@('Public', 'Default', 'Default User', 'All Users', 'defaultuser0', 'WDAGUtilityAccount') -contains $d.Name) { continue }
            if (($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            $list.Add($d.FullName)
        }
    } catch { $null = $_ }
    if ($env:USERPROFILE -and -not ($list -contains $env:USERPROFILE)) { $list.Add($env:USERPROFILE) }
    return $list.ToArray()
}

function Get-LocalDriveList {
    # Fixed, removable (USB) and optical drives. Network/cloud drives belong to Segment B.
    $drives = New-Object 'System.Collections.Generic.List[object]'
    if (-not $script:IsWin) { return $drives.ToArray() }
    $disks = @()
    try { $disks = @(Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction Stop) } catch {
        try { $disks = @(Get-WmiObject -Class Win32_LogicalDisk -ErrorAction Stop) } catch { $disks = @() }
    }
    foreach ($d in $disks) {
        $type = switch ([int]$d.DriveType) { 2 { 'USB / removable' } 3 { 'Local disk' } 5 { 'CD/DVD' } default { $null } }
        if (-not $type) { continue }
        if ([int]$d.DriveType -eq 5 -and -not $d.Size) { continue }
        $label = [string]$d.VolumeName
        if ($label -match '^Google Drive') { continue }   # Google Drive for desktop virtual drive -> Segment B
        $drives.Add([pscustomobject]@{
            Root = ($d.DeviceID + '\'); Letter = $d.DeviceID.Substring(0, 1); Label = $label; Type = $type
            Size = [double]$d.Size; Free = [double]$d.FreeSpace; Selected = $true
        })
    }
    if ($drives.Count -eq 0) {
        foreach ($di in [IO.DriveInfo]::GetDrives()) {
            try {
                if (-not $di.IsReady) { continue }
                if (@('Fixed', 'Removable', 'CDRom') -notcontains [string]$di.DriveType) { continue }
                $drives.Add([pscustomobject]@{ Root = $di.Name; Letter = $di.Name.Substring(0, 1); Label = $di.VolumeLabel; Type = [string]$di.DriveType; Size = [double]$di.TotalSize; Free = [double]$di.AvailableFreeSpace; Selected = $true })
            } catch { $null = $_ }
        }
    }
    if ($ExcludeDrive) { foreach ($d in $drives) { if ($ExcludeDrive -contains $d.Letter) { $d.Selected = $false } } }
    return $drives.ToArray()
}

function Invoke-SystemChecks {
    # Installed wallet / password-manager apps, Windows Credential Manager names, KeePass recent files,
    # recently opened files (Windows "Recent" shortcuts).
    param([string]$Segment = 'A: Drives')
    if (-not $script:IsWin) { return }
    $script:State.CurrentFolder = 'Installed programs'
    Update-ScanProgress -Force
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach ($k in $keys) {
        try {
            foreach ($app in (Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)) {
                $dn = [string]$app.DisplayName
                if (-not $dn) { continue }
                $isWallet = $script:RxWalletName.IsMatch($dn) -and $dn -notmatch 'microsoft|windows|nvidia|intel|amd|realtek|cryptographic|crypto\s*api'
                $isPm = $script:RxPwManagerName.IsMatch($dn)
                if ($isWallet -or $isPm) {
                    $cat = 'Wallet app installed'
                    if ($isPm) { $cat = 'Password manager' }
                    $loc = [string]$app.InstallLocation
                    [void](Add-Finding -Segment $Segment -Category $cat -Confidence 'Medium' -Path "Installed program: $dn" -Reason ("Installed app (version $($app.DisplayVersion)). Open it - it may still hold your wallet/vault." + $(if ($loc) { " Location: $loc" } else { '' })) -Source 'Windows registry')
                }
            }
        } catch { Write-ScanError $k $_ }
    }
    # Windows Credential Manager (names only, never secrets)
    try {
        $out = & cmdkey.exe /list 2>$null
        foreach ($line in $out) {
            if ([string]$line -match '^\s*Target:\s*(.+)$') {
                $t = $Matches[1].Trim()
                if ($script:RxCryptoUrlKeyword.IsMatch($t) -or $script:RxExchanges.IsMatch($t) -or $script:RxPwManagerName.IsMatch($t) -or $script:RxWalletName.IsMatch($t)) {
                    [void](Add-Finding -Segment $Segment -Category 'Password manager' -Confidence 'Low' -Path "Windows Credential Manager: $t" -Reason 'Saved Windows credential with a crypto/exchange/password-manager name (name only; open Control Panel > Credential Manager to see it)' -Source 'Credential Manager')
                }
            }
        }
    } catch { Write-ScanError 'cmdkey' $_ }
    foreach ($prof in (Get-UserProfileFolders)) {
        # KeePass / KeePassXC: databases you opened before (even on drives that are gone)
        $kpCfg = Join-Path $prof 'AppData\Roaming\KeePass\KeePass.config.xml'
        if (Test-Path -LiteralPath $kpCfg) {
            try {
                $xml = [xml](Get-Content -LiteralPath $kpCfg -Raw -ErrorAction Stop)
                foreach ($n in $xml.SelectNodes('//MostRecentlyUsed//Path | //LastUsedFile/Path')) {
                    $p = [Environment]::ExpandEnvironmentVariables($n.InnerText)
                    if ($p) { Add-RecentFileFinding -TargetPath $p -Segment $Segment -Why 'KeePass database you opened before' -Category 'Password manager' }
                }
            } catch { Write-ScanError $kpCfg $_ }
        }
        foreach ($ini in @((Join-Path $prof 'AppData\Roaming\KeePassXC\keepassxc.ini'), (Join-Path $prof 'AppData\Local\KeePassXC\keepassxc.ini'))) {
            if (Test-Path -LiteralPath $ini) {
                try {
                    foreach ($line in (Get-Content -LiteralPath $ini -ErrorAction Stop)) {
                        if ($line -match '^(LastDatabases|LastOpenedDatabases|LastActiveDatabase)\s*=\s*(.+)$') {
                            foreach ($p in ($Matches[2] -split ',')) {
                                $p = $p.Trim().Trim('"').Replace('/', '\')
                                if ($p) { Add-RecentFileFinding -TargetPath $p -Segment $Segment -Why 'KeePassXC database you opened before' -Category 'Password manager' }
                            }
                        }
                    }
                } catch { Write-ScanError $ini $_ }
            }
        }
        # Windows "Recent items" shortcuts with crypto-looking names
        $recent = Join-Path $prof 'AppData\Roaming\Microsoft\Windows\Recent'
        if (Test-Path -LiteralPath $recent) {
            $shell = $null
            try { $shell = New-Object -ComObject WScript.Shell } catch { $shell = $null }
            foreach ($lnk in (Get-ChildItem -LiteralPath $recent -Filter '*.lnk' -File -ErrorAction SilentlyContinue)) {
                $base = [IO.Path]::GetFileNameWithoutExtension($lnk.Name)
                $nh = Get-NameHits -Name $base -Extension ([IO.Path]::GetExtension($base))
                if ($nh.Count -eq 0) { continue }
                $target = ''
                if ($shell) { try { $target = $shell.CreateShortcut($lnk.FullName).TargetPath } catch { $target = '' } }
                if (-not $target) { $target = $base }
                Add-RecentFileFinding -TargetPath $target -Segment $Segment -Why "Recently opened file ($($nh[0].Reason))" -Category $nh[0].Category
            }
        }
    }
}

function Add-RecentFileFinding {
    param([string]$TargetPath, [string]$Segment, [string]$Why, [string]$Category)
    $exists = $false
    try { $exists = Test-Path -LiteralPath $TargetPath } catch { $exists = $false }
    $cp = ''; $sha = ''
    if ($exists -and -not $NoCopy) {
        try {
            $fi = Get-Item -LiteralPath $TargetPath -Force -ErrorAction Stop
            if ($fi -is [IO.FileInfo]) { $c = Copy-FileToOutput -LiteralPath $fi.FullName -SegmentFolder 'A_Drives' -Size $fi.Length; if ($c) { $cp = $c.Path; $sha = $c.Sha256 } }
        } catch { $null = $_ }
    }
    $state = 'The file still EXISTS at this location.'
    if (-not $exists) { $state = 'The file is NOT there now: it was on a drive that is unplugged, renamed or deleted. Plug in your old drives and search for this name.' }
    $conf = 'Medium'
    if ($exists) { $conf = 'High' }
    [void](Add-Finding -Segment $Segment -Category $Category -Confidence $conf -Path $TargetPath -Reason "$Why. $state" -Source 'Recent files' -CopiedPath $cp -Sha256 $sha)
}

function Invoke-SegmentA {
    param([object[]]$Roots, [bool]$Deep)
    $script:State.Segment = 'Segment A: local, USB and external drives'
    Write-Title 'Segment A: local, USB and external drives'
    Write-Info 'Checking installed programs, saved credentials and recently opened files...'
    try { Invoke-SystemChecks } catch { Write-ScanError 'System checks' $_ }
    foreach ($r in $Roots) {
        if ($script:State.StopRequested) { break }
        Write-Info ("Scanning {0} ..." -f $r.Display)
        $t0 = Get-Date
        $before = $script:State.Files
        $status = 'Completed'
        if (-not (Test-Path -LiteralPath $r.Path)) { $status = 'Not available (disconnected?)' }
        else { $status = Invoke-TreeScan -Root $r.Path -Segment 'A: Drives' -SegmentFolder 'A_Drives' -Deep $Deep }
        $script:State.Roots.Add([pscustomobject]@{ Segment = 'A'; Root = $r.Display; Status = $status; Files = ($script:State.Files - $before); Duration = (Format-Elapsed ((Get-Date) - $t0)) })
        Write-Good ("{0}: {1} - {2:N0} files checked" -f $r.Display, $status, ($script:State.Files - $before))
    }
}

# =====================================================================================
#  SEGMENT B: NETWORK SHARES AND CLOUD SYNC FOLDERS
# =====================================================================================
function Get-CloudAndNetworkRoots {
    $roots = New-Object 'System.Collections.Generic.List[object]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $add = {
        param($p, $kind)
        if ([string]::IsNullOrWhiteSpace($p)) { return }
        $p = $p.TrimEnd('\')
        if ($p.Length -eq 2 -and $p[1] -eq ':') { $p += '\' }
        if (-not $seen.Add($p)) { return }
        $exists = $false
        try { $exists = Test-Path -LiteralPath $p } catch { $exists = $false }
        if ($exists) { $roots.Add([pscustomobject]@{ Path = $p; Kind = $kind; Selected = $true; Display = "$kind  -  $p" }) }
    }
    if (-not $script:IsWin) { return $roots.ToArray() }
    foreach ($prof in (Get-UserProfileFolders)) {
        try {
            foreach ($d in (Get-ChildItem -LiteralPath $prof -Directory -Force -ErrorAction SilentlyContinue)) {
                if ($d.Name -like 'OneDrive*') { & $add $d.FullName 'OneDrive' }
                elseif ($d.Name -like 'Dropbox*') { & $add $d.FullName 'Dropbox' }
                elseif ($d.Name -eq 'Google Drive' -or $d.Name -eq 'My Drive') { & $add $d.FullName 'Google Drive' }
                elseif ($d.Name -like 'iCloud*Drive*') { & $add $d.FullName 'iCloud Drive' }
                elseif ($d.Name -eq 'MEGA' -or $d.Name -eq 'MEGAsync') { & $add $d.FullName 'MEGA' }
                elseif ($d.Name -eq 'Box' -or $d.Name -eq 'Box Sync') { & $add $d.FullName 'Box' }
            }
            $docMega = Join-Path $prof 'Documents\MEGA'
            if (Test-Path -LiteralPath $docMega) { & $add $docMega 'MEGA' }
            # Dropbox tells us where it lives
            foreach ($info in @((Join-Path $prof 'AppData\Local\Dropbox\info.json'), (Join-Path $prof 'AppData\Roaming\Dropbox\info.json'))) {
                if (Test-Path -LiteralPath $info) {
                    try {
                        $j = Get-Content -LiteralPath $info -Raw | ConvertFrom-Json
                        foreach ($prop in $j.PSObject.Properties) { if ($prop.Value.path) { & $add $prop.Value.path 'Dropbox' } }
                    } catch { Write-ScanError $info $_ }
                }
            }
        } catch { Write-ScanError $prof $_ }
    }
    foreach ($v in @($env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial)) { & $add $v 'OneDrive' }
    try {
        foreach ($acc in (Get-ChildItem -Path 'HKCU:\Software\Microsoft\OneDrive\Accounts' -ErrorAction SilentlyContinue)) {
            $uf = (Get-ItemProperty -Path $acc.PSPath -ErrorAction SilentlyContinue).UserFolder
            & $add $uf 'OneDrive'
        }
    } catch { $null = $_ }
    # Google Drive for desktop: virtual drive (G: by default) and its registry setting
    try {
        $mp = (Get-ItemProperty -Path 'HKCU:\Software\Google\DriveFS' -ErrorAction SilentlyContinue).DefaultMountPoint
        if ($mp) { & $add $mp 'Google Drive' }
    } catch { $null = $_ }
    $disks = @()
    try { $disks = @(Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction Stop) } catch { $disks = @() }
    foreach ($d in $disks) {
        if ([string]$d.VolumeName -match '^Google Drive') { & $add ($d.DeviceID + '\') 'Google Drive' }
        if ([int]$d.DriveType -eq 4) { & $add ($d.DeviceID + '\') ("Network drive ($($d.ProviderName))") }
    }
    try {
        foreach ($m in (Get-SmbMapping -ErrorAction SilentlyContinue)) {
            if ($m.LocalPath) { & $add ($m.LocalPath + '\') "Network drive ($($m.RemotePath))" } else { & $add $m.RemotePath 'Network share' }
        }
    } catch { $null = $_ }
    try {
        foreach ($line in (& net.exe use 2>$null)) {
            if ([string]$line -match '^\w*\s+([A-Z]:)?\s+(\\\\\S+)') {
                if ($Matches[1]) { & $add ($Matches[1] + '\') "Network drive ($($Matches[2]))" } else { & $add $Matches[2] 'Network share' }
            }
        }
    } catch { $null = $_ }
    return $roots.ToArray()
}

function Invoke-SegmentB {
    param([object[]]$Roots, [bool]$Deep)
    $script:State.Segment = 'Segment B: network shares and cloud folders'
    Write-Title 'Segment B: network shares and cloud-sync folders'
    if (-not $script:State.IncludePlaceholders) {
        Write-Info 'Online-only cloud files are checked by NAME only (opening them would download them).'
    }
    foreach ($r in $Roots) {
        if ($script:State.StopRequested) { break }
        Write-Info ("Scanning {0} ..." -f $r.Display)
        $t0 = Get-Date; $before = $script:State.Files
        $status = 'Not available (disconnected?)'
        if (Test-Path -LiteralPath $r.Path) { $status = Invoke-TreeScan -Root $r.Path -Segment 'B: Cloud/Network' -SegmentFolder 'B_Cloud_Network' -Deep $Deep -FollowCloudLinks $true }
        $script:State.Roots.Add([pscustomobject]@{ Segment = 'B'; Root = $r.Display; Status = $status; Files = ($script:State.Files - $before); Duration = (Format-Elapsed ((Get-Date) - $t0)) })
        Write-Good ("{0}: {1} - {2:N0} files checked" -f $r.Display, $status, ($script:State.Files - $before))
    }
}

# =====================================================================================
#  SEGMENT C: BROWSERS
# =====================================================================================
$script:SqliteSource = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class CryptoFinderSqlite {
    [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_open_v2", CallingConvention = CallingConvention.StdCall)]
    static extern int Open(byte[] filename, out IntPtr db, int flags, IntPtr vfs);
    [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_prepare_v2", CallingConvention = CallingConvention.StdCall)]
    static extern int Prepare(IntPtr db, byte[] sql, int nByte, out IntPtr stmt, IntPtr tail);
    [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_step", CallingConvention = CallingConvention.StdCall)]
    static extern int Step(IntPtr stmt);
    [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_column_count", CallingConvention = CallingConvention.StdCall)]
    static extern int ColumnCount(IntPtr stmt);
    [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_column_text", CallingConvention = CallingConvention.StdCall)]
    static extern IntPtr ColumnText(IntPtr stmt, int col);
    [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_column_bytes", CallingConvention = CallingConvention.StdCall)]
    static extern int ColumnBytes(IntPtr stmt, int col);
    [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_finalize", CallingConvention = CallingConvention.StdCall)]
    static extern int Finalize(IntPtr stmt);
    [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_close", CallingConvention = CallingConvention.StdCall)]
    static extern int Close(IntPtr db);
    [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_errmsg", CallingConvention = CallingConvention.StdCall)]
    static extern IntPtr ErrMsg(IntPtr db);

    static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }
    static string Str(IntPtr p, int len) {
        if (p == IntPtr.Zero) return null;
        byte[] b = new byte[len];
        Marshal.Copy(p, b, 0, len);
        return Encoding.UTF8.GetString(b);
    }
    // Opens OUR COPY of a database (read-write so a -wal file next to it can be applied) and runs one query.
    public static List<string[]> Query(string path, string sql, int maxRows) {
        var rows = new List<string[]>();
        IntPtr db;
        int rc = Open(Z(path), out db, 0x2 /*READWRITE*/, IntPtr.Zero);
        if (rc != 0) { string m = Str(ErrMsg(db), 200); Close(db); throw new Exception("sqlite open failed (" + rc + ")"); }
        try {
            IntPtr stmt;
            byte[] q = Z(sql);
            rc = Prepare(db, q, q.Length, out stmt, IntPtr.Zero);
            if (rc != 0) throw new Exception("sqlite prepare failed (" + rc + ")");
            try {
                int n = ColumnCount(stmt);
                while (Step(stmt) == 100 && rows.Count < maxRows) {
                    var r = new string[n];
                    for (int i = 0; i < n; i++) { IntPtr t = ColumnText(stmt, i); int len = ColumnBytes(stmt, i); r[i] = Str(t, len); }
                    rows.Add(r);
                }
            } finally { Finalize(stmt); }
        } finally { Close(db); }
        return rows;
    }
}
'@

function Initialize-Sqlite {
    if ($null -ne $script:State.SqliteOk) { return $script:State.SqliteOk }
    $script:State.SqliteOk = $false
    if (-not $script:IsWin) { return $false }
    try {
        if (-not ('CryptoFinderSqlite' -as [type])) { Add-Type -TypeDefinition $script:SqliteSource -Language CSharp -ErrorAction Stop }
        $script:State.SqliteOk = $true
    } catch {
        Write-CFLog "SQLite helper not available, using raw text fallback: $($_.Exception.Message)" 'WARN'
    }
    return $script:State.SqliteOk
}

function Invoke-SqliteQuery {
    param([string]$DbPath, [string]$Sql, [int]$MaxRows = 500000)
    if (-not (Initialize-Sqlite)) { throw 'SQLite not available' }
    return , [CryptoFinderSqlite]::Query($DbPath, $Sql, $MaxRows)
}

function Copy-LockedFile {
    # Copies a browser database even while the browser has it open. Returns $true/$false.
    param([string]$Source, [string]$Destination)
    $src = $null; $dst = $null
    try {
        $src = New-Object IO.FileStream ($Source, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Destination))
        $dst = New-Object IO.FileStream ($Destination, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $src.CopyTo($dst)
        return $true
    } catch {
        Write-ScanError $Source ("Could not copy (is the browser open? Close it and run again): " + $_.Exception.Message)
        return $false
    } finally { if ($null -ne $src) { $src.Dispose() }; if ($null -ne $dst) { $dst.Dispose() } }
}

function Copy-SqliteWithSidecars {
    param([string]$Source, [string]$DestDir)
    $dest = Join-Path $DestDir ([IO.Path]::GetFileName($Source))
    if (-not (Copy-LockedFile -Source $Source -Destination $dest)) { return $null }
    foreach ($suffix in '-wal', '-journal') {
        if (Test-Path -LiteralPath ($Source + $suffix)) { [void](Copy-LockedFile -Source ($Source + $suffix) -Destination ($dest + $suffix)) }
    }
    return $dest
}

function Get-UrlCategory {
    # Returns @{Category; Domain} if a URL/title is crypto/exchange/password-manager related, else $null.
    param([string]$Url, [string]$Title = '')
    if ([string]::IsNullOrEmpty($Url)) { return $null }
    $m = $script:RxCryptoUrl.Match($Url)
    if ($m.Success) {
        $d = $m.Groups['d'].Value.ToLowerInvariant()
        $cat = 'Other'
        if ($script:DomainCategory.ContainsKey($d)) { $cat = $script:DomainCategory[$d] }
        return @{ Category = $cat; Domain = $d }
    }
    if ($script:RxCryptoUrlKeyword.IsMatch($Url) -or ($Title -and $script:RxCryptoUrlKeyword.IsMatch($Title))) { return @{ Category = 'Keyword'; Domain = '' } }
    return $null
}

function ConvertFrom-ChromeTime {
    param($Value)
    try { $v = [long]$Value; if ($v -le 0) { return $null }; return [DateTime]::FromFileTimeUtc($v * 10).ToLocalTime() } catch { return $null }
}
function ConvertFrom-UnixMicro {
    param($Value)
    try { $v = [long]$Value; if ($v -le 0) { return $null }; return [DateTimeOffset]::FromUnixTimeMilliseconds([long]($v / 1000)).LocalDateTime } catch { return $null }
}

function Get-UrlsFromRawFile {
    # Fallback when SQLite cannot be used: pulls URLs out of the raw database bytes.
    param([string]$LiteralPath)
    $res = New-Object 'System.Collections.Generic.List[object]'
    try {
        $s = $script:Latin1.GetString([IO.File]::ReadAllBytes($LiteralPath))
        $seen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($m in [regex]::Matches($s, 'https?://[\x21-\x7e]{4,2000}')) {
            $u = $m.Value
            if ($seen.Add($u)) { $res.Add([pscustomobject]@{ Url = $u; Title = ''; Visits = ''; LastVisit = $null }) }
        }
    } catch { Write-ScanError $LiteralPath $_ }
    Write-Output -NoEnumerate -InputObject $res
}

function Get-ChromiumBookmarks {
    param([string]$JsonText)
    $res = New-Object 'System.Collections.Generic.List[object]'
    $j = $JsonText | ConvertFrom-Json
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    foreach ($p in $j.roots.PSObject.Properties) { if ($p.Value -is [psobject]) { $stack.Push(@($p.Value, $p.Name)) } }
    while ($stack.Count -gt 0) {
        $it = $stack.Pop(); $node = $it[0]; $folder = $it[1]
        $props = $node.PSObject.Properties.Name
        if ($props -contains 'type' -and $node.type -eq 'url') {
            $res.Add([pscustomobject]@{ Url = $node.url; Title = $node.name; Folder = $folder })
        } elseif ($props -contains 'children') {
            $f = $folder
            if ($props -contains 'name') { $f = "$folder/$($node.name)" }
            foreach ($c in $node.children) { $stack.Push(@($c, $f)) }
        }
    }
    Write-Output -NoEnumerate -InputObject $res
}

function Get-FirefoxExtensionUuids {
    # prefs.js maps add-on IDs to the internal UUID used for their storage folder.
    param([string]$PrefsText)
    $map = @{}
    $m = [regex]::Match($PrefsText, 'user_pref\("extensions\.webextensions\.uuids",\s*"(?<v>(?:\\.|[^"\\])*)"\);')
    if ($m.Success) {
        $json = $m.Groups['v'].Value -replace '\\"', '"' -replace '\\\\', '\'
        try { $o = $json | ConvertFrom-Json; foreach ($p in $o.PSObject.Properties) { $map[$p.Name] = $p.Value } } catch { $null = $_ }
    }
    return $map
}

function Get-BrowserProfileList {
    $list = New-Object 'System.Collections.Generic.List[object]'
    foreach ($prof in (Get-UserProfileFolders)) {
        $user = Split-Path $prof -Leaf
        foreach ($b in $script:BrowserDefinitions) {
            $root = Join-Path $prof $b.Rel
            if (-not (Test-Path -LiteralPath $root)) { continue }
            $profiles = @()
            if ($b.Type -eq 'Firefox') {
                $profiles = @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue)
            } elseif ($b.RootIsProfile) {
                $profiles = @(Get-Item -LiteralPath $root)
                $side = Join-Path $root '_side_profiles'
                if (Test-Path -LiteralPath $side) { $profiles += @(Get-ChildItem -LiteralPath $side -Directory -ErrorAction SilentlyContinue) }
            } else {
                $profiles = @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' -or $_.Name -like 'Guest Profile' })
            }
            foreach ($p in $profiles) {
                $nice = $p.Name
                if ($b.Type -eq 'Chromium') {
                    $prefs = Join-Path $p.FullName 'Preferences'
                    if (-not (Test-Path -LiteralPath $prefs) -and -not (Test-Path -LiteralPath (Join-Path $p.FullName 'History'))) { continue }
                    try {
                        $raw = [IO.File]::ReadAllText($prefs)
                        $nm = [regex]::Match($raw, '"profile"\s*:\s*\{[^{}]*?"name"\s*:\s*"(?<n>[^"]*)"')
                        if ($nm.Success -and $nm.Groups['n'].Value) { $nice = "$($p.Name) ($($nm.Groups['n'].Value))" }
                    } catch { $null = $_ }
                } elseif (-not (Test-Path -LiteralPath (Join-Path $p.FullName 'places.sqlite')) -and -not (Test-Path -LiteralPath (Join-Path $p.FullName 'prefs.js'))) { continue }
                $list.Add([pscustomobject]@{ Browser = $b.Name; Type = $b.Type; User = $user; Profile = $nice; Path = $p.FullName; Selected = $true; Display = "$($b.Name) - user $user - profile $nice" })
            }
        }
    }
    return $list.ToArray()
}

function Add-BrowserFinding {
    param($Result, [string]$Category, [string]$Confidence, [string]$Reason, [string]$Snippet = '', [string]$CopiedPath = '', [string]$Path = '')
    if (-not $Path) { $Path = $Result.Path }
    [void](Add-Finding -Segment 'C: Browsers' -Category $Category -Confidence $Confidence -Path $Path -Reason ("[$($Result.Browser) / $($Result.User) / $($Result.Profile)] " + $Reason) -Snippet $Snippet -Source 'Browser' -CopiedPath $CopiedPath)
}

function Invoke-ChromiumProfileScan {
    param($BrowserProfile, $Result, [string]$OutDir)
    $p = $BrowserProfile.Path
    # ---- History
    $hist = Join-Path $p 'History'
    if (Test-Path -LiteralPath $hist) {
        $copy = Copy-SqliteWithSidecars -Source $hist -DestDir $OutDir
        if ($copy) {
            $rows = $null
            try {
                $rows = Invoke-SqliteQuery -DbPath $copy -Sql 'SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC'
                foreach ($r in $rows) {
                    $c = Get-UrlCategory -Url $r[0] -Title $r[1]
                    if ($c) { $Result.History.Add([pscustomobject]@{ Category = $c.Category; Url = $r[0]; Title = $r[1]; Visits = $r[2]; LastVisit = (ConvertFrom-ChromeTime $r[3]) }) }
                }
            } catch {
                Write-CFLog "History via raw scan ($($_.Exception.Message)): $hist" 'WARN'
                foreach ($u in (Get-UrlsFromRawFile $copy)) { $c = Get-UrlCategory -Url $u.Url; if ($c) { $u | Add-Member -NotePropertyName Category -NotePropertyValue $c.Category; $Result.History.Add($u) } }
                $Result.Notes.Add('History read with the simpler fallback method: no dates, and the page title may be stuck to the end of the URL.')
            }
        }
    }
    # ---- Bookmarks
    $bm = Join-Path $p 'Bookmarks'
    if (Test-Path -LiteralPath $bm) {
        try {
            [void](Copy-LockedFile -Source $bm -Destination (Join-Path $OutDir 'Bookmarks'))
            foreach ($b in (Get-ChromiumBookmarks ([IO.File]::ReadAllText($bm)))) {
                $c = Get-UrlCategory -Url $b.Url -Title $b.Title
                if ($c) { $Result.Bookmarks.Add([pscustomobject]@{ Category = $c.Category; Url = $b.Url; Title = $b.Title; Folder = $b.Folder }) }
            }
        } catch { Write-ScanError $bm $_ }
    }
    # ---- Saved logins (sites + user names only; passwords are NEVER decrypted)
    foreach ($ldName in 'Login Data', 'Login Data For Account') {
        $ld = Join-Path $p $ldName
        if (-not (Test-Path -LiteralPath $ld)) { continue }
        $tmpDir = Join-Path $script:State.TempDir ([guid]::NewGuid().ToString('N'))
        $copy = Copy-SqliteWithSidecars -Source $ld -DestDir $tmpDir
        if ($copy) {
            try {
                $rows = Invoke-SqliteQuery -DbPath $copy -Sql 'SELECT origin_url, username_value FROM logins'
                foreach ($r in $rows) {
                    $c = Get-UrlCategory -Url $r[0]
                    if ($c) { $Result.Logins.Add([pscustomobject]@{ Category = $c.Category; Url = $r[0]; User = $r[1]; Store = $ldName }) }
                }
            } catch {
                foreach ($u in (Get-UrlsFromRawFile $copy)) { $c = Get-UrlCategory -Url $u.Url; if ($c) { $Result.Logins.Add([pscustomobject]@{ Category = $c.Category; Url = $u.Url; User = ''; Store = $ldName }) } }
            }
        }
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    # ---- Extensions
    $ids = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($sub in 'Extensions', 'Local Extension Settings', 'Sync Extension Settings') {
        $d = Join-Path $p $sub
        if (Test-Path -LiteralPath $d) { foreach ($x in (Get-ChildItem -LiteralPath $d -Directory -ErrorAction SilentlyContinue)) { if ($x.Name -match '^[a-p]{32}$') { [void]$ids.Add($x.Name) } } }
    }
    $idb = Join-Path $p 'IndexedDB'
    if (Test-Path -LiteralPath $idb) { foreach ($x in (Get-ChildItem -LiteralPath $idb -Directory -ErrorAction SilentlyContinue)) { if ($x.Name -match '^chrome-extension_([a-p]{32})_0') { [void]$ids.Add($Matches[1]) } } }
    foreach ($id in $ids) {
        $name = $null; $kind = $null
        if ($script:ExtById.ContainsKey($id)) { $name = $script:ExtById[$id].Name; $kind = $script:ExtById[$id].Kind }
        else {
            $name = Get-ChromiumExtensionName -ProfilePath $p -Id $id
            if ($name -and $script:RxPwManagerName.IsMatch($name)) { $kind = 'PasswordManager' }
            elseif ($name -and $script:RxWalletName.IsMatch($name)) { $kind = 'Wallet' }
        }
        if (-not $kind) { continue }
        $installed = Test-Path -LiteralPath (Join-Path $p "Extensions\$id")
        $dataDirs = @((Join-Path $p "Local Extension Settings\$id"), (Join-Path $p "Sync Extension Settings\$id"), (Join-Path $p "IndexedDB\chrome-extension_${id}_0.indexeddb.leveldb"), (Join-Path $p "IndexedDB\chrome-extension_${id}_0.indexeddb.blob")) | Where-Object { Test-Path -LiteralPath $_ }
        $copied = ''
        if (@($dataDirs).Count -gt 0 -and -not $NoCopy) {
            $extOut = Join-Path $OutDir ('Extensions\' + (Get-SafeName "$name ($id)"))
            foreach ($dd in $dataDirs) { $c = Copy-FolderToOutput -LiteralPath $dd -DestinationDir (Join-Path $extOut (Split-Path $dd -Leaf)); if ($c) { $copied = $extOut } }
        }
        $Result.Extensions.Add([pscustomobject]@{ Name = $name; Id = $id; Kind = $kind; Installed = $installed; HasData = (@($dataDirs).Count -gt 0); CopiedTo = $copied })
        $cat = 'Browser extension'; $conf = 'High'
        if ($kind -eq 'PasswordManager') { $cat = 'Password manager'; $conf = 'Medium' }
        if (@($dataDirs).Count -eq 0) { $conf = 'Medium' }
        $why = "$name extension ($id). "
        if (@($dataDirs).Count -gt 0) { $why += 'Its local data (encrypted vault) was found' + $(if ($copied) { ' and copied' } else { '' }) + '. It can be opened with your password in the same extension.' }
        else { $why += 'Installed, but no local data found.' }
        Add-BrowserFinding -Result $Result -Category $cat -Confidence $conf -Reason $why -CopiedPath $copied -Path (Join-Path $p "Local Extension Settings\$id")
    }
    # ---- Brave built-in wallet
    $prefsFile = Join-Path $p 'Preferences'
    if ($BrowserProfile.Browser -eq 'Brave' -and (Test-Path -LiteralPath $prefsFile)) {
        try {
            $pt = [IO.File]::ReadAllText($prefsFile)
            if ($pt -match '"brave_wallet"|"keyrings"\s*:') {
                $dest = Join-Path $OutDir 'Preferences'
                [void](Copy-LockedFile -Source $prefsFile -Destination $dest)
                Add-BrowserFinding -Result $Result -Category 'Browser extension' -Confidence 'High' -Reason 'Brave built-in Wallet is set up in this profile (its encrypted keyring is stored in the Preferences file, copied).' -CopiedPath $dest -Path $prefsFile
                $Result.Extensions.Add([pscustomobject]@{ Name = 'Brave Wallet (built-in)'; Id = '-'; Kind = 'Wallet'; Installed = $true; HasData = $true; CopiedTo = $dest })
            }
        } catch { Write-ScanError $prefsFile $_ }
    }
}

function Get-ChromiumExtensionName {
    param([string]$ProfilePath, [string]$Id)
    try {
        $base = Join-Path $ProfilePath "Extensions\$Id"
        if (-not (Test-Path -LiteralPath $base)) { return $null }
        $ver = Get-ChildItem -LiteralPath $base -Directory -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $ver) { return $null }
        $man = Get-Content -LiteralPath (Join-Path $ver.FullName 'manifest.json') -Raw -ErrorAction Stop | ConvertFrom-Json
        $name = [string]$man.name
        if ($name -match '^__MSG_(.+)__$') {
            $key = $Matches[1]
            foreach ($loc in @('en', 'en_US', 'pt_BR', [string]$man.default_locale)) {
                $mf = Join-Path $ver.FullName "_locales\$loc\messages.json"
                if ($loc -and (Test-Path -LiteralPath $mf)) {
                    $msgs = Get-Content -LiteralPath $mf -Raw | ConvertFrom-Json
                    foreach ($pp in $msgs.PSObject.Properties) { if ($pp.Name -ieq $key) { return [string]$pp.Value.message } }
                }
            }
        }
        return $name
    } catch { return $null }
}

function Invoke-FirefoxProfileScan {
    param($BrowserProfile, $Result, [string]$OutDir)
    $p = $BrowserProfile.Path
    $places = Join-Path $p 'places.sqlite'
    if (Test-Path -LiteralPath $places) {
        $copy = Copy-SqliteWithSidecars -Source $places -DestDir $OutDir
        if ($copy) {
            try {
                foreach ($r in (Invoke-SqliteQuery -DbPath $copy -Sql 'SELECT url, title, visit_count, last_visit_date FROM moz_places ORDER BY last_visit_date DESC')) {
                    $c = Get-UrlCategory -Url $r[0] -Title $r[1]
                    if ($c) { $Result.History.Add([pscustomobject]@{ Category = $c.Category; Url = $r[0]; Title = $r[1]; Visits = $r[2]; LastVisit = (ConvertFrom-UnixMicro $r[3]) }) }
                }
                foreach ($r in (Invoke-SqliteQuery -DbPath $copy -Sql 'SELECT b.title, p.url FROM moz_bookmarks b JOIN moz_places p ON b.fk = p.id')) {
                    $c = Get-UrlCategory -Url $r[1] -Title $r[0]
                    if ($c) { $Result.Bookmarks.Add([pscustomobject]@{ Category = $c.Category; Url = $r[1]; Title = $r[0]; Folder = '' }) }
                }
            } catch {
                foreach ($u in (Get-UrlsFromRawFile $copy)) { $c = Get-UrlCategory -Url $u.Url; if ($c) { $u | Add-Member -NotePropertyName Category -NotePropertyValue $c.Category; $Result.History.Add($u) } }
                $Result.Notes.Add('History read with the raw fallback method (no titles/dates; bookmarks mixed in).')
            }
        }
    }
    # Saved logins: site names only (logins.json keeps user names and passwords encrypted)
    $lj = Join-Path $p 'logins.json'
    if (Test-Path -LiteralPath $lj) {
        try {
            $j = Get-Content -LiteralPath $lj -Raw | ConvertFrom-Json
            foreach ($l in $j.logins) {
                $c = Get-UrlCategory -Url ([string]$l.hostname)
                if ($c) { $Result.Logins.Add([pscustomobject]@{ Category = $c.Category; Url = $l.hostname; User = '(encrypted)'; Store = 'logins.json' }) }
            }
        } catch { Write-ScanError $lj $_ }
    }
    # Extensions
    $ej = Join-Path $p 'extensions.json'
    $prefs = Join-Path $p 'prefs.js'
    if (Test-Path -LiteralPath $ej) {
        try {
            $uuids = @{}
            if (Test-Path -LiteralPath $prefs) { $uuids = Get-FirefoxExtensionUuids ([IO.File]::ReadAllText($prefs)) }
            $j = Get-Content -LiteralPath $ej -Raw | ConvertFrom-Json
            foreach ($a in $j.addons) {
                $id = [string]$a.id
                $name = ''
                try { $name = [string]$a.defaultLocale.name } catch { $name = '' }
                $kind = $null
                $known = $script:KnownFirefoxAddons | Where-Object { $_.Id -eq $id } | Select-Object -First 1
                if ($known) { $kind = $known.Kind; if (-not $name) { $name = $known.Name } }
                elseif ($name -and $script:RxPwManagerName.IsMatch($name)) { $kind = 'PasswordManager' }
                elseif ($name -and $script:RxWalletName.IsMatch($name)) { $kind = 'Wallet' }
                if (-not $kind -or $kind -eq 'Ignore') { continue }
                $copied = ''
                $hasData = $false
                if ($uuids.ContainsKey($id)) {
                    $storeRoot = Join-Path $p 'storage\default'
                    foreach ($sd in (Get-ChildItem -LiteralPath $storeRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "moz-extension+++$($uuids[$id])*" })) {
                        $hasData = $true
                        if (-not $NoCopy) {
                            $c = Copy-FolderToOutput -LiteralPath $sd.FullName -DestinationDir (Join-Path $OutDir ('Extensions\' + (Get-SafeName "$name") + '\' + (Get-SafeName $sd.Name)))
                            if ($c) { $copied = (Join-Path $OutDir ('Extensions\' + (Get-SafeName "$name"))) }
                        }
                    }
                }
                $Result.Extensions.Add([pscustomobject]@{ Name = $name; Id = $id; Kind = $kind; Installed = $true; HasData = $hasData; CopiedTo = $copied })
                $cat = 'Browser extension'; $conf = 'High'
                if ($kind -eq 'PasswordManager') { $cat = 'Password manager'; $conf = 'Medium' }
                if (-not $hasData) { $conf = 'Medium' }
                Add-BrowserFinding -Result $Result -Category $cat -Confidence $conf -Reason ("$name add-on ($id)." + $(if ($hasData) { ' Its local data was found' + $(if ($copied) { ' and copied.' } else { '.' }) } else { ' No local data found.' })) -CopiedPath $copied
            }
        } catch { Write-ScanError $ej $_ }
    }
}

function Invoke-SegmentC {
    param([object[]]$Profiles)
    $script:State.Segment = 'Segment C: browsers'
    Write-Title 'Segment C: browsers (history, bookmarks, saved-login sites, extensions)'
    if ($script:IsWin) {
        $running = @(Get-Process -Name chrome, msedge, brave, opera, firefox, vivaldi -ErrorAction SilentlyContinue)
        if ($running.Count -gt 0) {
            Write-Warn ('These browsers are open: ' + (($running | Select-Object -ExpandProperty ProcessName -Unique) -join ', '))
            Write-Info 'Closing them gives the most complete results (their files are locked while open).'
            if ($script:State.Interactive) { [void](Read-Host '  Close them now if you can, then press Enter to continue') }
        }
    }
    if (-not (Initialize-Sqlite)) { Write-Warn 'Built-in SQLite not available: using a simpler method (URLs only, no page titles or dates).' }
    foreach ($pr in $Profiles) {
        if ($script:State.StopRequested) { break }
        Write-Info ("Checking {0} ..." -f $pr.Display)
        $script:State.CurrentFolder = $pr.Path
        Update-ScanProgress -Force
        $res = [pscustomobject]@{
            Browser = $pr.Browser; User = $pr.User; Profile = $pr.Profile; Path = $pr.Path
            History = New-Object 'System.Collections.Generic.List[object]'
            Bookmarks = New-Object 'System.Collections.Generic.List[object]'
            Logins = New-Object 'System.Collections.Generic.List[object]'
            Extensions = New-Object 'System.Collections.Generic.List[object]'
            Notes = New-Object 'System.Collections.Generic.List[string]'
            OutDir = ''
        }
        $outDir = Join-Path $script:State.OutputDir ('Browsers\' + (Get-SafeName $pr.Browser) + '\' + (Get-SafeName "$($pr.User)_$($pr.Profile)"))
        $res.OutDir = $outDir
        try {
            [void][IO.Directory]::CreateDirectory($outDir)
            if ($pr.Type -eq 'Firefox') { Invoke-FirefoxProfileScan -BrowserProfile $pr -Result $res -OutDir $outDir }
            else { Invoke-ChromiumProfileScan -BrowserProfile $pr -Result $res -OutDir $outDir }
        } catch { Write-ScanError $pr.Path $_ }
        # Summary findings per profile
        foreach ($grp in @($res.History | Group-Object Category)) {
            $conf = 'Low'
            if (@('Exchange', 'Wallet site', 'Password manager') -contains $grp.Name) { $conf = 'Medium' }
            $cat = 'Browser history'
            if ($grp.Name -eq 'Password manager') { $cat = 'Password manager' }
            $top = ($grp.Group | Select-Object -First 15 | ForEach-Object { $_.Url }) -join "`n"
            Add-BrowserFinding -Result $res -Category $cat -Confidence $conf -Reason "$($grp.Count) visited page(s) of type '$($grp.Name)' (full list in the Browsers section)" -Snippet $top -CopiedPath $outDir -Path (Join-Path $pr.Path 'History')
        }
        if ($res.Bookmarks.Count -gt 0) {
            Add-BrowserFinding -Result $res -Category 'Browser history' -Confidence 'Medium' -Reason "$($res.Bookmarks.Count) crypto/exchange/password-manager bookmark(s)" -Snippet (($res.Bookmarks | Select-Object -First 15 | ForEach-Object { "$($_.Title) - $($_.Url)" }) -join "`n") -CopiedPath $outDir -Path (Join-Path $pr.Path 'Bookmarks')
        }
        if ($res.Logins.Count -gt 0) {
            Add-BrowserFinding -Result $res -Category 'Saved login' -Confidence 'Medium' -Reason "The browser has saved logins for $($res.Logins.Count) crypto/exchange/password-manager site(s). Open the browser's password settings to view them (passwords were NOT read)." -Snippet (($res.Logins | ForEach-Object { "$($_.Url)  user: $($_.User)" }) -join "`n") -Path (Join-Path $pr.Path 'Login Data')
        }
        $script:State.Browsers.Add($res)
        $script:State.Roots.Add([pscustomobject]@{ Segment = 'C'; Root = $pr.Display; Status = 'Completed'; Files = 0; Duration = '' })
        Write-Good ("{0}: {1} history, {2} bookmarks, {3} saved-login sites, {4} extensions of interest" -f $pr.Browser, $res.History.Count, $res.Bookmarks.Count, $res.Logins.Count, $res.Extensions.Count)
    }
}

# =====================================================================================
#  REPORT (HTML + CSV)
# =====================================================================================
function ConvertTo-Html5Text { param($Value) if ($null -eq $Value) { return '' }; return [Net.WebUtility]::HtmlEncode([string]$Value) }

function ConvertTo-FileUri {
    param([string]$LiteralPath)
    if ([string]::IsNullOrEmpty($LiteralPath)) { return '' }
    $p = $LiteralPath
    $i = $p.IndexOf(' > ')            # "archive.zip > entry" -> link to the archive
    if ($i -gt 0) { $p = $p.Substring(0, $i) }
    if ($p -notmatch '^[A-Za-z]:[\\/]|^\\\\|^/') { return '' }
    try { return ([Uri]$p).AbsoluteUri } catch { return '' }
}

function Get-ConfidenceRank { param([string]$c) switch ($c) { 'High' { 0 } 'Medium' { 1 } default { 2 } } }

function Get-SummarySentence {
    $f = $script:Findings
    $wallets = @($f | Where-Object { $_.Category -eq 'Wallet file' -and $_.Confidence -eq 'High' }).Count
    $seeds = @($f | Where-Object { $_.Category -eq 'Seed phrase' -and $_.Confidence -ne 'Low' }).Count
    $keys = @($f | Where-Object { $_.Category -eq 'Private key' -and $_.Confidence -ne 'Low' }).Count
    $ext = @($f | Where-Object { $_.Category -eq 'Browser extension' }).Count
    $pm = @($f | Where-Object { $_.Category -eq 'Password manager' -and $_.Confidence -ne 'Low' }).Count
    $exch = @($f | Where-Object { $_.Category -eq 'Exchange' -or $_.Category -eq 'Saved login' -or $_.Category -eq 'Browser history' }).Count
    $parts = @()
    $parts += "$wallets likely wallet file(s)"
    $parts += "$seeds possible seed phrase(s)"
    $parts += "$keys possible private key(s)"
    $parts += "$ext wallet browser extension(s)"
    $parts += "$pm password-manager item(s)"
    $parts += "$exch exchange / browser trace(s)"
    return ('We found ' + ($parts -join ', ') + '.')
}

function Write-FindingsCsv {
    param([string]$LiteralPath)
    $script:Findings | Sort-Object @{ Expression = { Get-ConfidenceRank $_.Confidence } }, Category, Path |
        Select-Object Id, Confidence, Category, Segment, Path, Source, Size, Created, Modified, Reason, Snippet, CopiedPath, Sha256 |
        Export-Csv -LiteralPath $LiteralPath -NoTypeInformation -Encoding UTF8
}

function Get-FindingRowsHtml {
    param([object[]]$Items, [string]$OutputDir)
    $sb = New-Object Text.StringBuilder
    foreach ($f in $Items) {
        $uri = ConvertTo-FileUri $f.Path
        $pathHtml = ConvertTo-Html5Text $f.Path
        if ($uri) { $pathHtml = '<a href="' + (ConvertTo-Html5Text $uri) + '">' + $pathHtml + '</a>' }
        $copyHtml = ''
        if ($f.CopiedPath) {
            $rel = $f.CopiedPath
            if ($OutputDir -and $rel.StartsWith($OutputDir, [StringComparison]::OrdinalIgnoreCase)) { $rel = $rel.Substring($OutputDir.Length).TrimStart('\', '/') }
            $cu = ConvertTo-FileUri $f.CopiedPath
            if ($cu) { $copyHtml = '<a href="' + (ConvertTo-Html5Text $cu) + '">' + (ConvertTo-Html5Text $rel) + '</a>' } else { $copyHtml = ConvertTo-Html5Text $rel }
        }
        $size = ''
        if ($f.Size -ge 0) { $size = Format-Size $f.Size }
        $dates = ''
        if ($f.Created) { $dates += 'Created ' + ([datetime]$f.Created).ToString('yyyy-MM-dd HH:mm') }
        if ($f.Modified) { $dates += '<br>Modified ' + ([datetime]$f.Modified).ToString('yyyy-MM-dd HH:mm') }
        $snip = ''
        if ($f.Snippet) { $snip = '<pre>' + (ConvertTo-Html5Text $f.Snippet) + '</pre>' }
        [void]$sb.Append('<tr data-conf="' + $f.Confidence + '" data-cat="' + (ConvertTo-Html5Text $f.Category) + '">')
        [void]$sb.Append('<td data-sort="' + (Get-ConfidenceRank $f.Confidence) + '"><span class="badge ' + $f.Confidence.ToLower() + '">' + $f.Confidence + '</span></td>')
        [void]$sb.Append('<td>' + (ConvertTo-Html5Text $f.Category) + '</td>')
        [void]$sb.Append('<td class="path">' + $pathHtml + '<div class="muted">' + (ConvertTo-Html5Text $f.Segment) + ' &middot; ' + (ConvertTo-Html5Text $f.Source) + '</div></td>')
        [void]$sb.Append('<td>' + (ConvertTo-Html5Text $f.Reason) + $snip + '</td>')
        [void]$sb.Append('<td class="path">' + $copyHtml + '</td>')
        [void]$sb.Append('<td data-sort="' + $f.Size + '">' + $size + '</td>')
        [void]$sb.Append('<td class="small">' + $dates + '</td>')
        [void]$sb.Append('<td class="hash">' + (ConvertTo-Html5Text $f.Sha256) + '</td>')
        [void]$sb.AppendLine('</tr>')
    }
    return $sb.ToString()
}

function Write-HtmlReport {
    param([string]$LiteralPath)
    $st = $script:State
    $end = $st.EndTime
    if (-not $end) { $end = Get-Date }
    $dur = Format-Elapsed ($end - $st.StartTime)
    $sorted = @($script:Findings | Sort-Object @{ Expression = { Get-ConfidenceRank $_.Confidence } }, Category, Path)
    $top = @($sorted | Where-Object { $_.Confidence -eq 'High' })
    $cats = @($script:Findings | Group-Object Category | Sort-Object Count -Descending)
    $h = New-Object Text.StringBuilder
    $css = @'
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--muted:#667085;--line:#e3e6eb;--high:#0b7a3e;--med:#b26b00;--low:#5b6474;--warn:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--card:#1d2026;--ink:#e8eaed;--muted:#9aa3b2;--line:#2c313a;--high:#3ccf7e;--med:#f0a630;--low:#9aa3b2;--warn:#ff6b5e}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 "Segoe UI",system-ui,sans-serif}
.wrap{max-width:1500px;margin:0 auto;padding:16px}
.banner{background:var(--warn);color:#fff;padding:14px 18px;border-radius:8px;font-weight:600;font-size:15px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 18px;margin:14px 0}
h1{font-size:24px;margin:16px 0 4px}h2{font-size:18px;margin:0 0 10px}h3{font-size:15px;margin:14px 0 6px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.stat{border:1px solid var(--line);border-radius:8px;padding:10px}.stat b{display:block;font-size:22px}
.muted{color:var(--muted);font-size:12px}.small{font-size:12px;white-space:nowrap}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{position:sticky;top:0;background:var(--card)}.sortable th{cursor:pointer;user-select:none}.sortable th:after{content:" \2195";color:var(--muted)}
td.path{word-break:break-all;max-width:420px}td.hash{font-family:Consolas,monospace;font-size:11px;word-break:break-all;max-width:160px}
pre{white-space:pre-wrap;word-break:break-all;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:6px 8px;margin:6px 0 0;font:12px Consolas,monospace;max-height:260px;overflow:auto}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-weight:600;font-size:12px;color:#fff}
.badge.high{background:var(--high)}.badge.medium{background:var(--med)}.badge.low{background:var(--low)}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px}.filters input,.filters select{padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink);font:inherit}
.filters input{flex:1;min-width:200px}a{color:inherit}details summary{cursor:pointer;font-weight:600}
.scroll{overflow-x:auto}ol li,ul li{margin:4px 0}
'@
    [void]$h.AppendLine('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CryptoFinder Report</title><style>' + $css + '</style></head><body><div class="wrap">')
    [void]$h.AppendLine('<div class="banner">WARNING: This file contains UNMASKED secrets (seed phrases, keys, passwords). Anyone who sees it can take your funds. Keep it on an encrypted or offline drive, never upload or e-mail it, and delete it when you are done.</div>')
    $title = 'CryptoFinder report'
    if ($st.Partial) { $title += ' (PARTIAL - the scan was stopped early)' }
    [void]$h.AppendLine('<h1>' + (ConvertTo-Html5Text $title) + '</h1><div class="muted">Created ' + (Get-Date).ToString('yyyy-MM-dd HH:mm') + ' on ' + (ConvertTo-Html5Text $env:COMPUTERNAME) + ' &middot; CryptoFinder ' + $script:Config.Version + '</div>')

    # Summary
    [void]$h.AppendLine('<div class="card"><h2>Summary</h2><p><b>' + (ConvertTo-Html5Text (Get-SummarySentence)) + '</b></p><div class="grid">')
    foreach ($c in 'High', 'Medium', 'Low') {
        $n = @($script:Findings | Where-Object { $_.Confidence -eq $c }).Count
        [void]$h.AppendLine('<div class="stat"><span class="badge ' + $c.ToLower() + '">' + $c + '</span><b>' + $n + '</b><span class="muted">findings</span></div>')
    }
    [void]$h.AppendLine('<div class="stat"><b>' + ('{0:N0}' -f $st.Files) + '</b><span class="muted">files checked</span></div>')
    [void]$h.AppendLine('<div class="stat"><b>' + $dur + '</b><span class="muted">duration</span></div>')
    [void]$h.AppendLine('<div class="stat"><b>' + $st.CopiedFiles + '</b><span class="muted">files copied (' + (Format-Size $st.CopiedBytes) + ')</span></div>')
    [void]$h.AppendLine('<div class="stat"><b>' + $st.ErrorCount + '</b><span class="muted">folders/files that could not be read</span></div></div>')
    [void]$h.AppendLine('<h3>By category</h3><table><tr><th>Category</th><th>High</th><th>Medium</th><th>Low</th><th>Total</th></tr>')
    foreach ($g in $cats) {
        $hi = @($g.Group | Where-Object { $_.Confidence -eq 'High' }).Count; $me = @($g.Group | Where-Object { $_.Confidence -eq 'Medium' }).Count; $lo = @($g.Group | Where-Object { $_.Confidence -eq 'Low' }).Count
        [void]$h.AppendLine("<tr><td>$(ConvertTo-Html5Text $g.Name)</td><td>$hi</td><td>$me</td><td>$lo</td><td>$($g.Count)</td></tr>")
    }
    [void]$h.AppendLine('</table>')
    [void]$h.AppendLine('<h3>Scan settings</h3><table>')
    foreach ($k in $st.Settings.Keys) { [void]$h.AppendLine('<tr><td>' + (ConvertTo-Html5Text $k) + '</td><td>' + (ConvertTo-Html5Text $st.Settings[$k]) + '</td></tr>') }
    [void]$h.AppendLine('</table><h3>Drives, folders and browser profiles</h3><table><tr><th>Segment</th><th>Location</th><th>Result</th><th>Files</th><th>Time</th></tr>')
    foreach ($r in $st.Roots) { [void]$h.AppendLine("<tr><td>$($r.Segment)</td><td>$(ConvertTo-Html5Text $r.Root)</td><td>$(ConvertTo-Html5Text $r.Status)</td><td>$('{0:N0}' -f $r.Files)</td><td>$($r.Duration)</td></tr>") }
    [void]$h.AppendLine('</table>')
    if ($st.SevenZipMissingCount -gt 0) {
        [void]$h.AppendLine('<p class="muted">' + $st.SevenZipMissingCount + ' RAR/7z archive(s) were checked by name only because 7-Zip is not installed. Install 7-Zip and run again to look inside them.</p>')
    }
    [void]$h.AppendLine('</div>')

    # Most likely finds
    [void]$h.AppendLine('<div class="card"><h2>Most likely finds (' + $top.Count + ')</h2>')
    if ($top.Count -eq 0) { [void]$h.AppendLine('<p>No high-confidence finds. Look through the Medium items below, and try a Deep scan and any old drives or backups you have.</p>') }
    else {
        [void]$h.AppendLine('<div class="scroll"><table class="sortable"><thead><tr><th>Confidence</th><th>Category</th><th>Where (original)</th><th>Why / what was found</th><th>Copy in results folder</th><th>Size</th><th>Dates</th><th>SHA-256 of copy</th></tr></thead><tbody>')
        [void]$h.Append((Get-FindingRowsHtml -Items $top -OutputDir $st.OutputDir))
        [void]$h.AppendLine('</tbody></table></div>')
    }
    [void]$h.AppendLine('</div>')

    # All findings
    [void]$h.AppendLine('<div class="card"><h2>All findings (' + $sorted.Count + ')</h2><div class="filters"><input id="q" type="search" placeholder="Filter: type any text (path, word, exchange...)"><select id="fc"><option value="">All confidence levels</option><option>High</option><option>Medium</option><option>Low</option></select><select id="fk"><option value="">All categories</option>')
    foreach ($g in ($cats | Sort-Object Name)) { [void]$h.AppendLine('<option>' + (ConvertTo-Html5Text $g.Name) + '</option>') }
    [void]$h.AppendLine('</select><span id="cnt" class="muted"></span></div><div class="scroll"><table id="all" class="sortable"><thead><tr><th>Confidence</th><th>Category</th><th>Where (original)</th><th>Why / what was found</th><th>Copy in results folder</th><th>Size</th><th>Dates</th><th>SHA-256 of copy</th></tr></thead><tbody>')
    [void]$h.Append((Get-FindingRowsHtml -Items $sorted -OutputDir $st.OutputDir))
    [void]$h.AppendLine('</tbody></table></div></div>')

    # Browsers
    [void]$h.AppendLine('<div class="card"><h2>Browsers</h2>')
    if ($st.Browsers.Count -eq 0) { [void]$h.AppendLine('<p class="muted">Browsers were not scanned (Segment C not selected) or none were found.</p>') }
    foreach ($b in $st.Browsers) {
        [void]$h.AppendLine('<details open><summary>' + (ConvertTo-Html5Text "$($b.Browser) - user $($b.User) - profile $($b.Profile)") + ' &middot; ' + $b.History.Count + ' history, ' + $b.Bookmarks.Count + ' bookmarks, ' + $b.Logins.Count + ' saved-login sites, ' + $b.Extensions.Count + ' extensions</summary>')
        [void]$h.AppendLine('<div class="muted">' + (ConvertTo-Html5Text $b.Path) + '</div>')
        foreach ($n in $b.Notes) { [void]$h.AppendLine('<div class="muted">' + (ConvertTo-Html5Text $n) + '</div>') }
        if ($b.Extensions.Count -gt 0) {
            [void]$h.AppendLine('<h3>Wallet / password-manager extensions</h3><table><tr><th>Name</th><th>Type</th><th>ID</th><th>Installed</th><th>Vault data found</th><th>Copied to</th></tr>')
            foreach ($e in $b.Extensions) { [void]$h.AppendLine("<tr><td>$(ConvertTo-Html5Text $e.Name)</td><td>$($e.Kind)</td><td>$(ConvertTo-Html5Text $e.Id)</td><td>$($e.Installed)</td><td>$($e.HasData)</td><td class=""path"">$(ConvertTo-Html5Text $e.CopiedTo)</td></tr>") }
            [void]$h.AppendLine('</table>')
        }
        if ($b.Logins.Count -gt 0) {
            [void]$h.AppendLine('<h3>Saved logins for these sites (passwords not read)</h3><table><tr><th>Type</th><th>Site</th><th>User name</th></tr>')
            foreach ($l in $b.Logins) { [void]$h.AppendLine("<tr><td>$(ConvertTo-Html5Text $l.Category)</td><td class=""path"">$(ConvertTo-Html5Text $l.Url)</td><td>$(ConvertTo-Html5Text $l.User)</td></tr>") }
            [void]$h.AppendLine('</table>')
        }
        if ($b.Bookmarks.Count -gt 0) {
            [void]$h.AppendLine('<h3>Bookmarks</h3><table><tr><th>Type</th><th>Title</th><th>URL</th><th>Folder</th></tr>')
            foreach ($l in $b.Bookmarks) { [void]$h.AppendLine("<tr><td>$(ConvertTo-Html5Text $l.Category)</td><td>$(ConvertTo-Html5Text $l.Title)</td><td class=""path"">$(ConvertTo-Html5Text $l.Url)</td><td>$(ConvertTo-Html5Text $l.Folder)</td></tr>") }
            [void]$h.AppendLine('</table>')
        }
        if ($b.History.Count -gt 0) {
            [void]$h.AppendLine('<h3>History</h3><div class="scroll"><table class="sortable"><thead><tr><th>Type</th><th>Last visit</th><th>Visits</th><th>Title</th><th>URL</th></tr></thead><tbody>')
            foreach ($l in ($b.History | Select-Object -First 3000)) {
                $lv = ''
                if ($l.LastVisit) { $lv = ([datetime]$l.LastVisit).ToString('yyyy-MM-dd') }
                [void]$h.AppendLine("<tr><td>$(ConvertTo-Html5Text $l.Category)</td><td>$lv</td><td>$(ConvertTo-Html5Text $l.Visits)</td><td>$(ConvertTo-Html5Text $l.Title)</td><td class=""path"">$(ConvertTo-Html5Text $l.Url)</td></tr>")
            }
            [void]$h.AppendLine('</tbody></table></div>')
            if ($b.History.Count -gt 3000) { [void]$h.AppendLine('<p class="muted">Only the 3000 most recent are shown. The full history copy is in the results folder.</p>') }
        }
        [void]$h.AppendLine('</details><hr>')
    }
    [void]$h.AppendLine('</div>')

    # Next steps
    [void]$h.AppendLine(@'
<div class="card"><h2>Next steps (plain language)</h2>
<ol>
<li><b>Start with "Most likely finds".</b> Work on COPIES (in the results folder), never on the originals. Keep the originals where they are until your funds are safe.</li>
<li><b>Seed phrase found (12/24 words)?</b> That alone restores the wallet. Install the wallet app from its OFFICIAL site, disconnect from the internet if you like, choose "Restore / I already have a seed", and type the words in order. For Bitcoin: <i>Electrum</i> (Standard wallet &gt; "I already have a seed"; if it says the seed is BIP39, tick "Options &gt; BIP39 seed") or <i>Sparrow</i> (New wallet &gt; "Recovery words"). For Ethereum/tokens: MetaMask "Import using Secret Recovery Phrase". If the checksum was NOT valid, a word may be misspelled or two words swapped; a slip of paper or second copy may have the correct version.</li>
<li><b>Electrum wallet file</b> (default_wallet or a file in an "Electrum\wallets" folder): install Electrum, then File &gt; Open and pick the COPY. Electrum asks for the wallet password if it is encrypted.</li>
<li><b>wallet.dat (Bitcoin Core):</b> install Bitcoin Core, close it, put the COPY into %APPDATA%\Bitcoin\wallets\ (create the folder if needed), start Bitcoin Core and use File &gt; Open Wallet (or Restore Wallet in newer versions). It needs to sync to show the balance (or use the pruned mode to save space). If it says "encrypted", you need the wallet passphrase.</li>
<li><b>Ethereum keystore (UTC--... file):</b> open MetaMask &gt; Import account &gt; JSON file, or MyEtherWallet offline, and enter the password you set long ago.</li>
<li><b>MetaMask / other extension vault</b> (folder copied under Browsers\...\Extensions): if the extension still works in that browser profile, just open it and type your password, then go to Settings &gt; Security &gt; Reveal Secret Recovery Phrase and write it down on paper. If the browser profile is gone, the copied vault can be decrypted with your password using MetaMask's official "Vault Decryptor" (metamask.github.io/vault-decryptor), which can be saved and run offline.</li>
<li><b>Private key (WIF, starts with 5, K or L):</b> Electrum &gt; New wallet &gt; "Import Bitcoin addresses or private keys". <b>xprv</b> keys can be imported in Electrum as "Use a master key".</li>
<li><b>Addresses / xpub only:</b> these cannot spend money but show balances. Paste them into a block explorer (e.g. mempool.space) to see whether they still hold coins, then search for the matching seed or wallet.</li>
<li><b>Exchanges / saved logins:</b> exchanges keep your coins in your account. Go to the exchange's OFFICIAL website (type the address yourself), use "Forgot password", and contact their support through the website if needed. Old exchanges that shut down (Mt.Gox, FTX, Celsius...) may run official claim processes.</li>
<li><b>Password manager vault</b> (KeePass .kdbx, Bitwarden, 1Password, etc.): open it with the official app and your master password, and search inside for "seed", "wallet", "bitcoin", exchange names.</li>
<li><b>Backup containers</b> (.vhd/.vhdx, Acronis/Macrium images): double-click a .vhd/.vhdx to mount it as a drive (or restore the image with its program), then run CryptoFinder again on that drive.</li>
<li><b>Not found yet?</b> Plug in every old USB stick, external disk and old computer drive (a USB-SATA adapter is cheap) and run a Deep scan. Look for paper backups too: notebooks, safes, document folders.</li>
</ol>
<p class="banner">Never share seed words, keys or this report with anyone, including people who say they are "support", "recovery services" or exchange staff. No legitimate service will ever ask for your seed phrase. Move recovered funds to a NEW wallet with a NEW seed written on paper, then delete this results folder securely.</p>
</div>
'@)

    # Errors
    [void]$h.AppendLine('<div class="card"><details><summary>Folders/files that could not be read (' + $st.ErrorCount + ')</summary><p class="muted">Usually system folders, files in use or access-denied folders. Running as Administrator reduces these. Full list in scan.log.</p><table><tr><th>Where</th><th>Message</th></tr>')
    foreach ($e in ($st.Errors | Select-Object -First 500)) { [void]$h.AppendLine('<tr><td class="path">' + (ConvertTo-Html5Text $e.Path) + '</td><td>' + (ConvertTo-Html5Text $e.Message) + '</td></tr>') }
    [void]$h.AppendLine('</table></details></div>')

    [void]$h.AppendLine(@'
<script>
(function(){
 function sortTable(th){var t=th.closest('table'),tb=t.tBodies[0];if(!tb)return;var i=Array.prototype.indexOf.call(th.parentNode.children,th);var asc=th.getAttribute('data-dir')!=='asc';th.setAttribute('data-dir',asc?'asc':'desc');
  var rows=Array.prototype.slice.call(tb.rows);rows.sort(function(a,b){var x=a.cells[i],y=b.cells[i];var xv=x.getAttribute('data-sort')||x.textContent.trim().toLowerCase(),yv=y.getAttribute('data-sort')||y.textContent.trim().toLowerCase();var xn=parseFloat(xv),yn=parseFloat(yv);var r=(!isNaN(xn)&&!isNaN(yn))?xn-yn:(xv<yv?-1:xv>yv?1:0);return asc?r:-r;});
  rows.forEach(function(r){tb.appendChild(r);});}
 document.querySelectorAll('table.sortable thead th').forEach(function(th){th.addEventListener('click',function(){sortTable(th);});});
 var q=document.getElementById('q'),fc=document.getElementById('fc'),fk=document.getElementById('fk'),cnt=document.getElementById('cnt');
 function filter(){var s=(q.value||'').toLowerCase(),c=fc.value,k=fk.value,n=0;var rows=document.querySelectorAll('#all tbody tr');
  rows.forEach(function(r){var ok=(!c||r.getAttribute('data-conf')===c)&&(!k||r.getAttribute('data-cat')===k)&&(!s||r.textContent.toLowerCase().indexOf(s)>=0);r.style.display=ok?'':'none';if(ok)n++;});cnt.textContent=n+' shown';}
 if(q){q.addEventListener('input',filter);fc.addEventListener('change',filter);fk.addEventListener('change',filter);filter();}
})();
</script>
</div></body></html>
'@)
    [IO.File]::WriteAllText($LiteralPath, $h.ToString(), (New-Object Text.UTF8Encoding($true)))
}

function Save-Results {
    # Writes report.html + findings.csv. Called at the end AND when the scan is interrupted.
    param([switch]$Quiet)
    if ($null -eq $script:State -or -not $script:State.OutputDir) { return }
    try {
        try { Write-Progress -Id 1 -Activity 'Done' -Completed } catch { $null = $_ }
        $script:State.EndTime = Get-Date
        $html = Join-Path $script:State.OutputDir 'Report.html'
        $csv = Join-Path $script:State.OutputDir 'findings.csv'
        Write-FindingsCsv -LiteralPath $csv
        Write-HtmlReport -LiteralPath $html
        $script:State.ReportWritten = $true
        Write-CFLog "Report written: $html"
        if (-not $Quiet) { Write-Good "Report saved: $html" }
    } catch {
        Write-Host "  Could not write the report: $($_.Exception.Message)" -ForegroundColor Red
        Write-CFLog "Report failed: $($_.Exception.Message)" 'ERROR'
    }
    if ($script:State.TempDir -and (Test-Path -LiteralPath $script:State.TempDir)) { Remove-Item -LiteralPath $script:State.TempDir -Recurse -Force -ErrorAction SilentlyContinue }
}

# =====================================================================================
#  USER INTERFACE (menus)
# =====================================================================================
function Read-MenuChoice {
    # Numbered menu. Enter = default. Returns the 0-based index.
    param([string]$Title, [string[]]$Options, [int]$Default = 0)
    Write-Host ''
    Write-Host "  $Title" -ForegroundColor Cyan
    for ($i = 0; $i -lt $Options.Count; $i++) {
        $mark = '   '
        if ($i -eq $Default) { $mark = ' > ' }
        Write-Host ("  {0}[{1}] {2}" -f $mark, ($i + 1), $Options[$i])
    }
    while ($true) {
        $a = Read-Host ("  Type a number and press Enter (just Enter = {0})" -f ($Default + 1))
        if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
        $n = 0
        if ([int]::TryParse($a.Trim(), [ref]$n) -and $n -ge 1 -and $n -le $Options.Count) { return ($n - 1) }
        Write-Warn "Please type a number from 1 to $($Options.Count)."
    }
}

function Read-YesNo {
    param([string]$Prompt, [bool]$Default = $true)
    $hint = 'Y/n'
    if (-not $Default) { $hint = 'y/N' }
    while ($true) {
        $a = Read-Host "  $Prompt [$hint]"
        if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
        if ($a -match '^(y|yes|s|sim)$') { return $true }
        if ($a -match '^(n|no|nao|n\u00e3o)$') { return $false }
        Write-Warn 'Please answer Y (yes) or N (no).'
    }
}

function Read-Selection {
    # Shows a list with [x] marks. The user types numbers to switch items on/off; Enter = continue.
    param([string]$Title, [object[]]$Items, [string]$Hint = '', [switch]$AllowRefresh)
    while ($true) {
        Write-Host ''
        Write-Host "  $Title" -ForegroundColor Cyan
        if ($Hint) { Write-Host "  $Hint" -ForegroundColor DarkGray }
        if ($Items.Count -eq 0) { Write-Host '    (nothing found)' -ForegroundColor DarkGray }
        for ($i = 0; $i -lt $Items.Count; $i++) {
            $x = ' '
            if ($Items[$i].Selected) { $x = 'x' }
            Write-Host ("    [{0}] {1,2}. {2}" -f $x, ($i + 1), $Items[$i].Display)
        }
        $extra = ''
        if ($AllowRefresh) { $extra = ', R = look again (after plugging in a drive)' }
        $a = Read-Host "  Type numbers to switch on/off (e.g. 2 or 1,3), A = all, N = none$extra, Enter = continue"
        if ([string]::IsNullOrWhiteSpace($a)) { return 'ok' }
        $a = $a.Trim()
        if ($a -match '^[aA]$') { foreach ($it in $Items) { $it.Selected = $true }; continue }
        if ($a -match '^[nN]$') { foreach ($it in $Items) { $it.Selected = $false }; continue }
        if ($AllowRefresh -and $a -match '^[rR]$') { return 'refresh' }
        foreach ($tok in ($a -split '[,; ]+')) {
            $n = 0
            if ([int]::TryParse($tok, [ref]$n) -and $n -ge 1 -and $n -le $Items.Count) { $Items[$n - 1].Selected = -not $Items[$n - 1].Selected }
            elseif ($tok) { Write-Warn "Ignored '$tok'." }
        }
    }
}

function Show-Welcome {
    Clear-Host
    Write-Host ''
    Write-Host '  ======================================================================' -ForegroundColor Cyan
    Write-Host '                    CRYPTOFINDER  -  find your lost crypto' -ForegroundColor Cyan
    Write-Host '  ======================================================================' -ForegroundColor Cyan
    Write-Host ''
    Write-Info 'This tool looks for YOUR crypto wallets, seed phrases (12/24 words), private keys,'
    Write-Info 'exchange accounts and password-manager vaults on this computer and attached drives.'
    Write-Host ''
    Write-Good '* It works 100% OFFLINE: nothing is sent anywhere.'
    Write-Good '* It is READ-ONLY: your files are never changed, moved or deleted.'
    Write-Good '* What it finds is COPIED into a results folder, with an easy HTML report.'
    Write-Host ''
    Write-Warn 'The report shows secrets in FULL (nothing is hidden). Keep it private.'
    Write-Host ''
    Write-Info 'How long does it take?'
    Write-Info '  Fast scan : about 5-30 minutes per drive (names and known wallet places).'
    Write-Info '  Deep scan : about 30 minutes to several hours per drive (also reads inside files).'
    Write-Info '  Browsers  : about 1 minute.'
    Write-Info 'During the scan: press S to skip the current drive, Q to stop and save a report.'
    Write-Host ''
    Write-Host '  Tip: if Windows refused to start this script, run it like this:' -ForegroundColor DarkGray
    Write-Host '       powershell -ExecutionPolicy Bypass -File .\CryptoFinder.ps1' -ForegroundColor DarkGray
    Write-Host ''
    [void](Read-Host '  Press Enter to begin')
}

function Test-IsAdmin {
    if (-not $script:IsWin) { return $true }
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object Security.Principal.WindowsPrincipal ($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Request-Elevation {
    # Offers to restart as Administrator. Returns $true if a new elevated window was started.
    Write-Title 'Administrator rights'
    Write-Info 'You are NOT running as Administrator.'
    Write-Info 'As Administrator the scan can also read other Windows accounts, old user folders on'
    Write-Info 'other drives and some protected folders, so it finds more.'
    $c = Read-MenuChoice -Title 'What would you like to do?' -Options @('Restart as Administrator (recommended - Windows will ask for permission)', 'Continue without Administrator rights') -Default 0
    if ($c -ne 0) { return $false }
    try {
        $exe = (Get-Process -Id $PID).Path
        $args2 = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath))
        Start-Process -FilePath $exe -ArgumentList $args2 -Verb RunAs -ErrorAction Stop | Out-Null
        Write-Good 'A new Administrator window was opened. You can close this one.'
        return $true
    } catch {
        Write-Warn "Could not restart as Administrator ($($_.Exception.Message)). Continuing without it."
        return $false
    }
}

function Test-DownloadBlock {
    # Files downloaded from the internet carry a "Zone.Identifier" mark that can block scripts.
    if (-not $script:IsWin -or -not $PSCommandPath) { return }
    try {
        $z = Get-Item -LiteralPath $PSCommandPath -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue
        if ($z) {
            Write-Warn 'This script file is marked as "downloaded from the internet".'
            Write-Info ('If Windows blocks it next time, right-click the file > Properties > tick "Unblock", or run:  Unblock-File "{0}"' -f $PSCommandPath)
        }
    } catch { $null = $_ }
}

function Get-DefaultOutputDir {
    $desk = [Environment]::GetFolderPath('Desktop')
    if (-not $desk) { $desk = $HOME }
    return (Join-Path $desk ('CryptoFinder_' + (Get-Date -Format 'yyyyMMdd_HHmmss')))
}

function Test-OutputInCloud {
    param([string]$Dir)
    return ($Dir -match '\\OneDrive|\\Dropbox|\\Google Drive|\\iCloud|\\MEGA|\\Box\\')
}

function Select-OutputDir {
    Write-Title 'Step 1 of 4: where should the results go?'
    Write-Warn 'The results will contain your secrets in FULL. Best place: an encrypted USB drive'
    Write-Warn '(BitLocker To Go) or a USB stick you keep safe. Avoid cloud-synced folders.'
    while ($true) {
        $def = Get-DefaultOutputDir
        $opts = @("Desktop  ($def)", 'A USB / other drive (I will list them)', 'Let me type a folder path')
        $c = Read-MenuChoice -Title 'Choose the results location:' -Options $opts -Default 0
        $dir = $def
        if ($c -eq 1) {
            $drv = @(Get-LocalDriveList | Where-Object { $_.Root -ne ($env:SystemDrive + '\') })
            if ($drv.Count -eq 0) { Write-Warn 'No other drives found. Plug one in and choose again.'; continue }
            $names = @($drv | ForEach-Object { '{0}  {1}  [{2}]  {3} free' -f $_.Root, $_.Label, $_.Type, (Format-Size $_.Free) })
            $i = Read-MenuChoice -Title 'Which drive?' -Options $names -Default 0
            $dir = Join-Path $drv[$i].Root ('CryptoFinder_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
        } elseif ($c -eq 2) {
            $t = Read-Host '  Folder path'
            if ([string]::IsNullOrWhiteSpace($t)) { continue }
            $dir = Join-Path $t.Trim().Trim('"') ('CryptoFinder_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
        }
        if (Test-OutputInCloud $dir) {
            Write-Warn 'This folder looks like it is synced to the CLOUD (OneDrive/Dropbox/...).'
            Write-Warn 'Your seeds and keys would be uploaded to the internet.'
            if (-not (Read-YesNo 'Use it anyway?' $false)) { continue }
        }
        Write-Good "Results folder: $dir"
        return $dir
    }
}

function Select-ScanType {
    Write-Title 'Step 2 of 4: how thorough?'
    $c = Read-MenuChoice -Title 'Choose the scan type:' -Options @(
        'Fast scan  - file and folder names, known wallet locations, wallet file signatures (minutes)',
        'Deep scan  - Fast + reads INSIDE documents, PDFs, spreadsheets and archives for seed words and keys (hours)'
    ) -Default 0
    if ($c -eq 1) { return 'Deep' }
    return 'Fast'
}

function Select-Segments {
    Write-Title 'Step 3 of 4: what should be scanned?'
    Write-Info '  [A] All local drives + USB/external drives (including inside ZIP/RAR/7z archives)'
    Write-Info '  [B] Network shares and cloud-sync folders (OneDrive, Google Drive, Dropbox, iCloud...)'
    Write-Info '  [C] Browsers: history, bookmarks, saved-login sites and wallet extensions'
    while ($true) {
        $a = Read-Host '  Type the letters you want, e.g. A,C  (just Enter = A,B,C = everything)'
        if ([string]::IsNullOrWhiteSpace($a)) { return @('A', 'B', 'C') }
        $sel = @(($a.ToUpperInvariant() -split '[^ABC]+') -join '' -split '' | Where-Object { $_ -match '^[ABC]$' } | Select-Object -Unique)
        if ($sel.Count -gt 0) { return @($sel | Sort-Object) }
        Write-Warn 'Please type A, B and/or C.'
    }
}

# =====================================================================================
#  MAIN
# =====================================================================================
function Get-SegmentARoots {
    $roots = New-Object 'System.Collections.Generic.List[object]'
    if ($Path) {
        foreach ($p in $Path) {
            $full = $p
            try { $full = (Resolve-Path -LiteralPath $p -ErrorAction Stop).ProviderPath } catch { $null = $_ }
            $roots.Add([pscustomobject]@{ Path = $full; Display = $full; Selected = $true })
        }
        return $roots.ToArray()
    }
    foreach ($d in (Get-LocalDriveList)) {
        $disp = '{0}  {1}  [{2}]  {3}' -f $d.Root, $d.Label, $d.Type, (Format-Size $d.Size)
        $roots.Add([pscustomobject]@{ Path = $d.Root; Display = $disp; Selected = $d.Selected })
    }
    return $roots.ToArray()
}

function Split-ListParameter {
    # "powershell -File" passes -Segments A,C as ONE string "A,C": split it here.
    param([string[]]$Value)
    if (-not $Value) { return @() }
    return @($Value | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ })
}

function Invoke-CryptoFinder {
    Initialize-CryptoFinderData
    $script:Segments = Split-ListParameter $Segments
    $script:Path = Split-ListParameter $Path
    $script:ExcludeDrive = @(Split-ListParameter $ExcludeDrive | ForEach-Object { $_.TrimEnd(':', '\').ToUpperInvariant() })
    foreach ($s in $script:Segments) {
        if (@('A', 'B', 'C') -notcontains $s.ToUpperInvariant()) { Write-Host "Unknown segment '$s'. Use A, B and/or C, for example: -Segments A,C" -ForegroundColor Red; return }
    }
    $interactive = -not $NonInteractive -and -not ($ScanType -and $Segments)
    try { if ([Console]::IsInputRedirected) { $interactive = $false } } catch { $null = $_ }
    if ($WhatIfPreference) { $interactive = $false }

    if ($interactive) {
        Show-Welcome
        Test-DownloadBlock
        if (-not (Test-IsAdmin)) { if (Request-Elevation) { return } }
    }

    # ---- Step 1-3
    $outDir = $Output
    if ($interactive -and -not $outDir) { $outDir = Select-OutputDir }
    if (-not $outDir) { $outDir = Get-DefaultOutputDir }
    $mode = $ScanType
    if ($interactive -and -not $mode) { $mode = Select-ScanType }
    if (-not $mode) { $mode = 'Fast' }
    $segs = $Segments
    if ($interactive -and -not $segs) { $segs = Select-Segments }
    if (-not $segs) { $segs = @('A', 'B', 'C') }
    $segs = @($segs | ForEach-Object { $_.ToUpperInvariant() } | Select-Object -Unique | Sort-Object)

    Initialize-ScanState -OutputDir $outDir -Mode $mode
    $script:State.Interactive = $interactive
    if ($MaxFileSizeMB -gt 0) { $script:State.MaxContentBytes = [long]$MaxFileSizeMB * 1MB }
    $script:State.IncludePlaceholders = [bool]$IncludeOnlineOnlyFiles
    if ($NoCopy) { $script:State.CopyEnabled = $false }

    # ---- Step 4: detect and let the user deselect
    $aRoots = @(); $bRoots = @(); $cProfiles = @()
    if ($interactive) { Write-Title 'Step 4 of 4: check the list' }
    while ($true) {
        if ($segs -contains 'A') { $aRoots = @(Get-SegmentARoots) }
        if ($segs -contains 'B') { $bRoots = @(Get-CloudAndNetworkRoots) }
        if ($segs -contains 'C') { $cProfiles = @(Get-BrowserProfileList) }
        if (-not $interactive) { break }
        $again = $false
        if ($segs -contains 'A') {
            Write-Info 'Old drives or USB sticks? Plug them in now and type R to refresh the list.'
            if ((Read-Selection -Title '[A] Drives to scan:' -Items $aRoots -AllowRefresh) -eq 'refresh') { $again = $true }
        }
        if (-not $again -and $segs -contains 'B') {
            if ((Read-Selection -Title '[B] Cloud and network folders to scan:' -Items $bRoots -AllowRefresh) -eq 'refresh') { $again = $true }
            if (-not $again -and $bRoots.Count -gt 0) {
                Write-Info 'Some cloud files are "online-only" (not downloaded). Reading them makes the cloud app download them.'
                $script:State.IncludePlaceholders = Read-YesNo 'Also read inside online-only cloud files? (No = check their names only)' $false
            }
        }
        if (-not $again -and $segs -contains 'C') {
            if ((Read-Selection -Title '[C] Browser profiles to check:' -Items $cProfiles -AllowRefresh) -eq 'refresh') { $again = $true }
        }
        if (-not $again) { break }
    }
    $aSel = @($aRoots | Where-Object { $_.Selected })
    $bSel = @($bRoots | Where-Object { $_.Selected })
    $cSel = @($cProfiles | Where-Object { $_.Selected })

    # ---- Dry run
    if ($WhatIfPreference) {
        Write-Host ''
        Write-Host 'DRY RUN (-WhatIf): nothing will be scanned or written.' -ForegroundColor Yellow
        Write-Host "Scan type : $mode"
        Write-Host "Results   : $outDir"
        if ($segs -contains 'A') { Write-Host "[A] Drives/folders:"; $aSel | ForEach-Object { Write-Host "    $($_.Display)" }; Write-Host '    + installed programs, Credential Manager names, KeePass recent files, Windows Recent items' }
        if ($segs -contains 'B') { Write-Host "[B] Cloud/network:"; $bSel | ForEach-Object { Write-Host "    $($_.Display)" } }
        if ($segs -contains 'C') { Write-Host "[C] Browser profiles:"; $cSel | ForEach-Object { Write-Host "    $($_.Display)" } }
        return
    }

    # ---- Confirm
    if ($interactive) {
        Write-Title 'Ready to start'
        Write-Info "Scan type      : $mode"
        Write-Info "Results folder : $outDir"
        if ($segs -contains 'A') { Write-Info ("[A] Drives     : " + (($aSel | ForEach-Object { $_.Path }) -join ', ')) }
        if ($segs -contains 'B') { Write-Info ("[B] Cloud/net  : " + $bSel.Count + ' folder(s)') }
        if ($segs -contains 'C') { Write-Info ("[C] Browsers   : " + $cSel.Count + ' profile(s)') }
        if (-not (Read-YesNo 'Start the scan now?' $true)) { Write-Info 'Nothing was scanned. Bye!'; return }
    }

    # ---- Prepare output
    [void][IO.Directory]::CreateDirectory($outDir)
    $script:State.OutputDir = (Resolve-Path -LiteralPath $outDir).ProviderPath
    $script:State.TempDir = Join-Path $script:State.OutputDir '_temp'
    [void][IO.Directory]::CreateDirectory($script:State.TempDir)
    [void]$script:State.ExcludedFull.Add((Get-NormalizedLowerPath $script:State.OutputDir).TrimEnd('\'))
    if ($script:IsWin -and $env:SystemRoot) { [void]$script:State.ExcludedFull.Add((Get-NormalizedLowerPath $env:SystemRoot).TrimEnd('\')) }
    $script:LogWriter = New-Object IO.StreamWriter ((Join-Path $script:State.OutputDir 'scan.log'), $true, [Text.Encoding]::UTF8)
    $script:LogWriter.AutoFlush = $true
    Write-CFLog "CryptoFinder $($script:Config.Version) started. Mode=$mode Segments=$($segs -join ',') PS=$($PSVersionTable.PSVersion) Admin=$(Test-IsAdmin)"
    $script:State.SevenZip = Find-SevenZip
    if ($segs -contains 'A' -and $segs -contains 'B') {
        # Cloud folders are scanned in Segment B, so Segment A leaves them out.
        foreach ($b in $bSel) { [void]$script:State.ExcludedFull.Add((Get-NormalizedLowerPath $b.Path).TrimEnd('\')) }
    }
    $sevenZipText = 'not installed: RAR/7z checked by name only'
    if ($script:State.SevenZip) { $sevenZipText = $script:State.SevenZip }
    $script:State.Settings = [ordered]@{
        'Scan type'                  = $mode
        'Segments'                   = ($segs -join ', ')
        'Results folder'             = $script:State.OutputDir
        'Administrator'              = [string](Test-IsAdmin)
        'PowerShell'                 = [string]$PSVersionTable.PSVersion
        'Max file size read (Deep)'  = (Format-Size $script:State.MaxContentBytes)
        'Online-only cloud files'    = $(if ($script:State.IncludePlaceholders) { 'read (downloaded)' } else { 'names only' })
        'Copy files'                 = [string]$script:State.CopyEnabled
        '7-Zip'                      = $sevenZipText
        'Started'                    = $script:State.StartTime.ToString('yyyy-MM-dd HH:mm:ss')
    }

    $deep = ($mode -eq 'Deep')
    $completed = $false
    try {
        if ($segs -contains 'A' -and -not $script:State.StopRequested) { Invoke-SegmentA -Roots $aSel -Deep $deep }
        if ($segs -contains 'B' -and -not $script:State.StopRequested) { Invoke-SegmentB -Roots $bSel -Deep $deep }
        if ($segs -contains 'C' -and -not $script:State.StopRequested) { Invoke-SegmentC -Profiles $cSel }
        $completed = $true
    } finally {
        if (-not $completed -or $script:State.StopRequested) { $script:State.Partial = $true }
        Save-Results -Quiet:(-not $interactive)
        Write-CFLog 'Finished.'
        if ($null -ne $script:LogWriter) { $script:LogWriter.Dispose(); $script:LogWriter = $null }
    }

    # ---- Finish
    $html = Join-Path $script:State.OutputDir 'Report.html'
    Write-Title 'Finished'
    Write-Host ('  ' + (Get-SummarySentence)) -ForegroundColor Green
    $hi = @($script:Findings | Where-Object { $_.Confidence -eq 'High' }).Count
    $me = @($script:Findings | Where-Object { $_.Confidence -eq 'Medium' }).Count
    Write-Info ("High-confidence finds: {0}   Medium: {1}   Total findings: {2}" -f $hi, $me, $script:Findings.Count)
    Write-Info ("Files checked: {0:N0}   Copied: {1} ({2})   Could not read: {3}" -f $script:State.Files, $script:State.CopiedFiles, (Format-Size $script:State.CopiedBytes), $script:State.ErrorCount)
    if ($script:State.Partial) { Write-Warn 'The scan was stopped early: the report is PARTIAL.' }
    Write-Host ''
    Write-Info "Report : $html"
    Write-Info "Folder : $($script:State.OutputDir)"
    Write-Host ''
    Write-Info 'What next?'
    Write-Info '  1. Open the report and start with "Most likely finds".'
    Write-Info '  2. Work only with the COPIES in the results folder. Follow "Next steps" in the report.'
    Write-Info '  3. Nothing found? Plug in old drives/USB sticks and run a Deep scan.'
    Write-Warn 'Never share your seed words or this report with anyone - not even "support".'
    if (-not $NoOpenReport -and $script:IsWin -and (Test-Path -LiteralPath $html)) {
        try { Invoke-Item -LiteralPath $html } catch { $null = $_ }
    }
    if ($interactive) { [void](Read-Host '  Press Enter to close') }
}

# Run unless the script is being dot-sourced (used by the test-suite).
if ($MyInvocation.InvocationName -ne '.') {
    Invoke-CryptoFinder
}
