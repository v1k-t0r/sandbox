/*
 * Heuristic YARA rules for crypto stealers / scam repos.
 * Scanned against source text, so expect some false positives in
 * legitimate wallet or browser tooling — read the matched lines.
 */

rule wallet_extension_ids
{
    meta:
        severity = "HIGH"
        description = "Browser wallet extension IDs (stealers enumerate these profile folders)"
    strings:
        $metamask  = "nkbihfbeogaeaoehlefnkodbefgpgknn"
        $phantom   = "bfnaelmomeimhlpmgjnjophhpkkoljpa"
        $coinbase  = "hnfanknocfeofbddgcijnmhnfnkdnaad"
        $tronlink  = "ibnejdfjmmkpcnlpebklmnkoeoihofec"
        $binance   = "fhbohimaelbohpjbbldcngcnapndodjp"
        $ronin     = "fnjhmkhhmkbjkkabndcnnogagogbneec"
        $trust     = "egjidjbpglichdcondbcbdnbeeppgdph"
        $keplr     = "dmkamcknogkgcdfhhbddcghachkejeap"
    condition:
        any of them
}

rule desktop_wallet_paths
{
    meta:
        severity = "HIGH"
        description = "Paths to desktop wallet / keystore files"
    strings:
        $a = "exodus.wallet" nocase
        $b = "Exodus/exodus" nocase
        $c = "Electrum/wallets" nocase
        $d = "electrum\\wallets" nocase
        $e = "atomic/Local Storage" nocase
        $f = "Ethereum/keystore" nocase
        $g = "wallet.dat" nocase
        $h = ".config/solana/id.json" nocase
        $i = "Coinomi" nocase
        $j = "com.liberty.jaxx" nocase
        $k = "Guarda/Local Storage" nocase
        $l = "Bitcoin/wallets" nocase
    condition:
        any of them
}

rule browser_credential_theft
{
    meta:
        severity = "HIGH"
        description = "Reads browser password/cookie stores and decrypts them"
    strings:
        $store1 = "Login Data" fullword
        $store2 = "Web Data" fullword
        $store3 = "key4.db"
        $store4 = "logins.json"
        $store5 = "Local State" fullword
        $store6 = "Cookies" fullword
        $dec1 = "encrypted_key"
        $dec2 = "CryptUnprotectData"
        $dec3 = "os_crypt"
        $dec4 = "Chrome Safe Storage"
        $dec5 = "find-generic-password"
    condition:
        2 of ($store*) or (any of ($store*) and any of ($dec*))
}

rule messenger_token_theft
{
    meta:
        severity = "HIGH"
        description = "Grabs Discord tokens or Telegram session data"
    strings:
        $d1 = "discord/Local Storage/leveldb" nocase
        $d2 = "discordcanary" nocase
        $d3 = /dQw4w9WgXcQ:[^"'\s]{0,4}/
        $d4 = /[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38}/
        $t1 = "Telegram Desktop/tdata" nocase
        $t2 = "Telegram Desktop\\tdata" nocase
    condition:
        any of them
}

rule exfiltration_channel
{
    meta:
        severity = "MEDIUM"
        description = "Endpoints commonly used to exfiltrate stolen data"
    strings:
        $a = "discord.com/api/webhooks" nocase
        $b = "discordapp.com/api/webhooks" nocase
        $c = /api\.telegram\.org\/bot/ nocase
        $d = "pastebin.com/raw" nocase
        $e = "transfer.sh" nocase
        $f = "gofile.io" nocase
        $g = "anonfiles" nocase
        $h = "ngrok.io" nocase
        $i = "ngrok-free.app" nocase
        $j = "webhook.site" nocase
        $k = "pipedream.net" nocase
        // raw public-IP URLs are checked in redflags.py (it can skip private ranges)
    condition:
        any of them
}

rule clipboard_hijacker
{
    meta:
        severity = "HIGH"
        description = "Clipboard access combined with crypto address patterns (address swapper)"
    strings:
        $clip1 = "pyperclip" nocase
        $clip2 = "clipboardy"
        $clip3 = "GetClipboardData"
        $clip4 = "navigator.clipboard"
        $clip5 = "xclip"
        $clip6 = "pbpaste"
        $addr1 = "bc1" ascii
        $addr2 = "0x[a-fA-F0-9]{40}"
        $addr3 = "[13][a-km-zA-HJ-NP-Z1-9]{25,34}"
        $addr4 = "T[A-Za-z1-9]{33}"
    condition:
        any of ($clip*) and any of ($addr2, $addr3, $addr4, $addr1)
}

rule remote_code_loader_js
{
    meta:
        severity = "HIGH"
        description = "JS that downloads code and evals it (pattern of fake job-interview repos)"
    strings:
        $net1 = "axios" fullword
        $net2 = "fetch(" ascii
        $net3 = "https.get(" ascii
        $net4 = "request(" ascii
        $ev1 = /\beval\s*\(/
        $ev2 = /new\s+Function\s*\(/
        $ev3 = /Function\s*\(\s*["']require["']/
    condition:
        any of ($net*) and any of ($ev*)
}

rule obfuscated_exec
{
    meta:
        severity = "HIGH"
        description = "Decode-then-execute patterns"
    strings:
        $py1 = /exec\s*\(\s*(base64\.)?b64decode/
        $py2 = /exec\s*\(\s*(zlib\.decompress|marshal\.loads|bytes\.fromhex|codecs\.decode)/
        $py3 = /exec\s*\(\s*__import__\s*\(\s*['"](base64|zlib|marshal)/
        $py4 = "__pyarmor__"
        $js1 = /eval\s*\(\s*atob\s*\(/
        $js2 = /eval\s*\(\s*Buffer\.from\s*\(/
        $js3 = /_0x[a-f0-9]{4,6}\s*\(\s*0x[a-f0-9]+/
        $ps1 = /-e(nc(odedcommand)?)?\s+[A-Za-z0-9+\/=]{40,}/ nocase
        $ps2 = "FromBase64String" nocase
        $ps3 = /\bIEX\b/
        $sh1 = /(curl|wget)[^\n|]{0,200}\|\s*(ba)?sh\b/
    condition:
        any of them
}
