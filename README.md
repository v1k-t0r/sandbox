# suspect — a sandbox for untrusted repos

Clone and inspect suspicious repositories inside a locked-down rootless Podman
container. The untrusted code lives only in a per-repo Podman volume and is
never written to the host filesystem.

## Requirements

- Linux with rootless [Podman](https://podman.io/) (tested on Fedora 44, Podman 5.8)

## Setup

```bash
./suspect build                              # build the sandbox image
ln -s "$PWD/suspect" ~/.local/bin/suspect    # optional: put it on your PATH
```

## Usage

```bash
suspect fetch https://github.com/someone/sketchy-repo   # clone into a sandbox volume
suspect shell sketchy-repo                               # shell, network OFF
suspect run sketchy-repo -- rg -n 'curl|eval|base64'     # run one command
suspect shell sketchy-repo --net                         # network ON (e.g. to install deps)
suspect scan sketchy-repo                                # scan for stealers / scam indicators
suspect import ~/Downloads/thing.zip                     # load a local dir or archive
suspect export sketchy-repo src/x.py ./x.py              # copy one file out as plain data
suspect list                                             # list sandboxed repos
suspect rm sketchy-repo                                  # delete a repo's volume
```

| Command | Description |
|---|---|
| `build` | Build the sandbox image from `Containerfile` |
| `fetch <url> [name]` | Clone an `https://` repo into a new volume. Network is on only for the clone |
| `import <path> [name]` | Stream a local directory, `.zip` or tar archive into a new volume. Archives are extracted inside the container |
| `shell <name> [--net]` | Interactive shell in the repo. Network off unless `--net` |
| `run <name> [--net] -- <cmd...>` | Run a single command in the repo |
| `scan <name> [--net]` | Scan for crypto stealers and scam indicators. `--net` also checks dependencies against their registries |
| `export <name> <path> <dest>` | Copy one regular file out. Symlinks are refused, the exec bit is dropped |
| `list` | List sandboxed repos |
| `rm <name>` | Delete a repo's volume |

Inside the container the repo is at `/work/repo`. The image includes git,
ripgrep, python3, node/npm, jq, strace, binutils, file, tree, vim, YARA and
GuardDog.

## Scanning for scams and crypto stealers

A common scam: a "job interview" task, a trading bot or a "web3 starter" repo
that steals wallets, browser passwords and session tokens the moment you run
`npm install`, open it in VS Code, or start it. `suspect scan` looks for this
**without running any of the repo's code**, with the network off.

### Typical workflow

```bash
suspect fetch https://github.com/someone/web3-trading-bot bot
suspect scan bot              # static scan, offline
suspect scan bot --net        # optional: also look up dependencies on npm/PyPI
suspect shell bot             # read the flagged files yourself
suspect rm bot                # clean up
```

The exit code is `1` if any HIGH finding was reported and `0` otherwise, so
you can script it.

### What it runs

The scanner files live in `scan/` and are mounted read-only into the
container, so the repo can't tamper with them. You can edit them without
rebuilding the image.

1. **`scan/redflags.py`**: structural checks
   - npm `preinstall`, `install`, `postinstall` and `prepare` scripts, and
     `setup.py` that runs network calls or exec at install time
   - `.vscode/tasks.json` with `"runOn": "folderOpen"`, which runs code the
     moment you open the folder (a favourite in fake-interview repos)
   - code hidden after hundreds of spaces, off the right edge of the editor
   - invisible or bidirectional Unicode characters ("trojan source")
   - large base64 or hex blobs, and very long obfuscated lines
   - URLs that point to a raw public IP address (possible command-and-control
     or payload host)
   - committed binaries (ELF, PE, Mach-O) and risky file types (`.exe`, `.ps1`,
     `.jar` and so on)
   - dependencies from git, URLs or other non-registry sources, in
     `package.json`, lockfiles and `requirements*.txt`
2. **`scan/stealer.yar`**: YARA rules for stealer behaviour
   - wallet browser-extension IDs (MetaMask, Phantom, Coinbase, TronLink,
     Binance, Ronin, Trust, Keplr)
   - desktop wallet paths (Exodus, Electrum, Atomic, `wallet.dat`, Solana
     keypair and others)
   - browser password and cookie stores together with decryption calls
   - Discord token and Telegram `tdata` theft
   - exfiltration channels: Discord or Telegram bot webhooks, paste and
     file-drop sites, ngrok
   - clipboard hijackers that swap in an attacker's crypto address
   - JS that downloads code and `eval`s it, and decode-then-execute patterns
     in Python, JS, PowerShell and shell
3. **[GuardDog](https://github.com/DataDog/guarddog)**: Datadog's
   malicious-package heuristics, run on any npm or Python code it finds
4. **Git history summary.** Scam repos often have 1 to 3 commits by a single
   author and were created recently.

### Reading the results

- **HIGH** findings are worth reading line by line before you do anything else
  with the repo. A single `folderOpen` task, an install hook that runs
  something non-obvious, or code hidden off-screen is enough reason to walk
  away.
- **MEDIUM** findings are context. Legitimate projects have `.bat` files and
  git dependencies, and real wallet tools mention wallet paths.
- **A clean scan is not proof of safety.** Payloads are often fetched at
  runtime from a server, hidden in a dependency, or obfuscated past these
  patterns. Still never run a repo you don't trust outside the sandbox.

### Manual checks worth doing

```bash
suspect shell bot
cat package.json; cat .vscode/*.json 2>/dev/null     # what runs automatically?
rg -n --hidden 'eval\(|Function\(|child_process|exec\(' -g '!node_modules'
rg -n --hidden -e '.{300,}' -g '*.js' | cut -c1-200  # long or obfuscated lines
git log -p --all -- package.json                      # hook added then removed?
```

To watch what the code actually does, run it with network off and trace it:
`strace -f -e trace=file,network node index.js 2>&1 | rg -i 'wallet|chrome|login|tdata|connect'`.

## What protects you

- **No host files.** Your home directory and the rest of the host are not
  mounted. The repo is cloned and extracted inside the container, into its own
  volume (`suspect-<name>`).
- **No network by default.** It is enabled only for `fetch` and when you pass `--net`.
- **Hardened container:** runs as an unprivileged user (uid 1000) with all
  capabilities dropped and `no-new-privileges`. The root filesystem is
  read-only, `$HOME` is a tmpfs, and memory (4 GB), CPU (2) and process count
  (1024) are capped.
- **Rootless Podman.** Container uids map to unprivileged host subuids, so even
  an escape from the container lands in an account that can't touch your files.
- **Git runs nothing from the repo:** hooks and fsmonitor are disabled, the
  `file://` and `ext::` protocols are blocked, and submodules are not fetched.
- **`export` copies contents only:** no symlinks and no executable bit.

## Limits

- **Containers share the host kernel.** A kernel exploit can escape. For code
  you believe is actual malware, use a disposable VM instead.
- **`--net` exposes your LAN.** With it on, the code can reach your local
  network as well as the internet. Enable it only when needed, such as to
  install dependencies.
- **Don't open sandboxed repos with host tools.** VS Code, `toolbox` (which
  mounts your home), direnv or AI coding agents can run code from repo config
  such as `.vscode/` tasks, `.envrc` or `.claude/` settings. Copy single files
  out with `export` instead.
- **Exported files are still untrusted data.** Don't execute or source them.

## Customizing

- Add analysis tools to the `dnf install` line in `Containerfile`, then re-run
  `suspect build`.
- Add YARA rules to `scan/stealer.yar` or checks to `scan/redflags.py`. Changes
  take effect on the next scan, with no rebuild needed.
- Resource limits and other hardening flags are in `base_flags()` in `suspect`.
