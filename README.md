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
| `export <name> <path> <dest>` | Copy one regular file out. Symlinks are refused, the exec bit is dropped |
| `list` | List sandboxed repos |
| `rm <name>` | Delete a repo's volume |

Inside the container the repo is at `/work/repo`. The image includes git,
ripgrep, python3, node/npm, jq, strace, binutils, file, tree and vim.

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
- Resource limits and other hardening flags are in `base_flags()` in `suspect`.
