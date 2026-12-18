<p align="center">
  <img src="assets/keye-logo.svg" width="150" alt="kEye logo">
</p>

<h1 align="center">kEye</h1>

<p align="center">
  A terminal system monitor for Linux that uses eBPF to see what /proc misses.
</p>

<p align="center">
  <strong>CPU, memory, GPU, network, disks and processes on one screen.</strong><br>
  <strong>Processes that live for 3 ms still show up.</strong><br>
  <strong>Observe-only: it never blocks or kills anything.</strong>
</p>

<p align="center">
  <a href="https://github.com/amreshh/kEye/actions/workflows/ci.yaml"><img alt="CI" src="https://github.com/amreshh/kEye/actions/workflows/ci.yaml/badge.svg?branch=main"></a>
  <a href="https://github.com/amreshh/kEye/releases"><img alt="Release" src="https://img.shields.io/github/v/release/amreshh/kEye?label=release&color=0a8754"></a>
  <img alt="Rust: ratatui + aya" src="https://img.shields.io/badge/Rust-ratatui%20%2B%20aya-b7410e?logo=rust&logoColor=white">
  <img alt="For Linux 5.17+ with BTF" src="https://img.shields.io/badge/for-Linux%205.17%2B%20with%20BTF-f2b705">
  <a href="LICENSE"><img alt="License: GPL-2.0-or-later" src="https://img.shields.io/badge/license-GPL--2.0--or--later-blue"></a>
</p>

<p align="center">
  One binary · eBPF, with a /proc fallback · well under 1% of one CPU · about 10 MB of memory
</p>

## Contents

- [Features](#features)
- [Try it](#try-it)
- [Run it](#run-it)
- [Settings](#settings)
- [Keys](#keys)
- [Access and permissions](#access-and-permissions)
- [Checking the eBPF side](#checking-the-ebpf-side)
- [Its own cost](#its-own-cost)
- [How it works](#how-it-works)
- [Development](#development)
- [Not done yet](#not-done-yet)
- [License](#license)

## Features

### The main screen

- **CPU**: a bar per logical CPU, grouped by L3 cache (AMD CCDs) or into
  P- and E-cores; the machine's user, system and iowait time over the last
  minute; and where one CPU ran hot while the rest did not, a dash with the
  process that did it (`yes 4242 · cpu 5`). `c` switches to the spread
  across CPUs (median, p75, busiest) or a heatmap of every core.
- **Memory** and swap: used, cache and free, their history, and the
  programs using the most.
- **GPU**: each engine's load, VRAM, temperature and power, and the
  processes using it (AMD and Intel through DRM fdinfo, NVIDIA through
  NVML). On narrower terminals it is one line in the memory panel.
- **Network** and **disk**: out (or write) above the centre line and in
  (or read) below, on a log scale, with every interface that is up and
  every disk's rates and utilization. `Tab` moves to their lists: the
  network panel's connections (with eBPF), then the disk panel's
  processes, with what each read and wrote per second and since it
  started, and `D` on those waiting on the disk. `Enter` opens the
  selected one's process, `Esc` goes back.
- **Processes**: sortable and filterable, as a list or a tree, with CPU,
  memory, disk and network rates, the GPU, and the container or sandbox
  each one runs in. `h` hides the idle ones.
- **Alerts**: counted in the header; `!` lists them, each with the rule
  that raised it and why.

### What eBPF adds

With its eBPF programs loaded, kEye also shows what polling /proc can't:

- **Short-lived processes**: every process that starts and exits between
  two refreshes, with its command line, how long it ran and how it ended
  (exit code or signal).
- **Traffic per process**: TCP and UDP bytes sent and received by each
  process, and the busiest of them.
- **Connections**: each one's peer and country, the protocol its first
  bytes show (TLS, QUIC, HTTP, SSH, DNS, databases, mail, WireGuard,
  BitTorrent, mining pools and more), the server name a TLS client asked
  for, whether the traffic is encrypted, and every DNS question and answer.
  `Tab` lists them in the network panel, with ⚠ on a connection to the
  internet on an odd port or protocol.
- **File integrity**: writes, renames and links to the files that keep an
  intruder in: accounts, sudoers, cron, systemd units, shell profiles, SSH
  keys and config, PAM, `ld.so.preload`, udev rules, module config and
  autostart.
- **Privilege changes**: processes that change user or gain capabilities,
  and ptrace attaches.
- **Disk latency**: a histogram of how long each block request took, with
  p50 and p99.
- **Its own cost**: the header shows kEye's CPU and memory use.

Without eBPF, kEye runs in /proc-only mode: a banner says so once, the
panels that need eBPF say what they leave out, and `D` explains why and
what to change.

### Detection

Every alert says what raised it and why, with its MITRE ATT&CK technique.
kEye never downloads anything: rule files and lists are files you fetched
yourself, and without them it runs on its built-in rules.

- **Built-in rules**: programs run from `/tmp`, a deleted file or memory,
  fake kernel-thread names, shells started by services or wired to a
  socket, bind shells, crypto miners, privilege escalation, ptrace
  attaches, kernel module and eBPF program loads, weakened sysctls,
  persistence writes, SSH brute force and a login after failures, sudo
  denials, privileged containers, the Docker socket inside a container,
  and sandbox escapes.
- **Falco rules**: the ones that work on program starts, file writes and
  new connections, from files you point it at; the doctor screen says why
  any other was skipped.
- **Threat lists**: IPs, networks and domains (ThreatFox's CSV, or one per
  line) checked against connections and DNS answers, and SHA-256 hashes
  checked against each new binary.
- **Baseline**: after a few days of learning, a program, listening port or
  country seen for the first time raises an alert.
- **Allowlist**: `a` on an alert stops it for that program, that rule, or
  that rule for that program, written to `keye.toml`.
- **Reports and export**: Enter on an alert opens the flagged process: why
  it was flagged, its tree, connections, files and events. `e` saves a
  report to `~/.local/state/keye/reports`. Alerts can also go to a JSONL
  file and to syslog.

### More screens

`!`, `X`, `C`, `A` and `D` open the alerts, security, sandboxes, AI agents
and doctor screens from anywhere, Enter opens the details of what is
selected, and Esc goes back. In a terminal narrower than about 120 columns,
panels that sit side by side stack, and the focused one gets the room.

- **Process detail** (Enter on a process): its CPU, memory, disk and GPU use
  over time, with tabs for its connections, disk, GPU and children; `t`
  lists its threads.
- **Alerts** (`!`): every alert, newest first, with its source, rule,
  technique and reason; Enter opens the flagged process, `a` allowlists.
- **Security** (`X`): listening ports, with new ones marked; logins and
  sessions (sshd, su, sudo, new TTYs), read from the journal's files
  directly; file integrity; privilege changes; the DNS log; kernel events
  (module loads, eBPF programs, sysctl changes); and the state of sandboxes
  and the baseline.
- **Containers and sandboxes** (`C`): Docker, Podman, Kubernetes,
  systemd-nspawn, LXC, snaps and Flatpak apps, bubblewrap and firejail
  sandboxes, and programs that sandbox themselves, such as browsers. Each
  with its CPU, memory and traffic, the namespaces it has of its own, and
  what got out: processes back in the host's namespaces, privileged
  containers, and runtime sockets mounted inside.
- **Flatpak permissions** (`p` on the sandboxes screen): what each app may
  do, from its metadata and overrides, next to what it did in the last 7
  days. Broad permissions (host commands, home or host files, devices,
  sockets) and overrides that widen an app are marked, with a
  `flatpak override` command that tightens it, which `y` copies.
- **AI agents** (`A`): coding agents' sessions (Claude Code, Codex and
  Cursor by default), each an agent and every process it started. A
  session shows its project, CPU, memory, files read and written, its LLM
  API host with requests and bytes, other hosts, and whether it stays in
  scope. Its timeline lists the commands it ran with their exit codes, and
  the files it wrote and read, its requests and its connections. Risk
  alerts: secrets or `.env` files read, writes outside the project,
  `curl | sh`, sudo, `rm -rf` and uploads to hosts not allowed. LLM
  payloads are encrypted, so kEye shows counts and bytes only.
- **Doctor** (`D`): what kEye can see on this system, and why not: eBPF
  programs, BTF, capabilities, rule files, lists, and what each missing
  piece leaves out.

kEye is observe-only: it never blocks, kills or changes anything on its
own. Kill, stop and renice happen on a key press, after a confirmation.

## Try it

```sh
cargo run --release -- --demo
```

`--demo` shows made-up data from the design mockup: no privileges, eBPF
tools or particular hardware needed.

## Run it

**From a release**: each release has, for x86_64 Linux with the eBPF
programs built in, a tarball and a Debian package, each with its SHA-256:

```sh
sha256sum -c keye-<version>-x86_64-linux-gnu.tar.gz.sha256
tar -xzf keye-<version>-x86_64-linux-gnu.tar.gz
sudo ./keye-<version>-x86_64-linux-gnu/keye

# or, on Debian and Ubuntu: /usr/bin/keye
sha256sum -c keye_<version>_amd64.deb.sha256
sudo apt install ./keye_<version>_amd64.deb
```

**On Arch Linux**, [`packaging/aur`](packaging/aur) has PKGBUILDs: `keye`
builds a release and `keye-git` the latest commit, both with the eBPF
programs:

```sh
cd packaging/aur/keye-git && makepkg -si
```

**From source**, with Rust 1.98 or newer,
[bpf-linker](https://github.com/aya-rs/bpf-linker) and the Rust standard
library's source (`rust-src`). No nightly toolchain is needed. On Arch
Linux:

```sh
sudo pacman -S rust rust-src bpf-linker
cargo xtask build --release    # the eBPF programs, then kEye: target/release/keye
```

With rustup, `rustup component add rust-src` adds the library source.
bpf-linker's LLVM must be at least as new as your `rustc`'s (`rustc -vV`
shows it). A plain `cargo build --release` needs neither and builds the
/proc-only version.

Loading eBPF programs needs privileges. Run kEye with sudo, or give the
binary the capabilities it needs once and run it as yourself:

```sh
sudo ./target/release/keye

# or
sudo setcap cap_bpf,cap_perfmon,cap_net_admin+ep target/release/keye
./target/release/keye
```

`cargo xtask run --release --sudo` builds and runs it with sudo, and
`cargo xtask setcap --release` sets the capabilities.
`cargo xtask install` copies a release build to `/usr/local/bin` and sets
them there (`--prefix DIR` for another place). See
[Access and permissions](#access-and-permissions) for what each one is for.

## Settings

| Flag | Default |
|---|---|
| `-i`, `--interval SECS` | `1` (0.25 to 10) |
| `--config PATH` | `~/.config/keye/keye.toml` |
| `--no-ebpf` | off: don't load the eBPF programs (/proc-only mode) |
| `--demo` | off: made-up data from the mockup |
| `--check` | load the eBPF programs, run a self-test, report and exit |
| `--bench[=SECS]` | measure kEye's own CPU and memory for SECS (default 30), without the UI, and exit (see [Its own cost](#its-own-cost)) |

`KEYE_COLORS=256` or `KEYE_COLORS=truecolor` overrides colour detection.

The config file is optional. Copy [`keye.example.toml`](keye.example.toml),
which lists every setting with its default and what it does, to
`~/.config/keye/keye.toml` and edit it; `R` reloads it while kEye runs, and
F1 shows whether it loaded. Under sudo, kEye reads the config of the user
who ran sudo.

| Setting | Default |
|---|---|
| `ui.theme` | `"default"`: dark. `"light"` for light terminals, `"contrast"` for white on black with brighter colours |
| `ui.background` | `"terminal"`: the terminal's own background, so a translucent terminal stays translucent. `"solid"` paints the theme's background |
| `ui.cpu_view` | `"strip"`: a bar per CPU above the total. `"spread"`: median, p75 and busiest CPU over time. `"heatmap"`: every core over time. `c` cycles them |
| `ui.mirror` | `"braille"`: how the network and disk graphs draw below their centre line. `"blocks"` needs a font with Unicode 13's upper eighth blocks; `"reverse"` needs `background = "solid"` |
| `[detection]` | the built-in rules, Falco rule files, the IP and domain list, the hash list, and the allowlist |
| `[geoip]` | a DB-IP Lite or GeoLite2 country database, for the country column |
| `[containers]` | which kinds of container and sandbox to recognize |
| `[baseline]` | `learn_days = 3`: days of learning before first-time programs, ports and countries raise alerts; 0 turns it off |
| `[agents]` | the AI agents to follow, the folders their projects should be in, and the hosts they may upload to |
| `[export]` | a JSONL file for alerts, and syslog |

kEye keeps its state in `~/.local/state/keye`: the baseline, the Flatpak
apps' use of their permissions, and saved reports.

## Keys

| Key | Action |
|---|---|
| `Tab`, `Shift-Tab` | the network panel's connections (with eBPF), then the disk panel's processes, then back to the processes |
| `Esc` | back to the processes from those lists |
| `↑↓ PgUp PgDn Home End` | select in the focused list |
| `s` | cycle the sort column |
| `/` | filter processes (`Esc` clears) |
| `t` | processes as a tree |
| `h` | hide idle processes: under 0.1% CPU over 10 s, no I/O, no GPU |
| `c` | CPU panel: bars and total, spread across CPUs, heatmap |
| `Enter` | process detail; from a connection or the disk list, the selected row's process at its Network or Disk tab |
| `!` | alerts |
| `X` | security |
| `C` | containers and sandboxes |
| `A` | AI agents |
| `D` | doctor: what kEye can see on this system, and how to see more |
| `p` | pause updates |
| `←` `→` | paused: move a cursor back and forth in time through every chart |
| `R` | reload `keye.toml` |
| `F1`, `?` | help for the screen, with the mode, eBPF and config status |
| `q` | quit |

The process filter matches names and command lines; `ctr:NAME` keeps a
container's or sandbox's processes, and `agent:PID` an AI agent session's.

On the other screens (Esc goes back on each):

| Screen | Keys |
|---|---|
| Process detail | `←→` tab · `Tab` panel · `t` threads · `c` follow a child · `p` pause · `k` kill · `r` renice |
| Alerts | `↑↓` select · `Enter` the flagged process · `a` allowlist |
| Flagged process | `←→` tab · `s` stop · `k` kill · `K` kill its tree · `a` allowlist · `e` export a report · `!` all alerts |
| Security | `Tab` panel · `/` filter · `c` filter by container · `a` allowlist · `b` reset the baseline · `e` export the view |
| Containers and sandboxes | `↑↓` select · `Enter` its processes · `p` Flatpak permissions · `f` filter the main screen to it · `s` sort |
| Flatpak permissions | `↑↓` select · `Enter` its processes · `y` copy the override command |
| AI agents | `↑↓` select · `Enter` its process tree · `/` filter the timeline · `PgUp PgDn` scroll it · `a` allowlist · `e` export the session |

Every graph shows the last 60 seconds, one column a second with the newest
at the right (the GPU's engine lines take two seconds a column), so a spike
lines up across them; paused, `←` `→` move a cursor through all of them.
Rates and sizes use one style, 1024-based: `0 B/s`, `4.2 KB/s`,
`0.9 MB/s`, `42 MB/s`, and `372M`, `1.2G`. In tables `·` is zero, `–` a
value kEye may not read (another user's process, without root), and a blank
one that does not apply; zeros and idle rows are dim.

## Access and permissions

kEye only reads. Without privileges it runs in /proc-only mode; the eBPF
programs need these capabilities, which sudo gives too:

| Capability | Used for |
|---|---|
| `cap_bpf` | loading the eBPF programs and creating their maps |
| `cap_perfmon` | attaching them to kernel tracepoints, functions and LSM hooks |
| `cap_net_admin` | the cgroup socket hooks that read connections' first bytes: protocol, server name, encryption, DNS |

Things to know about file capabilities:

- **Rebuilding drops them.** Cargo writes a new file, so run `setcap`
  again after every build.
- **They belong to the file**: anyone who can run it gets them. For
  everyday use, install a copy only root can change (`cargo xtask install`).
- **Packages set none.** The Debian and AUR packages leave the choice to
  you; once you have set them, an upgrade keeps them.
- **Other users' processes**: without root, kEye can't read other users'
  per-process disk I/O and GPU use, so those cells show `-`. Adding
  `cap_sys_ptrace` allows it, but that capability is close to root, since
  it lets a program inspect any process. Use sudo if you need those numbers.

## Checking the eBPF side

```sh
sudo ./target/release/keye --check
```

`--check` loads and attaches every eBPF program and reports each one. Then
it runs a self-test: it starts processes, sends data over loopback TCP and
UDP, and writes 1 MiB to `/var/tmp`, in known amounts, and checks that the
programs report exactly that. Without privileges it still checks the kernel
side: BTF, the kernel struct offsets kEye needs, and whether the hooks it
attaches to exist. CI runs it on every pull request, on the runner's kernel.

When a program can't attach, kEye runs without it, and F1 lists the ones
that failed.

Some programs have stand-ins. A compiler can inline a kernel function
into its callers, and a program attached to that function then sees
nothing. Kernels built with Clang LTO (CachyOS's, for one) do that to
`tcp_sendmsg` and `security_file_open`. So kEye counts socket bytes at
the `sock_send_length` and `sock_recv_length` tracepoints (Linux 6.3),
and watches file opens through the BPF LSM's `file_open` hook where the
kernel runs the BPF LSM (`bpf` in `/sys/kernel/security/lsm`). Where they
are missing it falls back to `tcp_sendmsg`, `udp_sendmsg` and the like,
and to `security_file_open`. `--check` says which ones it uses.

## Its own cost

```sh
sudo ./target/release/keye --bench           # 30 seconds, live, with eBPF
./target/release/keye --no-ebpf --bench=10   # 10 seconds, /proc only
```

`--bench` samples and draws the main screen as kEye does in a terminal,
without one, and prints the time each refresh took, kEye's CPU use and its
memory. It exits with 1 when kEye goes over its budget: 1% of one core and
30 MB resident. CI runs it live with eBPF on every pull request. The eBPF
programs run in the kernel, in the processes they watch, so their time
isn't in kEye's: `sudo sysctl kernel.bpf_stats_enabled=1`, then
`sudo bpftool prog show`, shows it.

## How it works

```
 kernel                                      kEye
 ──────                                      ────
 process exec and exit ───────┐
 file opens, renames, links ──┤
 ptrace, credential changes ──┼─ eBPF programs ── ring buffer: events ──┐
 TCP and UDP sends, receives ─┤  (tp_btf, lsm, fentry,                  ├─ every refresh: /proc and
 connection state changes ────┤   fexit, cgroup_skb)  maps: counters, ──┤  sysfs, then the eBPF maps,
 packets' first bytes ────────┤                       histograms        │  then the detection engine
 block requests ──────────────┘                                         │            │
 /proc, /sys, the journal's files ──────────────────────────────────────┘            ▼
                                                                         the screens (ratatui)
```

```
keye/           the terminal UI and the collectors
  src/sys/      /proc and sysfs: CPU, memory, GPU, network, disks, processes, sandboxes
  src/flows/    connections: protocols, TLS server names, DNS
  src/detect/   detection: rules, Falco rules, lists, baseline, logins, Flatpak, AI agents
  src/bpf.rs    loads the eBPF programs and turns their records into the panels' data
  src/btf.rs    reads the kernel's BTF for the struct offsets the programs need
  src/ui/       the screens
keye-ebpf/      the eBPF programs (a workspace of their own, for the BPF target)
keye-common/    the record types the programs and userspace share
xtask/          build tasks: cargo xtask help
packaging/      the Debian package and the AUR PKGBUILDs
```

Design notes:

- **One binary for every kernel.** The programs read kernel structs at
  offsets that differ between kernel versions. kEye reads them from the
  running kernel's BTF at startup and patches them into the programs
  before loading, so one build works across kernels.
- **Nothing between two refreshes is lost.** Exec and exit events come
  through a ring buffer, so a process that lives for 3 ms is still caught.
  Byte counts and latencies add up in kernel maps and are read once per
  refresh.
- **Cheap.** The programs only count and copy small fixed-size records,
  and the file hooks report only writes to watched places and what AI
  agents open. /proc is read once per refresh, through
  file handles kept open. On a 32-core desktop with about 650 tasks, kEye
  uses well under 1% of one CPU and about 10 MB of memory.
- **Each program on its own.** One that can't attach (an older kernel, a
  missing hook) leaves the rest working.
- **Offline.** kEye never downloads anything: rule files, lists and the
  GeoIP database are files you fetched yourself.

## Development

```sh
cargo test --workspace                  # unit tests
cargo xtask build                       # debug build with the eBPF programs
cargo xtask run --sudo -- --check       # build, load them, run the self-test
cargo fmt --all && (cd keye-ebpf && cargo fmt)   # formatting, as CI checks it
cargo llvm-cov -p keye -p keye-common --open      # coverage, as in a pull request's comment
```

The coverage needs [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov)
and `llvm-tools-preview`. CI and the release process are described at the
top of [`.github/workflows/ci.yaml`](.github/workflows/ci.yaml), and the
packages in [`packaging/README.md`](packaging/README.md).

## Not done yet

- **More kernels in CI**: the smoke test runs on the runner's kernel only;
  a matrix of older and newer kernels in VMs would catch more.
- **Other architectures**: releases are for x86_64 only.
- **Exact hot-CPU attribution**: the process named beside a hot CPU comes
  from /proc's per-thread statistics, read only in hot seconds. An eBPF
  `sched_switch` probe would be exact, but runs on every context switch.
- **Publishing the AUR packages**: the PKGBUILDs are in
  [`packaging/aur`](packaging/aur), not yet on the AUR.

## License

[GPL-2.0-or-later](LICENSE). The eBPF programs use kernel helpers that the
kernel only allows for GPL-compatible programs, so kEye is GPL as a whole.
