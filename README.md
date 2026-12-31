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

<p align="center">
  <img src="assets/screenshots/main.png" alt="kEye's main screen: CPU, memory, network and disk panels over the process table and the short-lived processes">
</p>

## Contents

- [Features](#features)
- [Try it](#try-it)
- [Run it](#run-it)
- [Record, replay and run headless](#record-replay-and-run-headless)
- [Settings](#settings)
- [Keys](#keys)
- [Access and permissions](#access-and-permissions)
- [Checking the eBPF side](#checking-the-ebpf-side)
- [Its own cost](#its-own-cost)
- [Forged log lines](#forged-log-lines)
- [Not done yet](#not-done-yet)
- [License](#license)

## Features

### The main screen

- **CPU**: a cell per physical core (the busier of its threads), grouped
  by L3 cache (AMD CCDs) or into P- and E-cores; a strip of the hottest
  core each second, with the peak and the process that ran it
  (`peak 99% · yes · core 5`); and the machine's user, system and iowait
  time over the last minute. `c` switches to the spread across CPUs
  (median, p75, busiest) or a heatmap of every core.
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
yourself ([Files to download](#files-to-download)), and without them it
runs on its built-in rules.

- **Built-in rules**: programs run from `/tmp`, a deleted file or memory,
  fake kernel-thread names, shells started by services or wired to a
  socket, bind shells, crypto miners, privilege escalation, ptrace
  attaches, kernel module and eBPF program loads, weakened sysctls,
  persistence writes, SSH brute force and a login after failures, sudo
  denials, privileged containers, the Docker socket inside a container,
  and sandbox escapes.
- **Falco rules**: the ones that work on program starts, file writes and
  new connections, from files you point it at; the doctor screen (`D`,
  then `f`) lists them and says why any other was skipped.
- **Threat lists**: IPs, networks and domains (ThreatFox's CSV, or one per
  line) checked against connections and DNS answers, and SHA-256 hashes
  checked against each new binary.
- **Baseline**: after a few days of learning, a program, listening port or
  country seen for the first time raises an alert.
- **Allowlist**: `a` on an alert stops it for that program, that rule, or
  that rule for that program, written to `keye.toml`.
- **Where it came from**: each alert names the process's parents, as
  `tmux → zsh → bash → cap.sh`, on the alerts screen, in the JSONL file and
  in notifications.
- **Reports and export**: Enter on an alert opens the flagged process: why
  it was flagged, its tree, connections, files and events. `e` saves a
  report to `~/.local/state/keye/reports`. Alerts can also go to a JSONL
  file, to syslog and to desktop notifications (`notify-send`, as the
  desktop's user; alerts that come together are one notification, and at
  most one goes out every 10 seconds).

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
  directly, leaving out lines another program logged under their names
  (see [Forged log lines](#forged-log-lines)); file integrity; privilege changes; the DNS log; kernel events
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
  Connections opened before kEye started carry no server name it saw, so
  every 10 minutes it looks up the model APIs' host names
  (`api.anthropic.com`, `api.openai.com` and others) through the system
  resolver, to name them. That is the only network traffic kEye causes.
- **Doctor** (`D`): what kEye can see on this system, and why not: eBPF
  programs, BTF, capabilities, rule files, lists, and what each missing
  piece leaves out. `f` lists every Falco rule read: those that run, with
  their severity and what they run on, and those skipped, with why.

kEye is observe-only: it never blocks, kills or changes anything on its
own. Kill, stop and renice happen on a key press, after a confirmation, and
only to the process that was on screen: if its PID is another process's by
then, nothing is sent.

| Process detail | Security |
|---|---|
| ![Process detail for firefox: CPU, memory, disk and GPU over time, its connections with their encryption, and its children](assets/screenshots/detail.png) | ![The security screen: listening ports, logins, file integrity, privilege changes, the DNS log and kernel events](assets/screenshots/security.png) |

### Themes

`T` opens the theme picker: ↑↓ previews each theme on the screen behind
it, Enter keeps it and saves it as `ui.theme` in `keye.toml`, and Esc goes
back. Besides kEye's own `default`, `light` and `contrast` there are
`catppuccin-mocha`, `catppuccin-latte`, `dracula`, `nord`, `gruvbox-dark`,
`gruvbox-light`, `tokyo-night`, `one-dark`, `solarized-dark`,
`solarized-light`, `kanagawa` and `everforest`. Each keeps kEye's meaning
of colour (green CPU, purple memory, blue in, orange out, red alarm) in
the scheme's own colours, and a colour too faint to read on the scheme's
background is made lighter or darker until it reads at 4.5:1. With
`background = "terminal"` (the default) kEye draws on the terminal's own
background, so pick the scheme your terminal uses, or set `background =
"solid"` to paint the theme's.

![The theme picker over the main screen, previewing gruvbox-dark](assets/screenshots/themes.png)

| `nord` | `gruvbox-light` |
|---|---|
| ![kEye in the nord theme](assets/screenshots/nord.png) | ![kEye in the gruvbox-light theme](assets/screenshots/gruvbox-light.png) |

The screenshots are the `--demo` data, taken with
[`assets/screenshots/capture.sh`](assets/screenshots/capture.sh).

## Try it

```sh
cargo run --release -- --demo
```

`--demo` shows made-up data from the design mockup: no privileges, eBPF
tools or particular hardware needed.

## Run it

**From a release**: each release has, for x86_64 Linux with the eBPF
programs built in, a tarball with its SHA-256:

```sh
sha256sum -c keye-<version>-x86_64-linux-gnu.tar.gz.sha256
tar -xzf keye-<version>-x86_64-linux-gnu.tar.gz
sudo ./keye-<version>-x86_64-linux-gnu/keye
```

**On Arch Linux**, [`packaging/aur`](packaging/aur) has PKGBUILDs: `keye`
builds a release and `keye-git` the latest commit, both with the eBPF
programs:

```sh
cd packaging/aur/keye-git && makepkg -si
```

**From source**, with Rust 1.101 or newer,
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
/proc-only version. Tests and the other checks are in
[CONTRIBUTING.md](CONTRIBUTING.md).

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

## Record, replay and run headless

```sh
sudo keye --record ~/today.keye     # the TUI, keeping every sample
keye --replay ~/today.keye          # play it back: no privileges needed
sudo keye --daemon --record /var/lib/keye/night.keye
```

**Recording** keeps every sample in a file: the processes, graphs,
connections, alerts, containers, agents and security panels. A desktop
with 150 processes takes about 13 KB a sample in /proc-only mode, near
50 MB an hour at the default 1 s, and more with eBPF's connections and DNS
log; `-i 5` takes a fifth. It goes on while the screen is paused. kEye never
records over a file, and only its owner can read one: it holds command
lines. Under sudo that is you, or root for a file in a folder you can't
write to.

With **`--daemon`** the recording outlives a restart: kEye goes on in the
same file. When that one is full, or has another interval or format, it
becomes `night.keye.1` and a new one starts. kEye keeps up to three such
files and deletes the oldest when it needs the room: `--record-limit`
(`2G` unless you set it) is the most all of them take, and `off` is no
limit.

**Replay** shows a recording on every screen as it was, at the pace it was
recorded, with its time in the header. `[` `]` step a sample, `{` `}` a
minute, and `p` pauses as usual. Nothing in a replay acts on processes,
and a process's details are there only for the one selected while
recording. A recording plays in every kEye version that has its format; one
with another format says which version made it.

**`--daemon`** runs kEye without the screen: it samples and runs detection
as the TUI does, so alerts still go to `[export]`, writes each new alert to
stderr (the journal, as a service), and serves Prometheus metrics at
`http://127.0.0.1:9851/metrics`: CPU (per core too), memory, swap, load,
network and disk rates, GPU, each container and sandbox, open and total
alerts by severity, AI agent sessions, and kEye's own cost. `--listen ADDR`
serves them elsewhere (`off` for not at all); the endpoint has no
authentication, so keep it on loopback or behind a firewall. SIGTERM stops
it and SIGHUP reads keye.toml again.

## Settings

| Flag | Default |
|---|---|
| `-i`, `--interval SECS` | `1` (0.25 to 10) |
| `--config PATH` | `~/.config/keye/keye.toml` |
| `--no-ebpf` | off: don't load the eBPF programs (/proc-only mode) |
| `--demo` | off: made-up data from the mockup |
| `--check` | load the eBPF programs, run a self-test, report and exit |
| `--record FILE` | keep every sample in FILE (see [Record, replay and run headless](#record-replay-and-run-headless)) |
| `--record-limit SIZE` | `2G`: the most the recordings of `--daemon` may take; `off` for no limit |
| `--bench[=SECS]` | measure kEye's own CPU and memory for SECS (default 30), without the UI, and exit (see [Its own cost](#its-own-cost)) |

`KEYE_COLORS=256` or `KEYE_COLORS=truecolor` overrides colour detection.

The config file is optional. Copy [`keye.example.toml`](keye.example.toml),
which lists every setting with its default and what it does, to
`~/.config/keye/keye.toml` and edit it; `R` reloads it while kEye runs, and
F1 shows whether it loaded. Under sudo, kEye reads the config of the user
who ran sudo, and writes its own files (the baseline, reports, the alert
log, keye.toml) with that user's access, not root's. An alert log in
`/var/log` therefore needs a folder there that the user can write to.

| Setting | Default |
|---|---|
| `ui.theme` | `"default"`: dark. `"light"` for light terminals, `"contrast"` for white on black with brighter colours, or a well-known scheme (see [Themes](#themes)); `T` picks one and saves it here |
| `ui.background` | `"terminal"`: the terminal's own background, so a translucent terminal stays translucent. `"solid"` paints the theme's background |
| `ui.cpu_view` | `"strip"`: a cell per core and the hottest core above the total. `"spread"`: median, p75 and busiest CPU over time. `"heatmap"`: every core over time. `c` cycles them |
| `ui.mirror` | `"braille"`: how the network and disk graphs draw below their centre line. `"blocks"` needs a font with Unicode 13's upper eighth blocks; `"reverse"` needs `background = "solid"` |
| `[detection]` | the built-in rules, Falco rule files, the IP and domain list, the hash list, and the allowlist |
| `[geoip]` | a DB-IP Lite or GeoLite2 country database, for the country column |
| `[containers]` | which kinds of container and sandbox to recognize |
| `[baseline]` | `learn_days = 3`: days of learning before first-time programs, ports and countries raise alerts; 0 turns it off |
| `[agents]` | the AI agents to follow, the folders their projects should be in, and the hosts they may upload to |
| `[export]` | a JSONL file for alerts, syslog, and desktop notifications: `notify = "high"` (or `"medium"`, `"low"`) |

kEye keeps its state in `~/.local/state/keye`: the baseline, the Flatpak
apps' use of their permissions, and saved reports.

### Files to download

kEye never downloads anything. Each of these is off until you fetch its
file and set its path; `D` shows whether it loaded.

| Setting | What it adds | Where to get it |
|---|---|---|
| `detection.falco.rules` | Falco rules on program starts, file writes and new connections | `rules/falco_rules.yaml` (and, noisier, `falco-incubating_rules.yaml`) from a [falcosecurity/rules](https://github.com/falcosecurity/rules/releases) release |
| `detection.ip_feed.path` | alerts on connections and DNS answers to known-bad IPs and domains, and on binaries with known-bad SHA-256s | [ThreatFox](https://threatfox.abuse.ch/export/) CSV export (`full.csv.zip`, unzipped); needs a free abuse.ch Auth-Key |
| `detection.hash.path` | alerts on new binaries whose SHA-256 is known malware | [MalwareBazaar](https://bazaar.abuse.ch/export/) export; needs a free abuse.ch Auth-Key |
| `geoip.path` | the country column, and alerts on a first-time country | [DB-IP IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) MMDB (gunzipped), or MaxMind GeoLite2 Country (free account) |

The lists go stale: refetch them regularly. Set
`detection.ip_feed.warn_if_older_than` to be told when the ThreatFox file
is old.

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
| `p` | pause the screen: kEye goes on watching, recording and raising alerts. The header counts the new ones and `!` lists them; opening one resumes |
| `←` `→` | paused: move a cursor back and forth in time through every chart |
| `R` | reload `keye.toml` |
| `T` | theme picker: `↑↓` preview, `Enter` use it and save it in `keye.toml`, `Esc` cancel |
| `F1`, `?` | help for the screen, with the mode, eBPF and config status |
| `q` | quit |

The process filter matches names and command lines; `ctr:NAME` keeps a
container's or sandbox's processes, and `agent:PID` an AI agent session's.

On the other screens (Esc goes back on each):

| Screen | Keys |
|---|---|
| Process detail | `←→` tab · `Tab` panel · `t` threads · `c` follow a child · `p` pause · `k` kill · `r` renice |
| Alerts | `↑↓` select · `Enter` the flagged process · `a` allowlist · `p` pause |
| Doctor | `f` the Falco rules, running and skipped (`↑↓ PgUp PgDn` scroll) |
| Flagged process | `←→` tab · `s` stop · `k` kill · `K` kill its tree · `a` allowlist · `e` export a report · `!` all alerts |
| Security | `Tab` panel · `/` filter · `c` filter by container · `a` allowlist · `b` reset the baseline · `e` export the view |
| Containers and sandboxes | `↑↓` select · `Enter` pick a process in its tree · `p` Flatpak permissions · `f` filter the main screen to it · `s` sort |
| Flatpak permissions | `↑↓` select · `Enter` its processes · `y` copy the override command |
| AI agents | `↑↓` select · `Enter` its process tree · `/` filter the timeline · `PgUp PgDn` scroll it · `a` allowlist · `e` export the session |

In a replay, on every screen: `[` `]` a sample back or on, `{` `}` a
minute.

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
it runs a self-test: it starts processes (from a temp folder by a relative
path and through a link, with long arguments, and with a main thread that
ends first), sends data over loopback TCP and UDP, writes 1 MiB to
`/var/tmp`, and opens a file more often than the event buffer can hold, all
in known amounts, and checks that the programs report exactly that. Without privileges it still checks the kernel
side: BTF, the kernel struct offsets kEye needs, and whether the hooks it
attaches to exist. CI runs it on every pull request, on the runner's kernel.

When a program can't attach, kEye runs without it, and F1 lists the ones
that failed.

The kernel's events wait in buffers until kEye reads them, many times a
second. If more come than fit, the rest are lost, and kEye says so: the
header shows how many next to the probes, the doctor (`D`) which kind, and
the metrics have `keye_events_lost_total`. File, ptrace and credential
events have a buffer of their own, so that starting thousands of processes
can't push them out.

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

## Forged names

A process can call itself anything. So where a rule spares a program for
what it is (a package manager writing to `/etc`, a debugger attaching), kEye
goes by the file the kernel says it runs. That has to be root's, have that
name, and be where packages put programs: `/usr` but not `/usr/local` or
`/opt`, or the Nix, Guix and snap folders. A script's file is its
interpreter's, so there the path it was started by has to do, for root's
only. Your own debuggers (`~/go/bin/dlv`) are spared too, except on
processes that hold secrets, like `ssh-agent`; there one in a container
raises an alert as well. Without root, kEye can't look into root's processes
that started before it, and has only their word. And whoever is root can
replace the real programs: this is about names, not about their files.

A program in `/tmp` is one wherever the link to it is, as the kernel says
where its file is. For a script the kernel only knows the interpreter, so
kEye follows the link itself when it reads the event, among the files the
process sees. One that is gone by then is missed, and so is one that goes
through `/proc` or `/dev/fd`, which mean something else to each process. kEye
waits only briefly for a disk or a network here, so it also misses one on a
mount that doesn't answer. Whether a running program was deleted, it learns
once the mount does. Four lookups that hang keep it from starting others
until one is answered, so for that long it can miss links and deleted
programs elsewhere, too.

## Forged log lines

Any local user can log under any program's name, `sshd` included. kEye
believes a line in the journal when the kernel told journald that root sent
it, as sshd does. sudo and pkexec log as the user who runs them, so there
it goes by their binary's path. A user can fake that path in a mount
namespace, so with eBPF kEye also wants to have seen the kernel make that
process root.

What it can't check:

- without eBPF, and for lines from before kEye started, a faked path passes
  for sudo, su and pkexec;
- `auth.log`, read only where there is no journal, doesn't say who wrote a
  line. The logins panel and the alerts that rest on it say so.

## Not done yet

- **More kernels in CI**: the smoke test runs on the runner's kernel only;
  a matrix of older and newer kernels in VMs would catch more.
- **Other architectures**: releases are for x86_64 only.
- **Exact hot-core attribution**: the process named for a hot core comes
  from /proc's per-thread statistics, read only in hot seconds. An eBPF
  `sched_switch` probe would be exact, but runs on every context switch.
- **Publishing the AUR packages**: the PKGBUILDs are in
  [`packaging/aur`](packaging/aur), and each release has `keye`'s with its
  version filled in, but they aren't on the AUR yet.

## License

[GPL-2.0-or-later](LICENSE). The eBPF programs use kernel helpers that the
kernel only allows for GPL-compatible programs, so kEye is GPL as a whole.
