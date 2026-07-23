# fwpt — Firmware Pentest Toolkit

A native C toolkit for analyzing extracted embedded/IoT firmware filesystems.
Built for speed on large firmware images, with a plugin-style detector
architecture so new checks can be added without touching the core.

## Why

fwpt does not implement filesystem support. It analyzes directories that
are already extracted or mounted. If you can turn a firmware image into
a directory — via `binwalk`, a loop mount, `mkfs`/extraction tools, or
anything else — fwpt can analyze it. This is true for SquashFS, CramFS,
ext4, F2FS, and in principle any filesystem: fwpt never parses a
filesystem format itself, so it never needs to be taught a new one.

Existing firmware analysis tools (`binwalk`, `firmwalker`) are written in
Python and get noticeably slow on large filesystem trees or big binaries.
`fwpt` is designed to be a fast, dependency-free companion: it doesn't
replace `binwalk` (which is still the best tool for identifying and
carving firmware images), but picks up right after — scanning the
already-extracted filesystem for what actually matters to a pentester.

## Status

Early stage. One module is implemented and tested; the rest are planned.

| Module        | Status      | Purpose                                              |
|---------------|-------------|-------------------------------------------------------|
| `creds`       | ✅ working  | Find credentials, private keys, and hardcoded secrets |
| `extract`     | planned     | Native SquashFS/JFFS2/UBIFS parsing (no `binwalk` dependency) |
| `fingerprint` | planned     | Identify CPU arch, BusyBox/OpenSSL/kernel versions from binaries |
| `diff`        | planned     | Compare two firmware versions, file by file |
| `fuzz`        | planned     | UART/JTAG fuzzing harness for embedded CLIs/bootloaders |

## The `creds` module

Walks an already-extracted firmware filesystem and runs four independent
detectors over every file:

- **passwd/shadow** — parses `/etc/passwd` and `/etc/shadow`, reports any
  account with a non-empty, non-locked password hash
- **Private keys** — scans file contents (not just filenames) for PEM
  headers: RSA/DSA/EC/OpenSSH/PGP private keys
- **Known configs** — greps `wpa_supplicant.conf`, `dropbear` host keys,
  `.htpasswd`, and generic `*.conf`/`*.cfg`/`*.ini` files for
  `password=`, `psk=`, `api_key=`, `token=`, and similar patterns
- **Entropy scan** — a sliding-window Shannon entropy check over binaries
  and unrecognized files, tuned to catch hardcoded API keys/tokens while
  filtering out minified JS/CSS, font/charset tables, and package-manager
  public keys (`apk`, `opkg`), which are structurally identical to a real
  secret (high-entropy base64) but never are one

All detectors are read-only: files are opened with `O_RDONLY` /
`mmap(PROT_READ)` only, nothing is written except the report itself.

## Requirements

- GCC (or any C99 compiler) and `make`
- `binwalk` to extract the firmware filesystem first (until the native
  `extract` module exists)
- Linux (uses `nftw`, `mmap`; not tested on other platforms)

## Usage

```bash
# 1. Extract the firmware filesystem with binwalk
binwalk -e firmware.img

# 2. Point fwpt at the extracted root filesystem
./fwpt creds _firmware.img.extracted/squashfs-root

# Optional: write the report to a file instead of stdout
./fwpt creds _firmware.img.extracted/squashfs-root -o report.txt
```

Example output on a deliberately vulnerable firmware image
([IoTGoat](https://github.com/OWASP/IoTGoat)):

```
[CRED] squashfs-root/etc/shadow: user=root hash_or_pass=$1$Jl7H1VOG$Wgw2F/C.nLNTC.4pwDa4H1
[CRED] squashfs-root/etc/shadow: user=iotgoatuser hash_or_pass=$1$79bz0K8z$Ii6Q/if83F1QodGmkb4Ah.
```

## Building

```bash
make        # builds ./fwpt
make clean  # removes the binary
```

No external libraries beyond libc and libm.

## Architecture

A single binary with subcommands, structured around a small detector
interface (`src/detector.h`):

```c
typedef struct {
    const char *name;
    int (*match_path)(const char *path);
    int (*scan)(const char *path, FILE *out);
} detector_t;
```

The filesystem walker (`src/walker.c`, built on `nftw` with `FTW_PHYS` to
avoid following symlinks out of the extracted tree) runs every registered
detector against every regular file. Adding a new check means writing a
new `detector_t` and registering it in `src/registry.c` — the walker and
CLI don't need to change.

## Limitations

- No `extract` module yet: firmware images must be pre-extracted or
  mounted first (`binwalk`, loop mount, vendor-specific tools)
- Proprietary/encrypted filesystems (e.g. Apple APFS on iOS firmware) are
  out of scope: getting from image to plain directory for these is a
  different problem than fwpt solves, and in iOS's case carries its own
  legal considerations around anti-circumvention
- The entropy detector's threshold and filters are tuned empirically
  against a handful of real and synthetic firmware images; expect to see
  some false positives on file types not yet covered by the skip lists
- Linux-only for now

## License

MIT

## Author

[BashCore](https://bashcore.org) — BashLab
