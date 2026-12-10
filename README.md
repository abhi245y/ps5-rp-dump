# rp-dump

PS5 payload that dumps the loaded (decrypted) modules of the running
`SceRemotePlay` process to `/data/rp-dump/`. Use it to read struct layouts,
such as the Avcap2 capture record builder, on firmwares you cannot test.

Private research tool. Dumps contain Sony's copyrighted code: keep them
private and never upload them anywhere public.

## Safety

- Reads only. No ptrace, no writes into the target, no update-surface calls.
- Memory is read through the PS5 Payload SDK (`kernel_proc_copyout`). The SDK
  may briefly raise the payload's own credentials for an mdbg read and updates
  its own pipe bookkeeping for kernel reads. The target and system state are
  untouched.
- `SceRemotePlay` keeps running, so the snapshot is not atomic.

## Build and test

Build on a machine with the [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk):

```
make all PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk   # build/rp-dump.elf
make test                                           # host tests, ASan/UBSan
```

Default SDK path: `../ps5-discord/.deps/ps5-payload-sdk`. Host tests fake the
kernel module list and cover holes, loops, caps, short writes and bad paths.
Archive tests check ustar headers, checksums, contents and failure cleanup.

## Run

Requires a jailbroken console with a payload loader (for example elfldr on
port 9021). Supported firmwares are those the linked SDK supports.

```
nc -q0 <ps5-ip> 9021 < build/rp-dump.elf
```

Plug in a USB drive formatted as FAT32 or exFAT before running the payload.
Wait for the final PS5 notification, then send the `rp-dump-<fw-hex>.tar`
file from the USB drive. Partial dumps are saved too.

Without a writable USB drive, the archive stays at
`/data/rp-dump/rp-dump-<fw-hex>.tar`; fetch that one file over FTP.

## Output

```
/data/rp-dump/<fw-hex>/
  dump.log                      progress, process list, errors
  manifest.txt                  one row per module
  <handle>_<name>.bin           memory image of [mapbase, mapbase+mapsize)
```

Manifest columns (tab-separated, hex except the page count):
`handle path mapbase mapsize unreadable_pages file`.
`SKIP:` in `file` marks a range over the 512 MiB cap.

Unreadable 16 KiB pages are zero-filled and counted. Images are raw memory,
not ELF files: load them in Ghidra/IDA as raw x86-64 at base `mapbase`.
Relocations and imports are already resolved.

Firmware comes from `kernel_get_fw_version()`, falling back to
`kern.sdk_version`. A rerun overwrites files of the same name.

## License

GPL-3.0. Follows the PS5 Payload SDK's kernel layouts and copyout interfaces.
