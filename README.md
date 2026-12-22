# rp-dump

PS5 payload that copies the loaded, decrypted modules of the running
`SceRemotePlay` process into one archive. Use it to read code and struct layouts
(for example the Avcap2 capture record builder) on firmwares you cannot test
yourself: someone runs it on their console and sends you the file.

## For the person running it

You need a jailbroken PS5 with a payload loader (elfldr on port 9021, or a
payload manager app) and a USB drive formatted as FAT32 or exFAT.

1. Plug the USB drive into the PS5.
2. Send `rp-dump.elf` with your payload manager, or from a PC:
   `nc -q0 <ps5-ip> 9021 < rp-dump.elf` or even by using ps5upload or any other method.
3. Wait about 5 seconds for the notification
   `rp-dump done: rp-dump-<fw>.tar saved to USB drive. Send that file.`
4. Unplug the drive and send the `rp-dump-<fw>.tar` file (about 25 MB).

Without a USB drive the notification says
`no USB drive found. File kept at /data/rp-dump/rp-dump-<fw>.tar`; fetch that
file over FTP instead. If the dump fails part way, the notification says why,
the partial archive is still saved, and a standalone `rp-dump-<fw>.log` is also
copied to the USB drive (with best-effort `fsync` to `/data/rp-dump/<fw>/dump.log`)
so you can send the diagnostic log even if archiving fails. If the console crashes
during a dump, fetch `/data/rp-dump/<fw>/dump.log` over FTP **before** rerunning,
because a rerun overwrites it. If no `rp-dump: dumping SceRemotePlay` notification
appears at all, the payload likely exited before `main()` (check the SDK version).

The payload shows as `rp-dump.elf` in payload managers and exits on its own.

## What it does

1. Finds the `SceRemotePlay` process by name.
2. Logs its memory map (`sysctl KERN_PROC_VMMAP`; reads no kernel memory).
3. Walks the process's module list in the kernel (the list at `proc + 0x3e8`,
   the same list the SDK's `kernel_dynlib_*` functions use) and copies each
   module's whole mapping `[mapbase, mapbase + mapsize)` out of the process.
4. Packs the output folder into `/data/rp-dump/rp-dump-<fw>.tar` and copies it
   to the first mounted USB drive (`/mnt/usb0`..`usb7`; these folders always
   exist, so a drive counts only when it is a separate mounted device). Copies
   are size-checked, synced, and written under a temp name, then renamed.

## Safety

- Reads only: no ptrace, no writes into `SceRemotePlay`, no update calls.
- Process memory is read with the SDK's `kernel_proc_copyout`. A page that
  cannot be read is zero-filled and counted, never fatal.
- Kernel reads are limited to the module list. Addresses outside kernel space
  are refused, so a garbage pointer from an unexpected layout is not followed.
  An address inside kernel space that is not mapped could still crash the
  console; that needs a list layout different from the one the SDK uses.
- `SceRemotePlay` keeps running, so the snapshot is not atomic. Do not run it
  during a Remote Play or Go Live session.

## Archive contents

```
<fw>/dump.log                 progress, process list, memory map, raw module entries
<fw>/manifest.txt             one row per module
<fw>/<handle>_<name>.bin      memory image of [mapbase, mapbase+mapsize)
```

`<fw>` is the firmware in hex (`13000040` = 13.00). Manifest columns
(tab-separated, hex except the page count):
`handle path mapbase mapsize unreadable_pages file`. `SKIP:` in `file` marks a
range over the 512 MiB cap.

`dump.log` also holds:

- `vmmap:` lines: every region of the process with protection and type.
- `object ... raw=` lines: the first 0x180 bytes of each kernel module entry,
  to check field layouts on a new firmware without access to the console.

## Reading the images

Images are raw memory, not ELF files. Load one in Ghidra or IDA as raw x86-64
at base `mapbase` (from the manifest). Relocations and imports are already
applied. The mapping holds text, read-only data, data and bss; text pages are
execute-only on the PS5, which `kernel_proc_copyout` still reads.

## Module entry layout

Checked on 13.00 and 4.03 (identical) against the memory map and the module's own pointers:

| Offset | Field | 13.00 and 4.03 |
| --- | --- | --- |
| 0x00 | next | ok |
| 0x08 | path | ok |
| 0x28 | handle | ok |
| 0x30 | mapbase | ok |
| 0x38 | mapsize | ok, spans the whole module |
| 0x40, 0x48, 0x50 | SDK: textsize, database, datasize | not those: 0x40 and 0x50 hold the same kernel pointer, 0x48 is 4 (likely a segment list and count) |
| 0x68 on | entry, vaddrbase, init, fini, eh_frame | match the SDK |

rp-dump only relies on next, path, handle, mapbase and mapsize.

## Build and test

Build on a machine with the [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk).
**For PS5 14.00 / 14.10, build against SDK `v0.45+`; for 14.20 / 14.22 (or all 14.xx),
use `v0.50+`:** older SDKs (`<= v0.44`) lack 14.xx `__kernel_init` cases in `crt1.o`
and exit before `main()`. Always clean when switching SDKs:

```
make clean all PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk   # build/rp-dump.elf
make test                                                 # host tests, ASan/UBSan
make test HOST_SANITIZERS=                                # without sanitizer runtimes
```

Default SDK path: `../ps5-discord/.deps/ps5-payload-sdk`. Host tests fake the
kernel module list (holes, loops, caps, short writes, bad paths) and check the
tar writer (ustar headers, checksums, contents, cleanup on failure).

Firmware comes from `kernel_get_fw_version()`, falling back to
`kern.sdk_version`. A rerun overwrites the folder's files and the archive.

## Tested

| Firmware | Result |
| --- | --- |
| 13.00 | 47 modules, 0 skipped, 0 unreadable pages; archive on USB identical to `/data` copy |
| 4.03 | 43 modules, 0 skipped, 0 unreadable pages; memory map works; same module entry layout |

## License

GPL-3.0. Follows the PS5 Payload SDK's kernel layouts and copyout interfaces.
