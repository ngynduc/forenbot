---
name: file-triage
description: Identify and statically triage an unknown or suspicious file (executable, script, Office document, PDF, archive, LNK, image) without running it. Use before deeper reverse engineering or to tie a file to other evidence.
---

# File triage

Follow `dfir-investigation` for method and citation. Never open or execute the
file natively; work on a copy in the working directory.

## Always

```bash
file -- "$f"
sha256sum -- "$f"; md5sum -- "$f"
exiftool -- "$f"                 # metadata, if installed
strings -a -t x -n 6 -- "$f" | head -200     # ASCII with hex file offsets
strings -a -t x -n 6 -el -- "$f" | head -200 # UTF-16LE
```

Identify by content (magic bytes), not by extension. Record size, hashes and
type. Search the hash in other evidence (Amcache SHA-1, prefetch names, logs,
download records) to place the file on the timeline.

## By type

| Type | Tools | What to extract |
| --- | --- | --- |
| PE (`.exe`, `.dll`, `.sys`) | `pefile`, `objdump -p`, `rabin2 -I -i -S`, `diec`/Detect It Easy, `capa`, `floss` | Compile time, machine, subsystem, sections with entropy, imports/exports, TLS directory, resources, version info, signature, PDB path, rich header. |
| ELF | `readelf -h -l -S -d -s`, `rabin2`, `capa` | Interpreter, linked libraries, stripped or not, packer signatures (UPX `UPX!`). |
| .NET | `monodis`, `ilspycmd`, `dnfile` | Assembly name, types and methods, resources, obfuscator markers. |
| Scripts (PS1, JS, VBS, BAT, Python) | text viewer, `base64 -d`, `CyberChef`-style decoding in Python | Decode layers one at a time; save each layer and its hash. |
| Office (OLE/OOXML) | `oleid`, `olevba --decode`, `oledump.py`, `msoffcrypto-tool`, `unzip -l` | Macros, auto-exec entry points, external template / remote relationship URLs, embedded objects. |
| PDF | `pdfid`, `pdf-parser.py`, `peepdf` | `/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, object streams. |
| LNK | `lnkinfo`, `LECmd` | Target, arguments, working dir, icon location, machine ID, volume serial. |
| Archive / container | `7z l -slt`, `unzip -l`, `binwalk` | Member names, times, encryption; extract into the working directory only. |
| Disk / memory carve | `binwalk`, `foremost`, `bulk_extractor` | Carved items with their source offset. |

## Rules of thumb

- Record whether each location is a file offset, RVA or VA.
- A string present in a file is a lead, not proof of behaviour. Confirm
  behaviour in code (`malware-reverse-engineering`).
- High section entropy, very few imports, a small first section with a large
  virtual size, or a known packer stub suggests packing: hand off to
  `malware-reverse-engineering`.
- Compare a file's compile time and metadata against filesystem times; a
  mismatch is a lead, not a conclusion.
