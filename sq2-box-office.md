# TryHackMe — SQ2: Box Office

> Sidequests 2026, part 2. There's no target machine, only the Bandit Yeti's video message. The MP4 carries a riddle, an ELF header and machine code in a trailing `free` atom. Overwriting the video's first 64 bytes with that header turns the whole file into a Linux binary. It's a terminal Sokoban puzzle, and the order you push the crates in spells out the code.

## The tape

The task gives one file: a 46-second MP4 (H.264 + AAC, 1920×1080) of the Yeti's face talking.

The obvious checks turn up nothing:
- Frames: a contact sheet and scene detection show only the static yeti fading in and out, with no flashed frames or text.
- Audio: the spectrogram is plain speech, with no image drawn in it and no tones.
- Metadata: nothing beyond the usual `Lavf`/`x264` encoder tags.

The riddle in the room says to *"look deep within"*, so I walked the MP4's atom tree:

```
ftyp @0        size=32
moov @32       size=36417
free @36449    size=8
mdat @36457    size=9809438
free @9845895  size=7487      ← after the media data
```

An 8-byte `free` atom before `mdat` is normal padding. A 7 KB one after it isn't. Its payload starts with a second riddle:

```
A video I leave for the fools who ascend,
but films become fangs when the first bytes you bend.
Strike the head from the reel, sixty-four runes overwrite,
and the elf beneath wakes to greet you tonight.
```

Next comes a 128-character hex string, `7f454c46...`: a 64-byte **ELF header** (`\x7fELF`), followed by raw x86-64 code.

## Waking the elf

The instruction is to "strike the head", meaning overwrite the first 64 bytes of the video with that header:

```python
d = bytearray(open("tape.mp4", "rb").read())
hdr = bytes.fromhex("7f454c4602010100000000000000000002003e0001000000163ed60000000000"
                    "de3d960000000000000000000000000000000000400038000100000000000000")
d[:64] = hdr
open("yeti.elf", "wb").write(d)
```

```
$ file yeti.elf
yeti.elf: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, no section header
$ readelf -h -l yeti.elf
  Entry point address:  0xd63e16
  LOAD  0x0 → 0x400000  FileSiz 0x9659c6  R E
```

A single `LOAD` segment maps the entire file at `0x400000`. The entry point is file offset `0x963e16`, inside the trailing `free` atom. So the video data is just padding the binary carries along. The strings in that code are XOR-obfuscated.

It's an unknown binary, so I ran it in a sandbox: a throwaway copy, a separate network namespace and an unprivileged user, under `strace`:

```bash
timeout 15 unshare -n runuser -u nobody -- strace -f -o trace.txt ./yeti.elf </dev/null > out.txt
```

The output is ANSI terminal graphics: a Sokoban game.

## The puzzle

I replayed the first frame through a VT emulator (`pyte`) and mapped the cells by background colour. That gives this board:

```
############
##bcd#fghij#     letter tiles  B C D  -  F G H I J
#..#......##
#.B.C#D##A.#     crates A B C D
#.#........#
#...#@.#####     @ = player
############
```

> *To get the flag, push crates A B C D onto letter tiles. Their final positions must ascend from left to right.*

Each crate that ends on a tile replaces that tile's letter. So the code is the tile row read left to right, three letters, a hyphen and five letters, which matches the `ABC-DEFGH` format.

Some constraints make most arrangements impossible:
- The top row is all tiles against the wall.
- The cells under the `C` and `J` tiles are walls, so those tiles can only be filled by pushing sideways along the top row.
- A, B, C and D have to end up in that order.

So I searched every reachable position instead of guessing. The search was a breadth-first search over pushes: the player's reachable area is collapsed to one canonical cell, and cells from which a crate can never reach a tile are pruned.

```python
# state = (canonical player cell, crate A, B, C, D); one move = one push
# goal  = every crate on a tile, and A, B, C, D in left-to-right order
```

It explored about 196k states and found exactly **one** reachable goal:

```
before:  B  C  D  -  F  G  H  I  J
after:   B  C [A] - [B] G  H [C][D]
```

## Answer

| Question | Answer |
|---|---|
| What code was the Yeti hiding in his tape? | `BCA-BGHCD` |

## Takeaways

- **Container formats have places to hide data.** MP4's `free`/`skip` atoms are ignored by players, so anything can go in them. Walking the atom tree, or comparing the `mdat` end with the file size, finds it quickly.
- **A polyglot only needs a header.** One `PT_LOAD` segment that maps the whole file, plus an entry point aimed at code hidden in the padding, turns a valid video into a valid executable.
- **Run unknown binaries in a box.** A separate network namespace, a throwaway user and `strace` were enough to watch it safely, and the terminal output was all I needed.
- **Solve puzzles with a search instead of by hand.** A small push-based BFS settled the only valid answer in seconds.
