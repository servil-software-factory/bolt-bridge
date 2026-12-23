"""python3 tools/stamp_install.py TAG SOURCE OUT X86_DIR ARM_DIR MACOS_DIR

Copy the release tag and the digests in the binary sidecars into the placeholder lines of install.sh.
The caller checks the sidecars against the binaries first.
"""
import pathlib, re, sys

TARGETS = ("X86_64_LINUX", "x86_64-unknown-linux-gnu"), ("AARCH64_LINUX", "aarch64-unknown-linux-gnu"), ("AARCH64_DARWIN", "aarch64-apple-darwin")
sys.tracebacklimit = 0
if len(sys.argv) != 7:
    sys.exit(__doc__)
tag, source, out = sys.argv[1:4]
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(\+(b3-[0-9a-hjkmnp-tv-z]{51}[01gh]|blake3-[0-9a-f]{64}))?", tag):
    sys.exit(f"tag {tag!r} is outside the release tag grammar")
values = {"TAG": tag}
for (key, target), directory in zip(TARGETS, sys.argv[4:]):
    for name, ext in ("SHA256", "sha256"), ("B3", "b3"):
        path = pathlib.Path(directory, f"bolt-bridge-{target}.{ext}")
        line = re.fullmatch(rf"([0-9a-f]{{64}})  bolt-bridge-{target}\n", path.read_bytes().decode())
        if not line:
            sys.exit(f"{path}: expected '<64 hex>  bolt-bridge-{target}' and a newline")
        values[f"{name}_{key}"] = line[1]
text = original = pathlib.Path(source).read_bytes().decode().replace("\r\n", "\n")
for name, value in values.items():
    text, count = re.subn(rf"^{name}=''$", f"{name}='{value}'", text, flags=re.M)
    if count != 1:
        sys.exit(f"{source}: expected one line {name}='', found {count}")
blank = text
for name, value in values.items():
    blank = blank.replace(f"{name}='{value}'", f"{name}=''")
if blank != original:
    sys.exit(f"{source}: the stamped text with empty values differs from the source")
pathlib.Path(out).write_bytes(text.encode())
