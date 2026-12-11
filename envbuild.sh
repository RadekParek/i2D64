#!/bin/bash
# Rebuild offline Rust env: toolchain + 17 vendored crates + cargo config + surgery.
set -x

# 1. Rust 1.97 toolchain
pip install --user --break-system-packages "arena-rust-toolchain[all]" zstandard 2>&1 | tail -1
python3 - <<'EOF'
import io, tarfile, zstandard
sp = "/home/user/.local/lib/python3.11/site-packages"
raw = b"".join(open(f"{sp}/arena_rust_toolchain_data{i}/part_{i}", "rb").read() for i in (1, 2, 3))
print("concat bytes:", len(raw))
reader = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(raw))
with tarfile.open(fileobj=reader, mode="r|") as tar:
    tar.extractall("/home/user/rust-toolchain")
print("extracted")
EOF

# 2. Vendor crates (org and repo are separate args)
mkdir -p /home/user/crates
cd /home/user/crates
fetch() { # name org repo ref kind
  curl -sL "https://codeload.github.com/$2/$3/tar.gz/refs/$5/$4" -o /tmp/$1.tgz && \
  mkdir -p $1-src && tar xzf /tmp/$1.tgz -C $1-src --strip-components=1 && echo "OK $1"
}
fetch libc rust-lang libc 0.2.155 tags
fetch jni jni-rs jni-rs v0.21.1 tags
fetch jni-sys jni-rs jni-sys v0.3.0 tags
fetch cesu8 emk cesu8-rs master heads
fetch combine Marwes combine v4.6.6 tags
fetch cfg-if rust-lang cfg-if 1.0.0 tags
fetch log rust-lang log 0.4.20 tags
fetch thiserror dtolnay thiserror 1.0.69 tags
fetch proc-macro2 dtolnay proc-macro2 1.0.107 tags
fetch quote dtolnay quote 1.0.47 tags
fetch syn dtolnay syn 2.0.119 tags
fetch unicode-ident dtolnay unicode-ident 1.0.27 tags
fetch bytes tokio-rs bytes v1.12.2 tags
fetch walkdir BurntSushi walkdir 2.5.0 tags
fetch same-file BurntSushi same-file 1.0.6 tags
fetch memchr BurntSushi memchr 2.7.4 tags

# 2b. p256 signing tree (i2d64-hle foundation.rs) - monorepo subdirs + pinned commits
fetchsub() { # name org repo ref kind subdir
  curl -sL "https://codeload.github.com/$2/$3/tar.gz/refs/$5/$4" -o /tmp/$1.tgz && \
  rm -rf /tmp/ex-$1 && mkdir -p /tmp/ex-$1 && tar xzf /tmp/$1.tgz -C /tmp/ex-$1 && \
  rm -rf $1-src && cp -r /tmp/ex-$1/*/$6 $1-src && echo "OK $1"
}
fetchsubsha() { # name org repo sha subdir
  curl -sL "https://codeload.github.com/$2/$3/tar.gz/$4" -o /tmp/$1.tgz && \
  rm -rf /tmp/ex-$1 && mkdir -p /tmp/ex-$1 && tar xzf /tmp/$1.tgz -C /tmp/ex-$1 && \
  rm -rf $1-src && cp -r /tmp/ex-$1/*/$5 $1-src && echo "OK $1"
}
fetchsha() { # name org repo sha
  curl -sL "https://codeload.github.com/$2/$3/tar.gz/$4" -o /tmp/$1.tgz && \
  rm -rf /tmp/ex-$1 && mkdir -p /tmp/ex-$1 && tar xzf /tmp/$1.tgz -C /tmp/ex-$1 && \
  rm -rf $1-src && cp -r /tmp/ex-$1/* $1-src && echo "OK $1"
}
fetchsub p256 RustCrypto elliptic-curves p256/v0.13.2 tags p256
fetchsub primeorder RustCrypto elliptic-curves p256/v0.13.2 tags primeorder
fetchsub ecdsa RustCrypto signatures ecdsa/v0.16.9 tags ecdsa
fetchsub rfc6979 RustCrypto signatures ecdsa/v0.16.9 tags rfc6979
fetchsub signature RustCrypto traits elliptic-curve/v0.13.5 tags signature
fetchsubsha elliptic-curve RustCrypto traits caac4e1f elliptic-curve
fetchsub digest RustCrypto traits digest-v0.10.7 tags digest
fetchsub crypto-common RustCrypto traits digest-v0.10.7 tags crypto-common
fetchsub sha2 RustCrypto hashes sha2-v0.10.9 tags sha2
fetchsub hmac RustCrypto MACs hmac-v0.12.1 tags hmac
fetchsub der RustCrypto formats der/v0.7.9 tags der
fetchsub const-oid RustCrypto formats const-oid/v0.9.6 tags const-oid
fetchsub sec1 RustCrypto formats der/v0.7.9 tags sec1
fetchsub base16ct RustCrypto formats der/v0.7.9 tags base16ct
fetchsub block-buffer RustCrypto utils block-buffer-v0.10.4 tags block-buffer
fetchsub inout RustCrypto utils inout-v0.1.4 tags inout
fetchsub zeroize RustCrypto utils zeroize-v1.8.2 tags zeroize
fetchsub cpufeatures RustCrypto utils cpufeatures-v0.2.9 tags cpufeatures
fetch typenum paholg typenum v1.17.0 tags
fetch subtle dalek-cryptography subtle 2.6.1 tags
fetchsub rand_core rust-random rand_core v0.6.4 tags rand_core
fetch ff zkcrypto ff 0.13.0 tags
fetchsha group zkcrypto group fe61459
fetch generic-array fizyk20 generic-array 0.14.4 tags
fetch crypto-bigint RustCrypto crypto-bigint v0.5.5 tags

# 3. cargo config with [patch.crates-io]
python3 - <<'EOF'
import tomllib, glob, os
entries = []
for d in sorted(glob.glob("/home/user/crates/*-src")):
    for sub in ("", "impl"):
        manifest = os.path.join(d, sub, "Cargo.toml")
        if not os.path.isfile(manifest):
            continue
        data = tomllib.load(open(manifest, "rb"))
        name, version = data.get("package", {}).get("name"), data.get("package", {}).get("version")
        if name and version:
            path = os.path.join(d, sub).rstrip("/")
            entries.append(f'{name} = {{ path = "{path}", version = "{version}" }}')
os.makedirs(os.path.expanduser("~/.cargo"), exist_ok=True)
with open(os.path.expanduser("~/.cargo/config.toml"), "w") as f:
    f.write("[patch.crates-io]\n" + "\n".join(entries) + "\n")
print("config entries:", len(entries))
EOF

# 4. Manifest surgery
python3 - <<'EOF'
import re, tomllib

def load(p): return open(p).read()
def save(p, s): open(p, "w").write(s)

def drop_section(text, header_re):
    out, dropping = [], False
    for line in text.split("\n"):
        if re.match(r"\[", line):
            dropping = bool(re.match(header_re, line))
        if not dropping:
            out.append(line)
    return "\n".join(out)

def drop_dep(text, names):
    out, in_deps = [], False
    for line in text.split("\n"):
        if re.match(r"\[", line):
            in_deps = bool(re.match(r"\[(?:target\.[^\]]*\.)?(?:dev-|build-)?dependencies\]", line))
        if in_deps and any(re.match(rf"{re.escape(n)}\s*=", line) for n in names):
            continue
        out.append(line)
    return "\n".join(out)

def clean_features(text, names):
    # Only touch the [features] section values.
    lines = text.split("\n")
    out, in_feats = [], False
    for line in lines:
        if re.match(r"\[", line):
            in_feats = bool(re.match(r"\[features\]", line))
        if in_feats:
            for n in names:
                for q in ("\"", "'"):
                    line = re.sub(rf"\s*{q}(?:dep:)?{re.escape(n)}(?:/[^{q}]*)?{q},?", "", line)
            line = re.sub(r"=\s*\[\s*\]", "= []", line)
        out.append(line)
    return "\n".join(out)

for name, deps in {
    "combine": ["regex", "pin-project-lite"],
    "jni": ["java-locator", "libloading"],
    "log": ["serde", "sval", "value-bag"],
    "memchr": ["log", "core", "compiler_builtins"],
    "libc": ["rustc-std-workspace-core"],
}.items():
    p = f"/home/user/crates/{name}-src/Cargo.toml"
    t = drop_section(load(p), r"\[target\.")
    if name == "combine":
        full = deps + ["tokio", "tokio-io", "tokio-02-dep", "tokio-03-dep", "tokio-util",
                       "futures", "futures-core", "futures-core-03", "futures-io-03",
                       "futures-util", "futures-executor", "futures-03-dep", "async-std",
                       "bytes", "bytes_05", "pin-project", "either", "lazy_static"]
        t = drop_dep(t, full)
        t = clean_features(t, full)
    else:
        t = drop_dep(t, deps)
        t = clean_features(t, deps)
    save(p, t)

for name in ("syn", "walkdir", "same-file", "unicode-ident", "bytes"):
    p = f"/home/user/crates/{name}-src/Cargo.toml"
    save(p, drop_section(load(p), r"\[target\."))

# combine: hand-written clean manifest (regex surgery mangles it)
save("/home/user/crates/combine-src/Cargo.toml", """[package]
name = "combine"
version = "4.6.6"
authors = ["Markus Westerlind <marwes91@gmail.com>"]
description = "Fast parser combinators on arbitrary streams with zero-copy support."
repository = "https://github.com/Marwes/combine"
documentation = "https://docs.rs/combine"
readme = "README.md"
keywords = ["parser", "parsing", "combinators", "ll"]
categories = ["parsing", "no-std"]
license = "MIT"
edition = "2018"

[lib]
name = "combine"
path = "src/lib.rs"

[dependencies]
memchr = { version = "2.2", default-features = false }
bytes = { version = "1", optional = true }

[features]
default = ["std"]
std = ["memchr/std", "bytes", "alloc"]
alloc = []
""")

# thiserror-impl: keep syn as registry version dep so [patch] applies
p = "/home/user/crates/thiserror-src/impl/Cargo.toml"
t = load(p)
t = re.sub(r'(\nsyn\s*=\s*\{[^}]*)"2\.0[^"]*"', r'\g<1>"2.0.87"', t)
save(p, t)

# 5. p256 vendor tree surgery: strip target deps + path refs, clean dangling
# feature refs (target-only deps were dropped), pin special cases.
NEW = ["p256", "primeorder", "ecdsa", "rfc6979", "signature", "elliptic-curve",
       "digest", "crypto-common", "sha2", "hmac", "der", "const-oid", "sec1",
       "base16ct", "block-buffer", "inout", "zeroize", "typenum", "subtle",
       "rand_core", "ff", "group", "generic-array", "crypto-bigint", "cpufeatures"]

def drop_target_sections(text):
    out, dropping = [], False
    for line in text.split("\n"):
        if re.match(r"\[", line):
            dropping = bool(re.match(r"\[target\.", line))
        if not dropping:
            out.append(line)
    return "\n".join(out)

def strip_paths(text):
    text = re.sub(r',?\s*path\s*=\s*"[^"]*"', '', text)
    text = re.sub(r"\{\s*,", "{", text)
    text = re.sub(r",\s*\}", "}", text)
    text = re.sub(r",\s*,", ",", text)
    return text

def fix_features(text, name):
    try:
        d = tomllib.loads(text)
    except Exception:
        return text
    deps = set()
    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps |= set(d.get(sec, {}).keys())
    feats = d.get("features", {})
    valid = deps | set(feats.keys())
    new_feats = {}
    for k, items in feats.items():
        keep = []
        for it in items:
            base = it.split("/")[0]
            base = base[4:] if base.startswith("dep:") else base
            base = base[:-1] if base.endswith("?") else base
            if base in valid:
                keep.append(it)
        new_feats[k] = keep
    if "[features]" not in text:
        return text
    head, _, rest = text.partition("[features]")
    m = re.search(r"\n\[(?!features)", rest)
    tail = rest[m.start():] if m else ""
    lines = ["[features]"]
    for k, items in new_feats.items():
        lines.append(f'{k} = [{", ".join(chr(34) + i + chr(34) for i in items)}]')
    return head + "\n".join(lines) + "\n" + tail

for name in NEW:
    p = f"/home/user/crates/{name}-src/Cargo.toml"
    t = load(p)
    t = drop_target_sections(t)
    t = strip_paths(t)
    t = fix_features(t, name)
    save(p, t)

# generic-array (fizyk20 0.14.4 sources, presented as 0.14.7 with the zeroize
# feature the p256 tree requires) - hand-written manifest + build.rs + impl.
save("/home/user/crates/generic-array-src/Cargo.toml", """[package]
name = "generic-array"
version = "0.14.7"
authors = ["Bartlomiej Kaminski <fizyk20@gmail.com>", "Aaron Trent <novacrazy@gmail.com>"]
description = "Generic types implementing functionality of arrays"
license = "MIT"

[lib]
name = "generic_array"

[features]
more_lengths = []
zeroize = ["dep:zeroize"]

[dependencies]
typenum = "1.12"
serde = { version = "1.0", optional = true, default-features = false }
zeroize = { version = "1", optional = true, default-features = false }
""")
save("/home/user/crates/generic-array-src/build.rs",
     'fn main() {\n    // rustc >= 1.41 (toolchain is far newer).\n    println!("cargo:rustc-cfg=relaxed_coherence");\n}\n')
ga_lib = "/home/user/crates/generic-array-src/src/lib.rs"
t = load(ga_lib)
if "zeroize::Zeroize for GenericArray" not in t:
    t += """
#[cfg(feature = "zeroize")]
impl<T: zeroize::Zeroize, N: ArrayLength<T>> zeroize::Zeroize for GenericArray<T, N> {
    fn zeroize(&mut self) {
        for item in self.as_mut_slice() {
            item.zeroize();
        }
    }
}
"""
    save(ga_lib, t)

# sha2: cpufeatures as an unconditional dep (x86/aarch64 backends reference it)
p = "/home/user/crates/sha2-src/Cargo.toml"
t = load(p)
if "cpufeatures" not in t.split("[features]")[0]:
    t = t.replace('cfg-if = "1.0"', 'cfg-if = "1.0"\ncpufeatures = { version = "0.2", default-features = false }')
    save(p, t)

# Validate every manifest parses
import glob
bad = 0
for p in sorted(glob.glob("/home/user/crates/*-src/**/Cargo.toml", recursive=True)):
    try:
        tomllib.load(open(p, "rb"))
    except Exception as e:
        print("BAD", p, e); bad += 1
print("manifests ok" if not bad else f"{bad} bad")
EOF
echo ENV_BUILD_DONE
