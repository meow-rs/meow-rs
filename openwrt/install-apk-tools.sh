#!/usr/bin/env bash
# Install a cryptographically verified static apk-tools v3 binary (for
# `apk mkpkg`, used by build-apk.sh) into <dir>/apk. Linux x86_64 / aarch64.
#
# Alpine's repository directories delete superseded package revisions as soon
# as a rebuild lands, so hardcoding a concrete `apk-tools-static-3.0.X-rY.apk`
# filename 404s whenever the Actions cache misses after an upstream bump.
# Instead, resolve the active v3 package dynamically from `APKINDEX.tar.gz`
# and verify Alpine's full signature chain against the pinned official
# per-architecture release signing keys before extracting `sbin/apk.static`.

set -euo pipefail

ALPINE_BRANCH="${ALPINE_BRANCH:-v3.24}"
ALPINE_MIRRORS="${ALPINE_MIRRORS:-https://dl-cdn.alpinelinux.org/alpine https://mirrors.edge.kernel.org/alpine https://uk.alpinelinux.org/alpine}"

dest="${1:?usage: install-apk-tools.sh <dir>}"

write_pinned_key() {
    local target_arch="$1" out="$2"
    case "$target_arch" in
        x86_64)
            cat >"$out" <<'EOF'
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAutQkua2CAig4VFSJ7v54
ALyu/J1WB3oni7qwCZD3veURw7HxpNAj9hR+S5N/pNeZgubQvJWyaPuQDm7PTs1+
tFGiYNfAsiibX6Rv0wci3M+z2XEVAeR9Vzg6v4qoofDyoTbovn2LztaNEjTkB+oK
tlvpNhg1zhou0jDVYFniEXvzjckxswHVb8cT0OMTKHALyLPrPOJzVtM9C1ew2Nnc
3848xLiApMu3NBk0JqfcS3Bo5Y2b1FRVBvdt+2gFoKZix1MnZdAEZ8xQzL/a0YS5
Hd0wj5+EEKHfOd3A75uPa/WQmA+o0cBFfrzm69QDcSJSwGpzWrD1ScH3AK8nWvoj
v7e9gukK/9yl1b4fQQ00vttwJPSgm9EnfPHLAtgXkRloI27H6/PuLoNvSAMQwuCD
hQRlyGLPBETKkHeodfLoULjhDi1K2gKJTMhtbnUcAA7nEphkMhPWkBpgFdrH+5z4
Lxy+3ek0cqcI7K68EtrffU8jtUj9LFTUC8dERaIBs7NgQ/LfDbDfGh9g6qVj1hZl
k9aaIPTm/xsi8v3u+0qaq7KzIBc9s59JOoA8TlpOaYdVgSQhHHLBaahOuAigH+VI
isbC9vmqsThF2QdDtQt37keuqoda2E6sL7PUvIyVXDRfwX7uMDjlzTxHTymvq2Ck
htBqojBnThmjJQFgZXocHG8CAwEAAQ==
-----END PUBLIC KEY-----
EOF
            ;;
        aarch64)
            cat >"$out" <<'EOF'
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAyduVzi1mWm+lYo2Tqt/0
XkCIWrDNP1QBMVPrE0/ZlU2bCGSoo2Z9FHQKz/mTyMRlhNqTfhJ5qU3U9XlyGOPJ
piM+b91g26pnpXJ2Q2kOypSgOMOPA4cQ42PkHBEqhuzssfj9t7x47ppS94bboh46
xLSDRff/NAbtwTpvhStV3URYkxFG++cKGGa5MPXBrxIp+iZf9GnuxVdST5PGiVGP
ODL/b69sPJQNbJHVquqUTOh5Ry8uuD2WZuXfKf7/C0jC/ie9m2+0CttNu9tMciGM
EyKG1/Xhk5iIWO43m4SrrT2WkFlcZ1z2JSf9Pjm4C2+HovYpihwwdM/OdP8Xmsnr
DzVB4YvQiW+IHBjStHVuyiZWc+JsgEPJzisNY0Wyc/kNyNtqVKpX6dRhMLanLmy+
f53cCSI05KPQAcGj6tdL+D60uKDkt+FsDa0BTAobZ31OsFVid0vCXtsbplNhW1IF
HwsGXBTVcfXg44RLyL8Lk/2dQxDHNHzAUslJXzPxaHBLmt++2COa2EI1iWlvtznk
Ok9WP8SOAIj+xdqoiHcC4j72BOVVgiITIJNHrbppZCq6qPR+fgXmXa+sDcGh30m6
9Wpbr28kLMSHiENCWTdsFij+NQTd5S47H7XTROHnalYDuF1RpS+DpQidT5tUimaT
JZDr++FjKrnnijbyNF8b98UCAwEAAQ==
-----END PUBLIC KEY-----
EOF
            ;;
    esac
}

case "${APK_TOOLS_ARCH:-$(uname -m)}" in
    x86_64)
        arch="x86_64"
        key_name="alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"
        ;;
    aarch64 | arm64)
        arch="aarch64"
        key_name="alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub"
        ;;
    *)
        echo "install-apk-tools.sh: unsupported host arch $(uname -m)" >&2
        exit 1
        ;;
esac

if [ -x "$dest/apk" ] && "$dest/apk" --version 2>/dev/null | grep -Eq '^apk-tools 3\.[0-9]+'; then
    echo "apk-tools already present in ${dest} ($("$dest/apk" --version | head -n1))"
    exit 0
fi

for cmd in curl openssl python3; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "install-apk-tools.sh: required tool '$cmd' not found" >&2
        exit 1
    }
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
key_file="$work/$key_name"
write_pinned_key "$arch" "$key_file"

cat >"$work/verify.py" <<'PY'
import base64
import hashlib
import io
import os
import re
import subprocess
import sys
import tarfile
import zlib


def split_gzip_streams(data: bytes) -> list[bytes]:
    if not data:
        raise ValueError("empty archive")
    streams = []
    offset = 0
    total = len(data)
    while offset < total:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        dec.decompress(data[offset:])
        if not dec.eof:
            raise ValueError(f"truncated gzip stream at offset {offset}")
        consumed = (total - offset) - len(dec.unused_data)
        if consumed <= 0:
            raise ValueError(f"non-advancing gzip stream at offset {offset}")
        streams.append(data[offset : offset + consumed])
        offset += consumed
    return streams


def verify_signature(sig_tar_gz: bytes, payload: bytes, key_file: str, key_name: str, work: str) -> None:
    candidates = [
        (f".SIGN.RSA256.{key_name}", "-sha256"),
        (f".SIGN.RSA.{key_name}", "-sha1"),
    ]
    sig_bytes = None
    digest_flag = None
    with tarfile.open(fileobj=io.BytesIO(sig_tar_gz), mode="r:gz") as tf:
        names = set(tf.getnames())
        for member_name, alg in candidates:
            if member_name in names:
                member = tf.getmember(member_name)
                if not member.isfile() or member.size <= 0 or member.size > 4096:
                    raise ValueError(f"invalid signature entry {member_name}")
                sig_bytes = tf.extractfile(member).read()
                digest_flag = alg
                break
    if sig_bytes is None or digest_flag is None:
        raise ValueError(f"archive not signed by expected key {key_name}")

    sig_path = os.path.join(work, "sig.bin")
    msg_path = os.path.join(work, "msg.bin")
    with open(sig_path, "wb") as f:
        f.write(sig_bytes)
    with open(msg_path, "wb") as f:
        f.write(payload)

    res = subprocess.run(
        ["openssl", "dgst", digest_flag, "-verify", key_file, "-signature", sig_path, msg_path],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise ValueError(f"RSA signature verification failed: {res.stderr.strip() or res.stdout.strip()}")


def cmd_index(index_path: str, key_file: str, key_name: str, work: str) -> None:
    raw = open(index_path, "rb").read()
    streams = split_gzip_streams(raw)
    if len(streams) != 2:
        raise ValueError(f"expected 2 gzip streams in APKINDEX.tar.gz, got {len(streams)}")
    verify_signature(streams[0], streams[1], key_file, key_name, work)

    with tarfile.open(fileobj=io.BytesIO(streams[1]), mode="r:gz") as tf:
        member = tf.getmember("APKINDEX")
        if not member.isfile():
            raise ValueError("APKINDEX member is not a regular file")
        text = tf.extractfile(member).read().decode("utf-8")

    for block in text.split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fields[k] = v
        if fields.get("P") == "apk-tools-static":
            ver = fields.get("V", "")
            csum = fields.get("C", "")
            if not re.fullmatch(r"3\.[0-9]+\.[0-9]+(?:_[a-z0-9]+)?-r[0-9]+", ver):
                raise ValueError(f"unexpected apk-tools-static version '{ver}' (expected 3.x)")
            if not csum.startswith("Q1") or len(csum) < 10:
                raise ValueError(f"unexpected APKINDEX checksum '{csum}'")
            print(f"{ver} {csum}")
            return

    raise ValueError("apk-tools-static not found in verified APKINDEX")


def cmd_pkg(
    pkg_path: str,
    key_file: str,
    key_name: str,
    expected_arch: str,
    expected_ver: str,
    expected_csum: str,
    out_bin: str,
    work: str,
) -> None:
    raw = open(pkg_path, "rb").read()
    streams = split_gzip_streams(raw)
    if len(streams) != 3:
        raise ValueError(f"expected 3 gzip streams in apk package, got {len(streams)}")

    ctrl_csum = "Q1" + base64.b64encode(hashlib.sha1(streams[1]).digest()).decode("ascii")
    if ctrl_csum != expected_csum:
        raise ValueError(f"control stream checksum mismatch: expected {expected_csum}, got {ctrl_csum}")

    verify_signature(streams[0], streams[1], key_file, key_name, work)

    pkginfo = {}
    with tarfile.open(fileobj=io.BytesIO(streams[1]), mode="r:gz") as tf:
        member = tf.getmember(".PKGINFO")
        if not member.isfile():
            raise ValueError(".PKGINFO is not a regular file")
        for line in tf.extractfile(member).read().decode("utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            pkginfo[k.strip()] = v.strip()

    if pkginfo.get("pkgname") != "apk-tools-static":
        raise ValueError(f"unexpected pkgname '{pkginfo.get('pkgname')}'")
    if pkginfo.get("pkgver") != expected_ver:
        raise ValueError(f"unexpected pkgver '{pkginfo.get('pkgver')}' (expected '{expected_ver}')")
    if pkginfo.get("arch") != expected_arch:
        raise ValueError(f"unexpected arch '{pkginfo.get('arch')}' (expected '{expected_arch}')")

    datahash = pkginfo.get("datahash", "")
    if not re.fullmatch(r"[0-9a-f]{64}", datahash):
        raise ValueError(f"invalid or missing datahash '{datahash}'")

    actual_datahash = hashlib.sha256(streams[2]).hexdigest()
    if actual_datahash != datahash:
        raise ValueError(f"data stream sha256 mismatch: expected {datahash}, got {actual_datahash}")

    with tarfile.open(fileobj=io.BytesIO(streams[2]), mode="r:gz") as tf:
        member = tf.getmember("sbin/apk.static")
        if not member.isfile() or member.issym() or member.islnk():
            raise ValueError("sbin/apk.static is not a regular file")
        binary = tf.extractfile(member).read()

    os.makedirs(os.path.dirname(os.path.abspath(out_bin)), exist_ok=True)
    staged = f"{out_bin}.tmp.{os.getpid()}"
    with open(staged, "wb") as f:
        f.write(binary)
    os.chmod(staged, 0o755)
    os.replace(staged, out_bin)


def main() -> None:
    mode = sys.argv[1]
    if mode == "index":
        cmd_index(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    elif mode == "pkg":
        cmd_pkg(
            sys.argv[2],
            sys.argv[3],
            sys.argv[4],
            sys.argv[5],
            sys.argv[6],
            sys.argv[7],
            sys.argv[8],
            sys.argv[9],
        )
    else:
        raise ValueError(f"unknown mode {mode}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"verify.py: {exc}")
PY

mkdir -p "$dest"
installed=0

for mirror in $ALPINE_MIRRORS; do
    repo="${mirror%/}/${ALPINE_BRANCH}/main/${arch}"
    for attempt in 1 2; do
        idx_file="$work/APKINDEX.tar.gz"
        rm -f "$idx_file"
        if ! curl -fsSL --retry 2 --connect-timeout 15 --max-time 120 -o "$idx_file" "${repo}/APKINDEX.tar.gz"; then
            echo "install-apk-tools.sh: failed to fetch ${repo}/APKINDEX.tar.gz (attempt ${attempt}/2)" >&2
            continue
        fi
        if ! meta="$(python3 "$work/verify.py" index "$idx_file" "$key_file" "$key_name" "$work")"; then
            echo "install-apk-tools.sh: APKINDEX verification failed from ${repo} (attempt ${attempt}/2)" >&2
            continue
        fi
        ver="${meta%% *}"
        csum="${meta#* }"
        pkg_file="$work/apk-tools-static-${ver}.apk"
        rm -f "$pkg_file"
        if ! curl -fsSL --retry 2 --connect-timeout 15 --max-time 120 -o "$pkg_file" "${repo}/apk-tools-static-${ver}.apk"; then
            echo "install-apk-tools.sh: failed to fetch ${repo}/apk-tools-static-${ver}.apk (attempt ${attempt}/2)" >&2
            continue
        fi
        if python3 "$work/verify.py" pkg "$pkg_file" "$key_file" "$key_name" "$arch" "$ver" "$csum" "$dest/apk" "$work"; then
            installed=1
            break 2
        fi
        echo "install-apk-tools.sh: package verification failed for ${repo}/apk-tools-static-${ver}.apk (attempt ${attempt}/2)" >&2
    done
done

if [ "$installed" -ne 1 ]; then
    echo "install-apk-tools.sh: could not install verified apk-tools-static for ${arch} across mirrors" >&2
    exit 1
fi

if [ "${APK_TOOLS_SKIP_EXEC_CHECK:-0}" != "1" ]; then
    "$dest/apk" --version
    "$dest/apk" --version | grep -Eq '^apk-tools 3\.[0-9]+'
fi
