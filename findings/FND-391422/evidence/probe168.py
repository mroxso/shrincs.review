#!/usr/bin/env python3
"""probe168: leaf-version boundary behaviour in the pinned P2MR reference code.

Clean-room, stdlib-only, deterministic. Runs the two pinned copies of
bip-0360/ref-impl/python/p2mr.py (imported as modules, no side effects at
import) and checks their leaf-hash and control-block conventions against the
two verification conventions in the pinned spec texts:

  * BIP 360 verification (bip-0360.mediawiki L230-231): the leaf version used
    for the tapleaf hash is v = c[0] & 0xfe; the low bit of c[0] must be 1.
  * Waystone verification (bip-waystone.md L71-79, footnote L255-258): the
    leaf version is the whole first byte of the control block, v = c[0]; there
    is no parity bit; a leaf version can be odd.

Checks:
  A. boundary leaf versions 0x00, 0xc2, 0xc4, 0xff (plus odd neighbours):
     what byte the pinned tapleaf_hash actually hashes, what control byte the
     pinned compute_control_block emits, and whether the question's unmasked
     formula hash_TapLeaf(bytes([v]) + compact_size(|s|) + s) holds.
  B. exhaustive v in 0..255 for a single-leaf (m = 0) output: does the output
     built by the pinned code verify under each convention?
  C. the same for single-leaf outputs built the Waystone way (spec inline
     code: leaf hash over the whole byte, control block first byte = whole
     leaf version byte, bip-waystone.md L115-118, L162).
  D. two-leaf (m = 1) end-to-end reproduction of the pinned spending vector
     (leafVersion 192 and 250) under both conventions.
  E. the waystone repo's empty-script vector reproduction, and the divergence
     between the two pinned copies on empty scripts.

All expected values are embedded as literals taken from the pinned files; no
filesystem paths are printed. Output is ASCII only.

Reproducing: place the two pinned p2mr.py copies next to this file, named
hashstone__p2mr.py (blob c07132c9a9608a9a26a795ec78769b5224089b9d, the
pinned one, permalink in the record's pins) and waystone__p2mr.py (blob
08a9c031fe204f77bb02094cdfdd9e27e3797f05, the waystone repository's
unpinned informational copy), then run: python3 -I probe168.py
The output must match probe168-output.txt byte for byte.
"""

import hashlib
import importlib.util
import sys

# ---------------------------------------------------------------- utilities

def sha256(b):
    return hashlib.sha256(b).digest()

def tagged_hash(tag, msg):
    t = sha256(tag.encode())
    return sha256(t + t + msg)

def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")

def ser_script(script):
    return compact_size(len(script)) + script

def unmasked_formula(v, script):
    """The question's formula: hash_TapLeaf(bytes([v]) + compact_size(|s|) + s)."""
    return tagged_hash("TapLeaf", bytes([v]) + ser_script(script))

def masked_formula(v, script):
    """What both pinned p2mr.py copies compute: low bit of v cleared."""
    return tagged_hash("TapLeaf", bytes([v & 0xFE]) + ser_script(script))

def tapbranch(left, right):
    return tagged_hash("TapBranch", b"".join(sorted((left, right))))

def verify_bip360(root, script, control_block):
    """bip-0360.mediawiki L226-239, commitment part only (m from control block).

    Returns (commitment_ok, leaf_version_read). The script-execution branch is
    not simulated; only the Merkle commitment is checked.
    """
    c = control_block
    m = (len(c) - 1) // 32
    if len(c) != 1 + 32 * m:
        return False, None
    v = c[0] & 0xFE
    k = tagged_hash("TapLeaf", bytes([v]) + ser_script(script))
    for j in range(m):
        e = c[1 + 32 * j:33 + 32 * j]
        k = tapbranch(k, e) if k < e else tapbranch(e, k)
    return k == root, v

def verify_waystone(root, script, control_block):
    """bip-waystone.md L67-79, commitment part only; v = c[0] whole byte."""
    c = control_block
    m = (len(c) - 1) // 32
    if len(c) != 1 + 32 * m:
        return False, None
    v = c[0]
    k = tagged_hash("TapLeaf", bytes([v]) + ser_script(script))
    for j in range(m):
        e = c[1 + 32 * j:33 + 32 * j]
        k = tapbranch(k, e) if k < e else tapbranch(e, k)
    return k == root, v

def load_pinned(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

# ------------------------------------------------------- pinned vector data
# From bip-0360/ref-impl/common/tests/data/p2mr_spending.json (blob 77330a1c,
# identical in both repos) and p2mr_construction.json (blob f6da2c54), plus
# the waystone repo's added empty-script vector in p2mr_construction.json
# (blob 3861d025, unpinned, informational).

SCRIPT0 = "20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac"  # 0xc0 <pk> OP_CHECKSIG
SCRIPT1 = "06424950333431"  # pushes 'BIP341'
VECT_LEAF0_HASH = "8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7"  # leaf 0 (v=192)
VECT_LEAF1_HASH = "f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a"  # leaf 1 (v=250)
VECT_ROOT = "6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef"
VECT_CB_LEAF1 = "fb8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7"  # v=250 leaf's control block
WS_EMPTY_LEAF_HASH = "83d956a5b36109f8f667aa9b366e8479942e32396455b5f43b6df917768e4d45"  # empty script, v=192
WS_EMPTY_ROOT = "cf770796ccfd52aa4af352bed8740666b0b0dfafd0e06c1897c43a32fe871edb"
WS_EMPTY_CB0 = "c183d956a5b36109f8f667aa9b366e8479942e32396455b5f43b6df917768e4d45"
WS_EMPTY_CB1 = "c18ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7"

checks = 0
failures = []

def check(label, ok, detail=""):
    global checks
    checks += 1
    if not ok:
        failures.append(label)
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}{(' — ' + detail) if detail else ''}")

def hx(b):
    return b.hex()

def main():
    hs = load_pinned("p2mr_hashstone", "hashstone__p2mr.py")
    ws = load_pinned("p2mr_waystone", "waystone__p2mr.py")

    s = bytes.fromhex(SCRIPT1)  # 7-byte script used in the pinned vectors

    print("probe168: leaf-version boundary checks")
    print()

    # ---- A. boundary bytes under the pinned p2mr.py code --------------------
    print("A. boundary leaf versions, pinned p2mr.py (hashstone copy c07132c9)")
    boundary = [0x00, 0xC2, 0xC4, 0xFF, 0xC1, 0xC3, 0xC5, 0xFE, 0xFB]
    for v in boundary:
        h = hs.tapleaf_hash(script=s, tapleaf_ver=v)
        cb_single = hs.compute_control_block(path=0, tree={"leafVersion": v, "script": SCRIPT1})
        unmasked_ok = h == unmasked_formula(v, s)
        masked_ok = h == masked_formula(v, s)
        print(f"  v=0x{v:02x}: pinned hash={hx(h)[:16]}.. control byte=0x{cb_single[0]:02x} "
              f"unmasked formula holds: {'yes' if unmasked_ok else 'no'} "
              f"masked formula holds: {'yes' if masked_ok else 'no'}")
        check(f"A v=0x{v:02x} hashes the masked byte", masked_ok)
        check(f"A v=0x{v:02x} control byte is v|1", cb_single[0] == (v | 1), f"got 0x{cb_single[0]:02x}")
        if v % 2 == 0:
            check(f"A v=0x{v:02x} (even) matches unmasked formula", unmasked_ok)
        else:
            check(f"A v=0x{v:02x} (odd) differs from unmasked formula", not unmasked_ok)
    # default parameter value
    import inspect
    sig = inspect.signature(hs.tapleaf_hash)
    default_ver = sig.parameters["tapleaf_ver"].default
    check("A default tapleaf_ver is 0xc0, not 0xc2", default_ver == 0xC0, f"got 0x{default_ver:02x}")
    # empty-script divergence between the two copies
    try:
        hs.tapleaf_hash(script=b"", tapleaf_ver=0xC0)
        hs_empty_ok = True
    except ValueError:
        hs_empty_ok = False
    ws_empty_h = ws.tapleaf_hash(script=b"", tapleaf_ver=0xC0)
    check("A hashstone copy rejects empty script", not hs_empty_ok)
    check("A waystone copy accepts empty script, hash matches vector",
          hx(ws_empty_h) == WS_EMPTY_LEAF_HASH, hx(ws_empty_h)[:16])
    print()

    # ---- B. exhaustive m=0: p2mr.py-built output under both conventions ----
    print("B. exhaustive single-leaf (m=0) outputs built by the pinned code")
    bip360_pass = 0
    waystone_pass = 0
    for v in range(256):
        tree = {"leafVersion": v, "script": SCRIPT1}
        r = hs.compute_merkle_root(tree)
        cb = hs.compute_control_block(path=0, tree=tree)
        ok360, _ = verify_bip360(r, s, cb)
        okws, _ = verify_waystone(r, s, cb)
        bip360_pass += ok360
        waystone_pass += okws
    check("B BIP 360 convention verifies all 256 versions", bip360_pass == 256, f"{bip360_pass}/256")
    check("B Waystone convention verifies none of the 256 versions", waystone_pass == 0, f"{waystone_pass}/256")
    print()

    # ---- C. exhaustive m=0: Waystone-style output under both conventions ---
    print("C. single-leaf outputs built the Waystone way (whole byte, no parity bit)")
    waystone_native_ws_pass = 0
    waystone_native_360_pass = 0
    parity_violations = 0
    for v in range(256):
        r = tagged_hash("TapLeaf", bytes([v]) + ser_script(s))
        cb = bytes([v])  # p2mr_sign_script: control_block = bytes([leaf_version]) + path
        okws, _ = verify_waystone(r, s, cb)
        ok360, _ = verify_bip360(r, s, cb)
        waystone_native_ws_pass += okws
        waystone_native_360_pass += ok360
        if ok360 and (cb[0] & 1) == 0:
            parity_violations += 1
    check("C Waystone convention verifies all 256", waystone_native_ws_pass == 256,
          f"{waystone_native_ws_pass}/256")
    check("C BIP 360 convention verifies only the 128 even versions",
          waystone_native_360_pass == 128, f"{waystone_native_360_pass}/256")
    check("C even-version passes under BIP 360 all violate 'last bit must be 1'",
          parity_violations == 128, f"{parity_violations}/128")
    print()

    # ---- D. two-leaf reproduction of the pinned spending vector -----------
    print("D. pinned two-leaf spending vector (leafVersion 192 and 250)")
    tree2 = [
        {"id": 0, "script": SCRIPT0, "leafVersion": 192},
        {"id": 1, "script": SCRIPT1, "leafVersion": 250},
    ]
    r2 = hs.compute_merkle_root(tree2)
    cb2 = hs.compute_control_block(path=1, tree=tree2)
    s0 = bytes.fromhex(SCRIPT0)
    s1 = bytes.fromhex(SCRIPT1)
    h0 = hs.tapleaf_hash(script=s0, tapleaf_ver=192)
    h1 = hs.tapleaf_hash(script=s1, tapleaf_ver=250)
    check("D leaf 0 hash reproduces vector", hx(h0) == VECT_LEAF0_HASH, hx(h0)[:16])
    check("D leaf 1 hash reproduces vector", hx(h1) == VECT_LEAF1_HASH, hx(h1)[:16])
    check("D merkle root reproduces vector", hx(r2) == VECT_ROOT, hx(r2)[:16])
    check("D control block reproduces vector", hx(cb2) == VECT_CB_LEAF1, hx(cb2)[:16])
    ok360, v360 = verify_bip360(r2, s1, cb2)
    okws, vws = verify_waystone(r2, s1, cb2)
    check("D BIP 360 verifies the vector spend (v read = 0xfa)", ok360 and v360 == 0xFA,
          f"ok={ok360} v=0x{(v360 or 0):02x}")
    check("D Waystone convention fails the vector spend (reads v = 0xfb)", not okws,
          f"v=0x{(vws or 0):02x}")
    print()

    # ---- E. waystone repo empty-script vector ------------------------------
    print("E. waystone repo empty-script vector (unpinned, informational)")
    tree_e = [
        {"id": 0, "script": SCRIPT0, "leafVersion": 192},
        {"id": 1, "script": "", "leafVersion": 192},
    ]
    root_e = ws.compute_merkle_root(tree_e)
    cb_e0 = ws.compute_control_block(path=0, tree=tree_e)
    cb_e1 = ws.compute_control_block(path=1, tree=tree_e)
    check("E empty-script merkle root reproduces vector", hx(root_e) == WS_EMPTY_ROOT, hx(root_e)[:16])
    check("E control block for leaf 0 reproduces vector", hx(cb_e0) == WS_EMPTY_CB0, hx(cb_e0)[:16])
    check("E control block for leaf 1 reproduces vector", hx(cb_e1) == WS_EMPTY_CB1, hx(cb_e1)[:16])
    try:
        ws.compute_merkle_root(tree_e)
        ws_e_ok = True
    except ValueError:
        ws_e_ok = False
    check("E waystone copy builds the tree without error", ws_e_ok)
    try:
        hs.compute_merkle_root(tree_e)
        hs_e_ok = True
    except ValueError:
        hs_e_ok = False
    check("E hashstone copy rejects the same tree (empty script)", not hs_e_ok)
    print()

    # ---- summary ------------------------------------------------------------
    print(f"summary: {checks} checks, {checks - len(failures)} pass, {len(failures)} fail")
    if failures:
        print("failed checks:")
        for f in failures:
            print(f"  - {f}")
    return 1 if failures else 0

if __name__ == "__main__":
    sys.exit(main())
