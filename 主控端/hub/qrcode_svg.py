"""Pure-stdlib ISO/IEC 18004 QR Code SVG generator (Byte mode, Level M, Versions 1-10)."""

from typing import Dict, List, Tuple


# GF(256) with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_gen_poly(ec_len: int) -> List[int]:
    poly = [1]
    for i in range(ec_len):
        nxt = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, factor)
        poly = nxt
    return poly


def _rs_encode(data: List[int], ec_len: int) -> List[int]:
    gen = _rs_gen_poly(ec_len)
    buf = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = buf[i]
        if coef != 0:
            for j in range(1, len(gen)):
                buf[i + j] ^= _gf_mul(gen[j], coef)
    return buf[len(data):]


# (ec_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw, align_coords)
_VERSION_SPECS: Dict[int, Tuple[int, int, int, int, int, Tuple[int, ...]]] = {
    1: (10, 1, 16, 0, 0, ()),
    2: (16, 1, 28, 0, 0, (6, 18)),
    3: (26, 1, 44, 0, 0, (6, 22)),
    4: (18, 2, 32, 0, 0, (6, 26)),
    5: (24, 2, 43, 0, 0, (6, 30)),
    6: (16, 4, 27, 0, 0, (6, 34)),
    7: (18, 4, 31, 0, 0, (6, 22, 38)),
    8: (22, 2, 38, 2, 39, (6, 24, 42)),
    9: (22, 3, 36, 2, 37, (6, 26, 46)),
    10: (26, 4, 43, 1, 44, (6, 28, 50)),
}


def _select_version(payload_len: int) -> int:
    for ver in range(1, 11):
        _ec, g1_b, g1_d, g2_b, g2_d, _al = _VERSION_SPECS[ver]
        total_data_cw = g1_b * g1_d + g2_b * g2_d
        cc_bits = 8 if ver <= 9 else 16
        cap_bytes = (total_data_cw * 8 - 4 - cc_bits) // 8
        if payload_len <= cap_bytes:
            return ver
    raise ValueError(f"QR payload too long ({payload_len} bytes; max 213)")


def _encode_codewords(payload: bytes, ver: int) -> List[int]:
    ec_len, g1_b, g1_d, g2_b, g2_d, _al = _VERSION_SPECS[ver]
    total_data_cw = g1_b * g1_d + g2_b * g2_d
    cc_bits = 8 if ver <= 9 else 16

    bits: List[int] = []

    def push_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    # Byte mode = 0100
    push_bits(0b0100, 4)
    push_bits(len(payload), cc_bits)
    for b in payload:
        push_bits(b, 8)

    # Terminator up to 4 zero bits
    max_bits = total_data_cw * 8
    term_len = min(4, max_bits - len(bits))
    bits.extend([0] * term_len)
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw: List[int] = []
    for i in range(0, len(bits), 8):
        byte_val = 0
        for j in range(8):
            byte_val = (byte_val << 1) | bits[i + j]
        data_cw.append(byte_val)

    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(data_cw) < total_data_cw:
        data_cw.append(pad_bytes[pad_idx % 2])
        pad_idx += 1

    # Split into blocks and compute RS EC
    blocks: List[List[int]] = []
    ec_blocks: List[List[int]] = []
    pos = 0
    for _ in range(g1_b):
        blk = data_cw[pos:pos + g1_d]
        pos += g1_d
        blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))
    for _ in range(g2_b):
        blk = data_cw[pos:pos + g2_d]
        pos += g2_d
        blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))

    # Interleave data codewords, then EC codewords
    interleaved: List[int] = []
    max_d = max(len(b) for b in blocks)
    for i in range(max_d):
        for b in blocks:
            if i < len(b):
                interleaved.append(b[i])
    for i in range(ec_len):
        for eb in ec_blocks:
            interleaved.append(eb[i])
    return interleaved


def _format_bits_level_m(mask_id: int) -> int:
    # Level M = 00
    data = (0b00 << 3) | (mask_id & 0b111)
    rem = data << 10
    gen = 0b10100110111
    for i in range(14, 9, -1):
        if (rem >> i) & 1:
            rem ^= gen << (i - 10)
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(ver: int) -> int:
    rem = ver << 12
    gen = 0b1111100100101
    for i in range(17, 11, -1):
        if (rem >> i) & 1:
            rem ^= gen << (i - 12)
    return (ver << 12) | rem


def _build_base_matrix(ver: int) -> Tuple[List[List[int]], List[List[bool]]]:
    size = ver * 4 + 17
    mat = [[0] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_fn(r: int, c: int, val: int) -> None:
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = val
            func[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    set_fn(r, c, 0)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    set_fn(r, c, 1)
                else:
                    set_fn(r, c, 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        bit = 1 if i % 2 == 0 else 0
        set_fn(6, i, bit)
        set_fn(i, 6, bit)

    # Alignment patterns (skip only if overlapping the 3 finder patterns, not timing lines)
    coords = _VERSION_SPECS[ver][5]
    for r0 in coords:
        for c0 in coords:
            if (r0 <= 8 and c0 <= 8) or (r0 <= 8 and c0 >= size - 9) or (r0 >= size - 9 and c0 <= 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)) else 0
                    set_fn(r0 + dr, c0 + dc, val)

    # Dark module
    set_fn(size - 8, 8, 1)

    # Reserve format info areas (bottom-left is 7 modules; size-8 is dark module)
    for i in range(9):
        if i != 6:
            set_fn(8, i, 0)
            set_fn(i, 8, 0)
    for i in range(8):
        set_fn(8, size - 1 - i, 0)
    for i in range(7):
        set_fn(size - 1 - i, 8, 0)

    # Version info for V7+
    if ver >= 7:
        vbits = _version_bits(ver)
        for i in range(18):
            bit = (vbits >> i) & 1
            r = i // 3
            c = size - 11 + (i % 3)
            set_fn(r, c, bit)
            set_fn(c, r, bit)

    return mat, func


def _place_data(mat: List[List[int]], func: List[List[bool]], codewords: List[int]) -> None:
    size = len(mat)
    bits: List[int] = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            bits.append((cw >> shift) & 1)

    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not func[r][c]:
                    if bit_idx < len(bits):
                        mat[r][c] = bits[bit_idx]
                        bit_idx += 1
                    else:
                        mat[r][c] = 0
        upward = not upward
        col -= 2


def _mask_cond(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _apply_format_bits(mat: List[List[int]], mask_id: int) -> None:
    size = len(mat)
    fmt = _format_bits_level_m(mask_id)
    for i in range(15):
        bit = (fmt >> i) & 1
        # Copy 1 around top-left finder (bit 14 = MSB at (8,0), bit 0 = LSB at (0,8))
        if i <= 5:
            mat[i][8] = bit
        elif i == 6:
            mat[7][8] = bit
        elif i == 7:
            mat[8][8] = bit
        elif i == 8:
            mat[8][7] = bit
        else:
            mat[8][14 - i] = bit

        # Copy 2 around bottom-left (bits 14..8) and top-right (bits 7..0)
        if i <= 7:
            mat[8][size - 1 - i] = bit
        else:
            mat[size - 1 - (14 - i)][8] = bit


def _penalty(mat: List[List[int]]) -> int:
    size = len(mat)
    score = 0

    # Rule 1: 5+ consecutive same color in row/col
    for r in range(size):
        run_c = mat[r][0]
        run_len = 1
        for c in range(1, size):
            if mat[r][c] == run_c:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_c = mat[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)

    for c in range(size):
        run_c = mat[0][c]
        run_len = 1
        for r in range(1, size):
            if mat[r][c] == run_c:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_c = mat[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)

    # Rule 2: 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            v = mat[r][c]
            if mat[r][c + 1] == v and mat[r + 1][c] == v and mat[r + 1][c + 1] == v:
                score += 3

    # Rule 4: dark ratio
    dark = sum(sum(row) for row in mat)
    pct = (dark * 100) // (size * size)
    prev5 = abs(pct - (pct % 5) - 50) // 5
    next5 = abs(pct + (5 - pct % 5) - 50) // 5
    score += min(prev5, next5) * 10
    return score


def make_qr_matrix(text: str) -> List[List[bool]]:
    """Generate a QR code boolean matrix (True = dark module) for the given text."""
    payload = text.encode("utf-8")
    ver = _select_version(len(payload))
    codewords = _encode_codewords(payload, ver)
    base_mat, func = _build_base_matrix(ver)
    _place_data(base_mat, func, codewords)

    size = len(base_mat)
    best_mat = base_mat
    best_score = 10**9

    for mask_id in range(8):
        cand = [row[:] for row in base_mat]
        for r in range(size):
            for c in range(size):
                if not func[r][c] and _mask_cond(mask_id, r, c):
                    cand[r][c] ^= 1
        _apply_format_bits(cand, mask_id)
        sc = _penalty(cand)
        if sc < best_score:
            best_score = sc
            best_mat = cand

    return [[bool(cell) for cell in row] for row in best_mat]


def make_qr_svg(text: str, module_px: int = 5, quiet: int = 4) -> str:
    """Render a crisp white-backed SVG QR code string with a 4-module quiet zone."""
    matrix = make_qr_matrix(text)
    size = len(matrix)
    total = (size + quiet * 2) * module_px
    paths: List[str] = []
    for r, row in enumerate(matrix):
        y = (r + quiet) * module_px
        for c, dark in enumerate(row):
            if dark:
                x = (c + quiet) * module_px
                paths.append(f"M{x},{y}h{module_px}v{module_px}h-{module_px}z")
    d_attr = "".join(paths)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'width="{total}" height="{total}" shape-rendering="crispEdges">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<path d="{d_attr}" fill="#000000"/>'
        f"</svg>"
    )
