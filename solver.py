import itertools
import math
import re
from collections import Counter

CIPHERTEXT = (
    "XSCPRZLNDQKZUCPQXSDAWQLKBB LRBDMDTKAQYCZAVQOWMZ WUNBQLQMYFVMHWYQLGIHJFYOH OKDCAYSTWCMUJGNMFRSWBDM"
)

ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALPHA_SET = set(ALPHA)

# Clean helpers

def only_alpha_upper(s):
    return "".join(ch for ch in s.upper() if ch in ALPHA_SET or ch == " ")


def strip_nonalpha(s):
    return "".join(ch for ch in s.upper() if ch in ALPHA_SET)


# English scoring using tetragram frequencies (from practical cryptanalysis references)
# Minimal table to guide; fallback to letter-frequency scoring
TETRA_FREQ = {
    # common tetragrams
    "TION": 7.0, "NTHE": 6.8, "THER": 6.6, "THAT": 6.4, "OFTH": 6.2, "ETHE": 6.2,
    "INGT": 6.0, "ATIO": 6.0, "DTHE": 5.8, "THIS": 5.6, "WITH": 5.5, "MENT": 5.4,
}

LETTER_FREQ = {
    'E':12.7,'T':9.1,'A':8.2,'O':7.5,'I':7.0,'N':6.7,'S':6.3,'H':6.1,'R':6.0,'D':4.3,
    'L':4.0,'C':2.8,'U':2.8,'M':2.4,'W':2.4,'F':2.2,'G':2.0,'Y':2.0,'P':1.9,'B':1.5,
    'V':1.0,'K':0.8,'J':0.15,'X':0.15,'Q':0.10,'Z':0.07
}

COMMON_WORDS = [
    "THE","AND","THAT","WITH","THIS","FROM","HAVE","WILL","YOUR","WHAT","WHEN","WHERE","WHICH",
    "NORSE","ODIN","LOKI","RAVEN","THOUGHT","MEMORY","BALDR","RAGNAROK","RUNES","WORLD","TREE","SECRETS","WISDOM"
]


def score_english(s: str) -> float:
    t = strip_nonalpha(s)
    if not t:
        return -1e9
    # tetragram score
    tetra_score = 0.0
    for i in range(len(t) - 3):
        g = t[i:i+4]
        tetra_score += TETRA_FREQ.get(g, 0.0)
    # letter frequency cosine similarity
    cnt = Counter(t)
    total = sum(cnt.values()) or 1
    vec = {ch: cnt.get(ch, 0)/total for ch in ALPHA}
    dot = sum(vec[ch] * LETTER_FREQ[ch] for ch in ALPHA)
    # word hits
    words_score = 0.0
    up = s.upper()
    for w in COMMON_WORDS:
        if w in up:
            words_score += 5.0
    return tetra_score + dot*10 + words_score


# Caesar

def caesar_shift(s, k):
    res = []
    for ch in s:
        u = ch.upper()
        if u in ALPHA_SET:
            idx = (ord(u) - 65 + k) % 26
            res.append(ALPHA[idx])
        else:
            res.append(ch)
    return "".join(res)

# Atbash
ATBASH_MAP = {ALPHA[i]: ALPHA[25-i] for i in range(26)}

def atbash(s):
    res = []
    for ch in s:
        u = ch.upper()
        if u in ALPHA_SET:
            res.append(ATBASH_MAP[u])
        else:
            res.append(ch)
    return "".join(res)

# Reverse

def mirrored(s):
    # Reverse entire string (including spaces) per "Mirror" clue
    return s[::-1]

# Vigenere

def vigenere_decrypt(ct, key):
    key = strip_nonalpha(key)
    if not key:
        return ct
    out = []
    ki = 0
    for ch in ct:
        u = ch.upper()
        if u in ALPHA_SET:
            p = (ord(u)-65 - (ord(key[ki % len(key)])-65)) % 26
            out.append(ALPHA[p])
            ki += 1
        else:
            out.append(ch)
    return ''.join(out)

# Rail fence

def rail_fence_decrypt(ct, rails):
    ct = strip_nonalpha(ct)
    if rails < 2 or not ct:
        return ct
    # Determine zigzag pattern positions
    n = len(ct)
    rail_pattern = list(range(rails)) + list(range(rails-2,0,-1))
    pattern = [rail_pattern[i % len(rail_pattern)] for i in range(n)]
    # Count chars per rail
    rail_counts = [pattern.count(r) for r in range(rails)]
    # Fill rails with slices of ct
    idx = 0
    rails_str = []
    for r in range(rails):
        rails_str.append(list(ct[idx:idx+rail_counts[r]]))
        idx += rail_counts[r]
    # Reconstruct plaintext
    rail_indices = [0]*rails
    out = []
    for r in pattern:
        out.append(rails_str[r][rail_indices[r]])
        rail_indices[r] += 1
    return ''.join(out)

# Playfair (classic, J merged with I)

def playfair_square(key):
    key = strip_nonalpha(key)
    key = key.replace('J','I')
    seen = set()
    sq = []
    for ch in key + ALPHA:
        ch = 'I' if ch == 'J' else ch
        if ch not in seen:
            seen.add(ch)
            sq.append(ch)
    return [sq[i*5:(i+1)*5] for i in range(5)]


def playfair_pos(square):
    pos = {}
    for r in range(5):
        for c in range(5):
            pos[square[r][c]] = (r,c)
    return pos


def playfair_preprocess(ct):
    s = strip_nonalpha(ct).replace('J','I')
    # digraphs with X padding
    dig = []
    i = 0
    while i < len(s):
        a = s[i]
        b = ''
        if i+1 < len(s):
            b = s[i+1]
        if b == '' or a == b:
            dig.append((a,'X'))
            i += 1
        else:
            dig.append((a,b))
            i += 2
    if len(dig) and len(dig[-1])==1:
        dig[-1] = (dig[-1][0],'X')
    return dig


def playfair_decrypt(ct, key):
    sq = playfair_square(key)
    pos = playfair_pos(sq)
    dig = playfair_preprocess(ct)
    out = []
    for a,b in dig:
        ra, ca = pos[a]
        rb, cb = pos[b]
        if ra == rb:
            # same row -> shift left
            out.append(sq[ra][(ca-1)%5])
            out.append(sq[rb][(cb-1)%5])
        elif ca == cb:
            # same col -> shift up
            out.append(sq[(ra-1)%5][ca])
            out.append(sq[(rb-1)%5][cb])
        else:
            out.append(sq[ra][cb])
            out.append(sq[rb][ca])
    return ''.join(out)

NORSE_KEYS = [
    "ODIN","LOKI","HUGINN","MUNINN","BALDR","BALDER","RAGNAROK","THOR","FREYA","SURTR","TYR","MIMIR","YGGDRASIL"
]

TRANSFORMS = {
    "caesar": lambda s,k: caesar_shift(s,k),
    "atbash": lambda s,_: atbash(s),
    "mirror": lambda s,_: mirrored(s),
    "vigenere": lambda s,k: vigenere_decrypt(s,k),
    "rail": lambda s,k: rail_fence_decrypt(s,k),
    "playfair": lambda s,k: playfair_decrypt(s,k),
}

# Four-square cipher (two keyed squares)
def build_square(key: str, reversed_alpha: bool=False):
    key = strip_nonalpha(key).replace('J','I')
    seen = set()
    letters = []
    for ch in key + ALPHA:
        ch = 'I' if ch == 'J' else ch
        if ch not in seen:
            seen.add(ch)
            letters.append(ch)
    rem = [ch for ch in ALPHA if ch not in seen]
    if reversed_alpha:
        rem = list(reversed(rem))
    full = letters + rem
    return [full[i*5:(i+1)*5] for i in range(5)]

def pos_map(square):
    mp = {}
    for r in range(5):
        for c in range(5):
            mp[square[r][c]] = (r,c)
    return mp

def digraphs(s):
    s = strip_nonalpha(s).replace('J','I')
    if len(s) % 2 == 1:
        s += 'X'
    return [ (s[i], s[i+1]) for i in range(0,len(s),2) ]

def foursquare_encrypt(pt, key_tr, key_bl, reflect_std=False):
    # TL and BR standard squares (optionally reversed for reflection)
    TL = build_square("", reversed_alpha=reflect_std)
    BR = build_square("", reversed_alpha=reflect_std)
    TR = build_square(key_tr)
    BL = build_square(key_bl)
    TL_pos = pos_map(TL)
    BR_pos = pos_map(BR)
    out = []
    for a,b in digraphs(pt):
        ra, ca = TL_pos[a]
        rb, cb = BR_pos[b]
        # ciphertext letters from TR and BL at rectangle corners
        out.append(TR[ra][cb])
        out.append(BL[rb][ca])
    return ''.join(out)

def foursquare_decrypt(ct, key_tr, key_bl, reflect_std=False):
    # Decrypt: letters in TR and BL map back via TL and BR
    TL = build_square("", reversed_alpha=reflect_std)
    BR = build_square("", reversed_alpha=reflect_std)
    TR = build_square(key_tr)
    BL = build_square(key_bl)
    TR_pos = pos_map(TR)
    BL_pos = pos_map(BL)
    out = []
    for a,b in digraphs(ct):
        ra, ca = TR_pos[a]
        rb, cb = BL_pos[b]
        out.append(TL[ra][cb])
        out.append(BR[rb][ca])
    return ''.join(out)

# Guided by clue order: Shift, Pair, Cross, Reflect, Mirror
PIPELINES = [
    # Encryption order (if clue describes encrypt steps): Shift -> Pair -> Cross -> Reflect -> Mirror
    ["caesar","playfair","rail","atbash","mirror"],
    # Decryption order (inverse): Mirror -> Reflect -> Cross -> Pair -> Shift
    ["mirror","atbash","rail","playfair","caesar"],
]


def try_all():
    results = []
    base = only_alpha_upper(CIPHERTEXT)
    # Try single transforms too
    single_ops = [
        ("caesar", list(range(26))),
        ("vigenere", NORSE_KEYS),
        ("playfair", NORSE_KEYS),
        ("rail", [2,3,4,5,6]),
        ("atbash", [None]),
        ("mirror", [None]),
    ]
    for name, keys in single_ops:
        for k in keys:
            out = TRANSFORMS[name](base, k)
            sc = score_english(out)
            results.append((sc, f"{name}:{k}", out))

    # Pipelines
    for pipe in PIPELINES:
        # Parameter grids per step
        param_space = []
        for step in pipe:
            if step == "caesar":
                # Try both directions by scanning all 26
                param_space.append(list(range(26)))
            elif step == "rail":
                # Two ravens -> rails = 2
                param_space.append([2])
            elif step == "playfair":
                # Prioritize keys strongly hinted by poem
                param_space.append(["LOKI","ODIN","THOR","BALDR","HUGINN","MUNINN"]) 
            else:
                param_space.append([None])
        for params in itertools.product(*param_space):
            s = base
            steps_desc = []
            ok = True
            for step, p in zip(pipe, params):
                try:
                    s = TRANSFORMS[step](s, p)
                    steps_desc.append(f"{step}:{p}")
                except Exception:
                    ok = False
                    break
            if not ok:
                continue
            sc = score_english(s)
            results.append((sc, " > ".join(steps_desc), s))

    # Try Four-Square families, both decrypt and encrypt interpretations, with hinted key pairs
    base_ct = only_alpha_upper(CIPHERTEXT)
    key_pairs = [("HUGINN","MUNINN"),("ODIN","LOKI"),("LOKI","ODIN"),("THOR","LOKI"),("ODIN","BALDR")]
    for reflect in [False, True]:
        for k1,k2 in key_pairs:
            # Direct decrypt
            out = foursquare_decrypt(base_ct, k1, k2, reflect_std=reflect)
            sc = score_english(out)
            results.append((sc, f"foursquare_decrypt TR={k1} BL={k2} reflect={reflect}", out))
            # Mirror/atbash variants per clues
            out2 = atbash(out)
            results.append((score_english(out2), f"foursquare_decrypt+atbash TR={k1} BL={k2} reflect={reflect}", out2))
            out3 = out[::-1]
            results.append((score_english(out3), f"foursquare_decrypt+mirror TR={k1} BL={k2} reflect={reflect}", out3))
            # Caesar scan over the decrypt
            for k in range(26):
                c1 = caesar_shift(out, k)
                results.append((score_english(c1), f"foursquare_decrypt + caesar:{k} TR={k1} BL={k2} refl={reflect}", c1))
                # Followed by atbash and mirror as per clues
                c1a = atbash(c1)
                results.append((score_english(c1a), f"foursquare_decrypt + caesar:{k} + atbash TR={k1} BL={k2} refl={reflect}", c1a))
                c1m = c1[::-1]
                results.append((score_english(c1m), f"foursquare_decrypt + caesar:{k} + mirror TR={k1} BL={k2} refl={reflect}", c1m))
            # Encrypt-interpretation (if our ct is actually result of foursquare encrypt of some pt)
            outE = foursquare_encrypt(base_ct, k1, k2, reflect_std=reflect)
            results.append((score_english(outE), f"foursquare_encrypt TR={k1} BL={k2} reflect={reflect}", outE))
            for k in range(26):
                c2 = caesar_shift(outE, k)
                results.append((score_english(c2), f"foursquare_encrypt + caesar:{k} TR={k1} BL={k2} refl={reflect}", c2))
    # Custom pipeline from clues in strict inverse order on the strongest key pair (ODIN,BALDR)
    base_ct = only_alpha_upper(CIPHERTEXT)
    s = base_ct[::-1]  # mirror
    s = atbash(s)      # reflect
    s = rail_fence_decrypt(s, 2)  # cross
    s = foursquare_decrypt(s, "ODIN", "BALDR", reflect_std=False)  # pair
    for k in range(26):
        c = caesar_shift(s, k)  # shift
        results.append((score_english(c), f"custom inverse: mirror>atbash>rail2>4sq(ODIN,BALDR)>caesar:{k}", c))

    # Columnar transposition decrypt attempts on best 4sq+caesar(16) string
    def columnar_decrypt(ct: str, key: str) -> str:
        ct = strip_nonalpha(ct)
        n = len(ct)
        k = len(key)
        # order columns by key sorted (stable with indices)
        order = sorted(range(k), key=lambda i: (key[i], i))
        # compute number of rows and column lengths
        rows = math.ceil(n / k)
        short_cols = (k * rows) - n
        col_lens = [rows] * k
        # Right-most columns in sorted order get one fewer when incomplete
        for idx in reversed(order[-short_cols:] if short_cols > 0 else []):
            col_lens[idx] -= 1
        # Fill columns by sorted order
        cols = [''] * k
        p = 0
        for idx in order:
            L = col_lens[idx]
            cols[idx] = ct[p:p+L]
            p += L
        # Read off row-wise
        out = []
        for r in range(rows):
            for cidx in range(k):
                if r < len(cols[cidx]):
                    out.append(cols[cidx][r])
        return ''.join(out)

    base4 = foursquare_decrypt(only_alpha_upper(CIPHERTEXT), "ODIN","BALDR", reflect_std=False)
    base4c16 = caesar_shift(base4, 16)
    for key in ["GLEIPNIR","RAGNAROK","YGGDRASIL","LOKI","ODIN","BALDR"]:
        t = columnar_decrypt(base4c16, key)
        results.append((score_english(t), f"4sq(ODIN,BALDR)+caesar16 + columnar_decrypt key={key}", t))
    results.sort(key=lambda x: x[0], reverse=True)
    return results[:50]


if __name__ == "__main__":
    top = try_all()
    for sc, desc, out in top:
        print(f"SCORE: {sc:.2f}  STEPS: {desc}\n{out}\n")
