import random

m = (1 << 128) | (1 << 7) | (1 << 2) | (1 << 1) | 1  # x^128+x^7+x^2+x+1

def gf_pow(a, k, mod=m):
    result = 1
    base = a
    while k:
        if k & 1:
            result = gmul(result, base, mod)
        base = gmul(base, base, mod)
        k >>= 1
    return result

def gmul_gcm(a, b, m=m):
    return reflect128(gmul(reflect128(a), reflect128(b), m))

def deg(a):
    return -1 if a == 0 else a.bit_length() - 1


def poly_mul_gf2(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a <<= 1
        b >>= 1
    return p


def poly_mod_gf2(a, mod):
    dmod = deg(mod)
    da = deg(a)
    while da >= dmod:
        a ^= mod << (da - dmod)
        da = deg(a)
    return a


def gf_inv(a, mod=m):
    r0, r1 = mod, a
    u0, u1 = 0, 1
    while r1 != 0:
        dr1 = deg(r1)
        q = 0
        r = r0
        while deg(r) >= dr1 and r:
            shift = deg(r) - dr1
            q ^= (1 << shift)
            r ^= (r1 << shift)
        r0, r1 = r1, r
        u0, u1 = u1, poly_mod_gf2(u0 ^ poly_mul_gf2(q, u1), mod)
    return u0


def gmul(a, b, mod=m):
    p = 0
    while a:
        if a & 1:
            p ^= b
        a >>= 1
        b <<= 1
        if deg(b) == deg(mod):
            b ^= mod
    return p


def reflect128(x):
    r = 0
    for _ in range(128):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


# ---------- Polynomial with coeff in GF(2^128), perform list[i] = x^i's coeff ----------

def fp_trim(a):
    a = a[:]
    while len(a) > 1 and a[-1] == 0:
        a.pop()
    return a


def fp_add(a, b):
    n = max(len(a), len(b))
    a = a + [0] * (n - len(a))
    b = b + [0] * (n - len(b))
    return fp_trim([x ^ y for x, y in zip(a, b)])


def fp_mul(a, b):
    res = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            if bj == 0:
                continue
            res[i + j] ^= gmul(ai, bj)
    return fp_trim(res)


def fp_divmod(a, b):
    a = fp_trim(a)
    b = fp_trim(b)
    db = len(b) - 1
    inv_lead = gf_inv(b[-1])
    q = [0] * max(len(a) - db, 1)
    while len(a) - 1 >= db and any(a):
        da = len(a) - 1
        shift = da - db
        coef = gmul(a[-1], inv_lead)
        if shift < len(q):
            q[shift] = coef
        for i, bi in enumerate(b):
            a[i + shift] ^= gmul(coef, bi)
        a = fp_trim(a)
        if a == [0]:
            break
    return fp_trim(q), a


def fp_mod(a, b):
    return fp_divmod(a, b)[1]


def fp_gcd(a, b):
    a, b = fp_trim(a), fp_trim(b)
    while b != [0]:
        _, r = fp_divmod(a, b)
        a, b = b, fp_trim(r)
    inv_lead = gf_inv(a[-1])
    return fp_trim([gmul(c, inv_lead) for c in a])


def fp_random(deg_max):
    return fp_trim([random.getrandbits(128) for _ in range(deg_max + 1)])


# ---------- Find solutions in GF(2^128) ----------

def frobenius_x_mod_f(f):
    cur = [0, 1]  # da thuc "x"
    for _ in range(128):
        cur = fp_mod(fp_mul(cur, cur), f)
    return cur


def linear_factors(f):
    frob = frobenius_x_mod_f(f)
    diff = fp_add(frob, [0, 1])  # x^q - x = x^q + x (dac so 2)
    return fp_gcd(f, diff)


def trace_split(g):
    g = fp_trim(g)
    if len(g) == 1:
        return []
    if len(g) == 2:
        # g0 + g1*x = 0  =>  x = g0 * inv(g1)
        return [gmul(g[0], gf_inv(g[1]))]

    while True:
        r = fp_random(len(g) - 2)
        if r == [0]:
            continue
        T = [0]
        cur = r
        for _ in range(128):
            T = fp_add(T, cur)
            cur = fp_mod(fp_mul(cur, cur), g)
        h = fp_gcd(g, T)
        if h != [1] and len(fp_trim(h)) < len(g):
            break

    g_div_h = fp_divmod(g, h)[0]
    return trace_split(h) + trace_split(fp_trim(g_div_h))


def find_roots(f):
    lin = linear_factors(f)
    return trace_split(lin)


if __name__ == "__main__":
    random.seed(1)
    roots_true = [random.getrandbits(128) | 1 for _ in range(3)]

    f = [1]
    for r in roots_true:
        f = fp_mul(f, [r, 1])  

    found = find_roots(f)

    print("Real:", sorted(roots_true))
    print("Found:", sorted(found))
    print("Match:", sorted(roots_true) == sorted(found))
