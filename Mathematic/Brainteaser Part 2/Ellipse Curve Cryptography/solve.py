from collections import namedtuple
from hashlib import sha1
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from sympy import factorint
from sympy.ntheory.modular import crt

Point = namedtuple("Point", "x y")
p = 173754216895752892448109692432341061254596347285717132408796456167143559
D = 529
G = Point(29394812077144852405795385333766317269085018265469771684226884125940148,
          94108086667844986046802106544375316173742538919949485639896613738390948)

# --- hàm của đề ---
def point_addition(P, Q):
    return Point((P.x*Q.x + D*P.y*Q.y) % p, (P.x*Q.y + P.y*Q.x) % p)

def scalar_multiplication(P, n):
    Q = Point(1, 0)
    while n > 0:
        if n % 2 == 1:
            Q = point_addition(Q, P)
        P = point_addition(P, P)
        n //= 2
    return Q

# --- điền từ output của đề ---
A = Point(x=155781055760279718382374741001148850818103179141959728567110540865590463, y=73794785561346677848810778233901832813072697504335306937799336126503714)  # Alice's public key
B = Point(x=171226959585314864221294077932510094779925634276949970785138593200069419, y=54353971839516652938533335476115503436865545966356461292708042305317630) 
iv = bytes.fromhex('64bc75c8b38017e1397c46f85d4e332b')
ct = bytes.fromhex('13e4d200708b786d8f7c3bd2dc5de0201f0d7879192e6603d7c5d6b963e1df2943e3ff75f7fda9c30a92171bbbc5acbf')

# --- ánh xạ sang F_p*: (x, y) -> x + 23*y  (vì 23^2 = D) ---
phi = lambda P: (P.x + 23 * P.y) % p

def bsgs(g, h, n):
    """Tìm d trong [0, n) với g^d = h (mod p)."""
    m = int(n**0.5) + 1
    table, cur = {}, 1
    for j in range(m):
        table.setdefault(cur, j)
        cur = cur * g % p
    factor = pow(g, -m, p)
    gamma = h
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = gamma * factor % p
    raise ValueError("no solution")

def pohlig_hellman(g, h):
    # bậc thật của g
    N = p - 1
    order = N
    for q in factorint(N):
        while order % q == 0 and pow(g, order // q, p) == 1:
            order //= q
    fac = factorint(order)
    print("order(g) =", fac)
    rs, ms = [], []
    for q, e in fac.items():
        qe = q**e
        gi = pow(g, order // qe, p)
        hi = pow(h, order // qe, p)
        gamma = pow(gi, q**(e - 1), p)      # phần tử bậc q
        x = 0
        for k in range(e):
            hk = pow(pow(gi, -x, p) * hi % p, q**(e - 1 - k), p)
            x += bsgs(gamma, hk, q) * q**k
        rs.append(x); ms.append(qe)
    return int(crt(ms, rs)[0])

g, a = phi(G), phi(A)
n_a = pohlig_hellman(g, a)
assert scalar_multiplication(G, n_a) == A   # kiểm tra

shared = scalar_multiplication(B, n_a).x
key = sha1(str(shared).encode("ascii")).digest()[:16]
print(unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct), 16))