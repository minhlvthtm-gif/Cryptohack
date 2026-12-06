import requests,os
from Crypto.Cipher import AES
from Crypto.Util.number import bytes_to_long, long_to_bytes
base = "https://aes.cryptohack.org/unseen_newt/"

def upload(key, nonce, cf, tag):
    recv = requests.get(f"{base}/upload/{key}/{nonce}/{cf}/{tag}/")
    return recv.json()

def download(key, nonce, cf, tag, receipt):
    recv = requests.get(f"{base}/download/{key}/{nonce}/{cf}/{tag}/{receipt}/")
    return recv.json()

m = (1 << 128) | (1 << 7) | (1 << 2) | (1 << 1) | 1

def gf_mul(a,b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if a & (1 <<128):
            a ^= m
    return result

def gf_pow(a,e):
    result = 1
    while e:
        if e & 1:
            result = gf_mul(result, a)
        a = gf_mul(a,a)
        e >>= 1
    return result

def gf_inv(a):
    if a == 0:
        raise ZeroDivisionError
    return gf_pow(a, (1 <<128) - 2)

def gf_div(a,b):
    return gf_mul(a, gf_inv(b))

def rev128(x):
    result = 0
    for i in range(128):
        result = (result << 1) | ((x >> i) & 1)
    return result

def pad(plt, ln = 16):
    return b"\x00" * ((-len(plt)) % ln)

def to_field(block):
    return rev128(bytes_to_long(block))

def from_field(x):
    return long_to_bytes(rev128(x), 16)

def xor(a,b):
    return bytes(b1 ^ b2 for b1,b2 in zip(a,b))

def ghash(aad, c, H):
    data = (aad + pad(aad) + c + pad(c) + (len(aad)*8).to_bytes(8, "big") + (len(c)*8).to_bytes(8, "big"))
    h = to_field(H)
    y = 0

    for i in range(0, len(data), 16):
        block = to_field(data[i:i+16])
        y = gf_mul(y ^ block, h)
    return from_field(y)

def get_aes_data(key, nonce):
    aes = AES.new(key, AES.MODE_ECB)
    H = aes.encrypt(b"\x00"*16)
    J0 = nonce + b"\x00\x00\x00\x01"

    mask = aes.encrypt(J0)

    str1 = aes.encrypt(nonce + (2).to_bytes(4,"big"))
    str2 = aes.encrypt(nonce + (3).to_bytes(4,"big"))

    return H, mask, str1,str2

def find_c2(key1, key2, nonce, aad, c1):
    H1, M1, _, _ = get_aes_data(key1, nonce)
    H2, M2, _, _ = get_aes_data(key2, nonce)

    zero = b"\x00"*16

    B1 = ghash(aad, c1 + zero, H1)
    B2 = ghash(aad, c1 + zero, H2)

    h1 = to_field(H1)
    h2 = to_field(H2)

    m_diff = to_field(xor(M1,M2))
    b_diff = to_field(xor(B1, B2))

    coeff = (gf_mul(h1,h1) ^ gf_mul(h2,h2))

    if coeff == 0:
        raise ValueError

    c2_field = gf_div(m_diff ^ b_diff, coeff)
    return from_field(c2_field)

def make_candidate():
    aad = b"CryptoHack"
    target = b"give me the flag"

    nonce = os.urandom(12)
    while True:
        key1 = os.urandom(16)
        key2 = os.urandom(16)

        if key1 == key2:
            continue
        H1,M1,ks11,ks12 = get_aes_data(key1, nonce)
        H2,M2,ks21,ks22 = get_aes_data(key2,nonce)

        c1 = xor(target, ks21)

        try:
            c2 = find_c2(key1, key2, nonce, aad, c1)
        except ValueError:
            continue

        c = c1 + c2

        p1 = xor(c1, ks11) + xor(c2, ks12)
        p2 = xor(c1, ks21) + xor(c2, ks22)

        if b"flag" in p1:
            continue

        tag1 = xor(M1, ghash(aad, c,H1))
        tag2 = xor(M2, ghash(aad,c,H2))

        assert tag1 == tag2
        assert p2.startswith(target)

        return {"key1": key1.hex(), "key2":key2.hex(), "nonce":nonce.hex(), "ciphertext":c.hex(), "tag":tag2.hex(),"upload":p1,"download":p2}


cand = make_candidate()
recv_upload = upload(cand["key1"], cand["nonce"],cand["ciphertext"], cand["tag"])
receipt = recv_upload["receipt"]

recv_download = download(cand["key2"], cand["nonce"], cand["ciphertext"], cand["tag"], receipt)
print(bytes.fromhex(recv_download["plaintext"]))
