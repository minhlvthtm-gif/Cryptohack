import requests
import sympy as sp

base = "https://aes.cryptohack.org/parroted_nonce"
target = b'give me the flag'
P = 2 ** 130 - 5
MOD = 2 ** 128
aad = b"CryptoHack"
mask = 0x0ffffffc0ffffffc0ffffffc0fffffff

def decrypt(nonce, ciphertext,tag):
    recv = requests.get(f'{base}/decrypt/{nonce.hex()}/{ciphertext.hex()}/{tag.hex()}/{aad.hex()}/')
    return recv.json()

def encrypt(plt):
    recv = requests.get(f'{base}/encrypt/{plt.hex()}/')
    return recv.json()

def pad(plt, ln = 16):
    return b"\x00" * ((-len(plt)) % ln)

def get_acc(c, r):
    mac_data = (aad + pad(aad) + c + pad(c) + len(aad).to_bytes(8, "little") + len(c).to_bytes(8, "little"))
    acc = 0
    for i in range(0, len(mac_data), 16):
        block = mac_data[i:i+16]
        n = int.from_bytes(block, "little")
        n += 1 << 128

        acc = ((acc + n) * r) % P
    return acc

def recover_r(s1,s2):
    c1 = int.from_bytes(s1["ct"],"little")
    c2 = int.from_bytes(s2["ct"],"little")

    t1 = int.from_bytes(s1["tag"],"little")
    t2 = int.from_bytes(s2["tag"],"little")

    dc = (c1 - c2) % P
    if dc == 0:
        raise ValueError("Cf must be diff")
    inv_dc = pow(dc,-1,P)

    for q in range(-4,5):
        rhs = (t1 - t2 + q * MOD) % P
        r_sqr = (rhs * inv_dc) % P
        roots = sp.sqrt_mod(r_sqr, P, all_roots=True)

        for r in roots:
            if r < MOD and (r & mask) == r:
                return int(r)

    raise ValueError("Could not recover r")

def recover_s(sample, r):
    tag = int.from_bytes(sample["tag"], "little")
    acc = get_acc(sample["ct"], r)
    return (tag - acc) % MOD


samples = [b"A" * 16,
           b"B" * 16,
           b"C" * 16,
           b"D" * 16]

samples_recv = []
for sam in samples:
    data = encrypt(sam)
    samples_recv.append({
        "plt": sam,
        "ct" : bytes.fromhex(data["ciphertext"]),
        "tag": bytes.fromhex(data["tag"]),
        "nonce": data["nonce"]
    })

target_cf = bytes.fromhex(encrypt(target)["ciphertext"])
nonce = bytes.fromhex(samples_recv[0]["nonce"])

r = recover_r(samples_recv[0], samples_recv[1])
s = recover_s(samples_recv[0], r)
acc = get_acc(target_cf, r)
forged_tag = ((acc + s) % MOD).to_bytes(16, "little")

res = decrypt(nonce, target_cf, forged_tag)
print(bytes.fromhex(res["plaintext"]))