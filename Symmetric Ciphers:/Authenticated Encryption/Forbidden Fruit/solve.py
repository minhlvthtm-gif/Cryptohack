from Crypto.Util.number import bytes_to_long
from Crypto.Cipher import AES
import requests
import json
from tools import reflect128, gmul, gf_inv, m, gf_pow,gmul_gcm

host = "https://aes.cryptohack.org/forbidden_fruit"
session = requests.Session()

def ghash(aad, ct, h_raw):
    """h_raw: dang byte thuc (bytes_to_long(E_K(0))), giong h trong ham GCM() goc."""
    padded_AD = aad + b"\x00" * ((16 - (len(aad) % 16)) % 16)
    padded_C  = ct  + b"\x00" * ((16 - (len(ct)  % 16)) % 16)
    lastblock = (len(aad)*8).to_bytes(8,'big') + (len(ct)*8).to_bytes(8,'big')
    data = padded_AD + padded_C + lastblock
    blocks = [int.from_bytes(data[i:i+16], 'big') for i in range(0, len(data), 16)]
    g = 0
    for b in blocks:
        g = gmul_gcm(g ^ b, h_raw)
    return g
def get_cf(plt):
    r = session.get(f"{host}/encrypt/{plt}").json()
    return (bytes.fromhex(r["nonce"]),
            bytes.fromhex(r["ciphertext"]),
            bytes.fromhex(r["tag"]),
            bytes.fromhex(r["associated_data"]))
def forge():
    plt = ["0000000000000000","AAAAAAAAAAAAAAAA"]

    nonce1, cf1, t1, aad = get_cf(plt[0])
    nonce2, cf2, t2, _ = get_cf(plt[1])

    cf1_padded = cf1 + b"\x00" * (16 - len(cf1))
    cf2_padded = cf2 + b"\x00" * (16 - len(cf2))
    C_diff_bytes = bytes(b1 ^ b2 for b1, b2 in zip(cf1_padded, cf2_padded))

    assert nonce1 == nonce2, "nonce must be identical"
    assert aad == b'CryptoHack', "wrong AAD"

    D_bytes = bytes(b1 ^ b2 for b1,b2 in zip(t1,t2))

    D = reflect128(int.from_bytes(D_bytes, "big"))
    C_diff = reflect128(int.from_bytes(C_diff_bytes, "big"))

    a = gmul(D, gf_inv(C_diff,m),m)
    H_natural = gf_pow(a, 2**127)
    H = reflect128(H_natural)

    g1 = ghash(aad,cf1, H)
    t1_int = int.from_bytes(t1,'big')
    s = t1_int ^ g1

    needed = b"give me the flag"
    # if b"flag" appeared in plaintext, server will return fall immediately, so the rest stay the same and flag will be something else like fl!g or something like that, just have to flip 1 bit '!'
    decoy = b"give me the fl!g"

    r = session.get(f"{host}/encrypt/{decoy.hex()}").json()
    assert bytes.fromhex(r["nonce"]) == nonce1, "wrong nonce"
    cf_decoy = bytes.fromhex(r["ciphertext"])

    diff = bytes(b1 ^ b2 for b1,b2 in zip(decoy,needed))
    forged_Cf = bytes(b1 ^ b2 for b1,b2 in zip(cf_decoy,diff))

    forged_g = ghash(aad,forged_Cf,H)
    forged_tag = (forged_g ^ s).to_bytes(16, 'big')

    resp = session.get(f"{host}/decrypt/{nonce1.hex()}/{forged_Cf.hex()}/{forged_tag.hex()}/{aad.hex()}/").json()

    print(resp)

if __name__ == "__main__":
    forge()
