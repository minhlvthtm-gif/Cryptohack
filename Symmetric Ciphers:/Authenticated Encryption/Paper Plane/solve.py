import requests

HOST = "https://aes.cryptohack.org/paper_plane"
session = requests.Session()


def get_flag_ciphertext():
    r = session.get(f"{HOST}/encrypt_flag/").json()
    return (bytes.fromhex(r["ciphertext"]),
            bytes.fromhex(r["m0"]),
            bytes.fromhex(r["c0"]))


def oracle(cf, m0, c0):
    r = session.get(f"{HOST}/send_msg/{cf.hex()}/{m0.hex()}/{c0.hex()}/").json()
    return "msg" in r


def crack_intermediate(cf_block, fixed_m0):
    intermediate = bytearray(16)

    for pad_val in range(1, 17):
        pos = 16 - pad_val
        c0 = bytearray(16)
        for j in range(pos + 1, 16):
            c0[j] = intermediate[j] ^ pad_val

        candidates = []
        for guess in range(256):
            c0[pos] = guess
            if oracle(cf_block, fixed_m0, bytes(c0)):
                candidates.append(guess)

        if not candidates:
            raise Exception(f"No valid byte found at pos {pos}, pad_val {pad_val}")
        intermediate[pos] = candidates[0] ^ pad_val

    return bytes(intermediate)


def crack_flag():
    cf, real_m0, real_c0 = get_flag_ciphertext()
    blocks = [cf[i:i + 16] for i in range(0, len(cf), 16)]

    prev_plaintext = real_m0    # M_{i-1}, starts as real m0
    prev_ciphertext = real_c0   # C_{i-1}, starts as real c0
    result = b""

    for idx, block in enumerate(blocks):
        intermediate = crack_intermediate(block, prev_plaintext)
        P_i = bytes(a ^ b for a, b in zip(intermediate, prev_ciphertext))
        result += P_i
        print(f"Block {idx}: {P_i}")

        # advance the chain exactly as the real decrypt() loop does
        prev_plaintext = P_i
        prev_ciphertext = block

    return result


if __name__ == "__main__":
    raw = crack_flag()
    print("Raw (padded):", raw)

    # strip PKCS7 padding manually
    pad_len = raw[-1]
    if 1 <= pad_len <= 16 and raw[-pad_len:] == bytes([pad_len]) * pad_len:
        flag = raw[:-pad_len]
    else:
        flag = raw  # padding didn't validate cleanly, inspect raw

    print("Flag:", flag)
