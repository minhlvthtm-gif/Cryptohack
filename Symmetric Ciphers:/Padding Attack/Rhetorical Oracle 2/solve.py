import json
import os
from pwn import remote, context
from Crypto.Cipher import AES

BLOCK_SIZE = AES.block_size  # 16, co dinh du key la AES-256

io = remote("socket.cryptohack.org", 13437)

ADMINS = [
    "0656d38b8cb0b41b82ecc9859cb7c03e53c7c6610bdce9ea14d30d1a33c80204",
    "3cc87cad6be102200df733cfa33e02889ce798a88470f3aa2e59bebcaee054b3",
]

REQUEST_COUNT = 0


def recv_json():
    """Nhan 1 dong JSON tu server, timeout 10s de phat hien ket noi chet."""
    line = io.recvline(timeout=10)
    if not line:
        raise Exception("Mat ket noi / timeout khi nhan du lieu")
    return json.loads(line)


def send_ciphertext(ct_bytes):
    """Gui ciphertext (bytes) len server duoi dang hex, nhan ve dict phan hoi."""
    payload = json.dumps({"ciphertext": ct_bytes.hex()})
    io.sendline(payload.encode())
    return recv_json()


def oracle(fake_block, target_block):
    """
    Goi server voi payload = fake_block + target_block (dung 2 khoi).
    Day la "padding oracle" thuan tuy: server decrypt 2 khoi nay voi
    self.iv CO DINH lam IV cho khoi 1 (khong lien quan den phep tinh nay),
    va khoi 1 (fake_block) lam "previous" de decrypt khoi 2 (target_block).
    good_pad chi phan anh padding cua khoi CUOI CUNG (target_block sau decrypt).
    """
    res = send_ciphertext(fake_block + target_block)
    if "flag" in res:
        print("\n*** FLAG:", res["flag"], "***\n")
        exit()
    return res.get("good_pad", False)


def find_intermediate(target_block, verbose=False):
    """
    Suy ra intermediate = AES_decrypt_raw(target_block, key) KHONG can biet key,
    bang cach do tung byte qua oracle, tu offset 15 lui ve offset 0.
    Ham nay hoan toan KHONG phu thuoc self.iv - no chi dung co che
    "previous block tu chon duoc" trong payload 2-khoi.
    """
    global REQUEST_COUNT
    intermediate = bytearray(BLOCK_SIZE)
    fake_block = bytearray(BLOCK_SIZE)

    for pad_val in range(1, BLOCK_SIZE + 1):
        pos = BLOCK_SIZE - pad_val
        for k in range(pos + 1, BLOCK_SIZE):
            fake_block[k] = intermediate[k] ^ pad_val

        found = None
        for guess in range(256):
            REQUEST_COUNT += 1
            fake_block[pos] = guess

            if pos == BLOCK_SIZE - 1:
                # Edge case: tranh nham lan padding 0x01 that voi 0x02 0x02 tinh co
                fake_block[pos - 1] ^= 0xFF
                ok = oracle(bytes(fake_block), target_block)
                fake_block[pos - 1] ^= 0xFF
                if not ok:
                    continue
            else:
                if not oracle(bytes(fake_block), target_block):
                    continue

            found = guess
            break

        if found is None:
            raise Exception(f"Khong tim duoc byte hop le tai pos={pos}")

        intermediate[pos] = found ^ pad_val
        if verbose:
            print(f"    [pos={pos:2d}] intermediate=0x{intermediate[pos]:02x}  (tong {REQUEST_COUNT} request)")

    return bytes(intermediate)


def pkcs7_pad(data, block_size=BLOCK_SIZE):
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def chunk(data, size=BLOCK_SIZE):
    return [data[i:i + size] for i in range(0, len(data), size)]


def cbc_r_backward(plaintext_blocks):
    """
    CBC-R backward chaining chuan: cho mot list cac khoi plaintext mong muon
    (P_1, P_2, ..., P_n, da pad PKCS7 san), forge ra:
      - "implicit_iv": khoi dung lam 'previous' cho P_1 (day la khoi se duoc
        GUI DI nhu mot khoi ciphertext thuc su, khong phai field IV rieng)
      - [C_1, C_2, ..., C_n]: cac khoi ciphertext tuong ung

    Thuat toan di NGUOC tu P_n ve P_1, moi buoc dung oracle tim intermediate
    cua khoi "target" hien tai, roi tinh khoi "previous" can co = intermediate XOR P_mong_muon.
    """
    n = len(plaintext_blocks)
    target = os.urandom(BLOCK_SIZE)  # C_n: chon tuy y
    chain = [target]  # se chua [C_n, C_{n-1}, ..., C_1, implicit_iv] roi dao nguoc

    for i in range(n - 1, -1, -1):
        print(f"    Forging khoi thu {i + 1}/{n}...")
        intermediate = find_intermediate(target)
        prev_block = bytes(a ^ b for a, b in zip(intermediate, plaintext_blocks[i]))
        chain.append(prev_block)
        target = prev_block

    chain.reverse()  # [implicit_iv, C_1, C_2, ..., C_n]
    implicit_iv = chain[0]
    ciphertext_blocks = chain[1:]
    return implicit_iv, ciphertext_blocks


def main():
    context.log_level = "error"

    # --- Nhan token goc, chi can 16 byte dau tien (C1_original) ---
    data = recv_json()
    token_bytes_ = bytes.fromhex(data["token"])
    c1_original = token_bytes_[:BLOCK_SIZE]
    print(f"C1_original = {c1_original.hex()}")
    print("(P1 tuong ung se tu dong la: {\"user_id\": \"XYZ  voi XYZ la 3 ky tu hex khong ro nhung luon an toan)")

    admin_id = ADMINS[0]

    # --- Phan noi dung JSON can forge TU DO (tu khoi "2" cua payload tro di) ---
    # Dong chuoi dang string value bi bo ngo boi P1 + P2(rac), them key
    # "user_id" MOI de ghi de (Python json.loads lay gia tri xuat hien SAU CUNG
    # khi co key trung ten trong object).
    rest_plaintext = f'", "user_id": "{admin_id}"}}'.encode()
    rest_padded = pkcs7_pad(rest_plaintext)
    rest_blocks = chunk(rest_padded)
    print(f"So khoi can forge (bao gom ca khoi dong vai 'IV an' / block 2): {len(rest_blocks) + 1}")

    attempt = 0
    while True:
        attempt += 1
        print(f"\n=== Lan thu {attempt}: chay CBC-R backward ===")
        required_c2, tail_blocks = cbc_r_backward(rest_blocks)

        # Kiem tra P2 (= D(required_c2) XOR C1_original) co an toan khong
        print("  Dang kiem tra do an toan cua khoi 2 (P2)...")
        intermediate_c2 = find_intermediate(required_c2)
        p2 = bytes(a ^ b for a, b in zip(intermediate_c2, c1_original))
        print(f"  P2 (raw bytes) = {p2}")

        if b'"' not in p2 and b"\\" not in p2:
            print("  -> P2 AN TOAN (khong chua '\"' hoac '\\\\'), tiep tuc.")
            break
        else:
            print("  -> P2 KHONG an toan, thu lai voi seed moi...")

    final_ciphertext = c1_original + required_c2 + b"".join(tail_blocks)
    print(f"\nTong do dai ciphertext forge: {len(final_ciphertext)} byte")
    print(f"Tong so request da gui: {REQUEST_COUNT}")

    print("\nDang gui ciphertext da forge len server...")
    res = send_ciphertext(final_ciphertext)
    print("Ket qua:", res)


if __name__ == "__main__":
    main()
