import json
from pwn import remote
from Crypto.Cipher import AES

BLOCK_SIZE = AES.block_size  # 16, luôn cố định bất kể key size

io = remote("socket.cryptohack.org", 13436)

ADMINS = [
    "3cc87cad6be102200df733cfa33e02889ce798a88470f3aa2e59bebcaee054b3",
    "0656d38b8cb0b41b82ecc9859cb7c03e53c7c6610bdce9ea14d30d1a33c80204",
]


def recv_json():
    """Nhận 1 dòng JSON từ server và parse thành dict. Timeout 10s để phát hiện treo."""
    line = io.recvline(timeout=10)
    if not line:
        raise Exception("Khong nhan duoc phan hoi tu server (timeout/connection died)")
    return json.loads(line)


def send_ciphertext(ct_bytes):
    """Gửi 1 ciphertext (bytes) lên server dưới dạng hex, nhận lại dict phản hồi."""
    payload = json.dumps({"ciphertext": ct_bytes.hex()})
    io.sendline(payload.encode())
    return recv_json()


def oracle(fake_block, target_block):
    """
    Trả về True/False: server có báo good_pad=True khi decrypt
    (fake_block + target_block) hay không.
    fake_block đóng vai trò "previous block" (IV giả).
    target_block là khối ciphertext cố định đang muốn tìm intermediate.
    """
    res = send_ciphertext(fake_block + target_block)
    if "flag" in res:
        print("FLAG:", res["flag"])
        exit()
    return res.get("good_pad", False)


REQUEST_COUNT = 0


def find_intermediate(target_block):
    """
    Dùng padding oracle để suy ra intermediate = AES_decrypt_raw(target_block, key)
    KHÔNG cần biết key. Dò từng byte, từ byte cuối (offset 15) lùi về byte đầu (offset 0).
    """
    global REQUEST_COUNT
    intermediate = bytearray(BLOCK_SIZE)
    fake_block = bytearray(BLOCK_SIZE)

    for pad_val in range(1, BLOCK_SIZE + 1):
        pos = BLOCK_SIZE - pad_val  # vị trí byte đang dò, chạy từ 15 về 0
        tries_this_byte = 0

        # set các byte đã biết (bên phải pos) sao cho XOR với intermediate ra đúng pad_val
        for k in range(pos + 1, BLOCK_SIZE):
            fake_block[k] = intermediate[k] ^ pad_val

        found = None
        for guess in range(256):
            tries_this_byte += 1
            REQUEST_COUNT += 1
            fake_block[pos] = guess

            # Edge case: khi pos == 15 (byte cuối cùng), guess làm P[15]=0x01
            # có thể trùng với padding "tự nhiên" là 0x02 0x02 nếu P[14] cũng vô tình = 0x02.
            # Để tránh false positive, khi pos==15, nếu good_pad=True thì đổi thêm P[14]
            # để xác nhận lại oracle vẫn còn True (padding thực sự là 0x01, không phải 0x02 0x02).
            if pos == BLOCK_SIZE - 1:
                fake_block[pos - 1] ^= 0xFF  # phá padding 0x02 0x02 tiềm năng, không ảnh hưởng 0x01
                ok = oracle(bytes(fake_block), target_block)
                fake_block[pos - 1] ^= 0xFF  # trả lại giá trị cũ
                if not ok:
                    continue
            else:
                if not oracle(bytes(fake_block), target_block):
                    continue

            found = guess
            break

        if found is None:
            raise Exception(f"Khong tim duoc byte tai pos={pos}, pad_val={pad_val}")

        intermediate[pos] = found ^ pad_val
        print(
            f"  [pos={pos:2d}] found byte=0x{found:02x} -> "
            f"intermediate=0x{intermediate[pos]:02x}  "
            f"(thu {tries_this_byte} lan, tong cong {REQUEST_COUNT} request)"
        )

    return bytes(intermediate)


def cbc_r_forge(plaintext_blocks):
    """
    CBC-R: forge toàn bộ ciphertext (IV + C1 + C2 + ... + Cn) sao cho
    khi server decrypt sẽ ra đúng các khối plaintext mong muốn.

    plaintext_blocks: list các khối plaintext, mỗi khối đúng 16 byte,
                       theo thứ tự P1, P2, ..., Pn (đã pad PKCS#7 sẵn).

    Thuật toán: đi NGƯỢC từ khối cuối (Pn) về khối đầu (P1).
    Mỗi bước: chọn 1 khối ciphertext "target" tùy ý (ban đầu toàn 0x00),
    dùng oracle tìm intermediate của nó, rồi tính khối "previous" sao cho
    previous XOR intermediate = plaintext mong muốn.
    Khối "previous" vừa tính lại trở thành "target" của bước kế tiếp (lùi dần).
    """
    n = len(plaintext_blocks)
    # khối ciphertext cuối cùng: chọn tùy ý, ở đây dùng toàn 0x00
    blocks = [b"\x00" * BLOCK_SIZE]  # sẽ build ngược rồi đảo lại

    target = b"\x00" * BLOCK_SIZE  # C_n ban đầu, tự chọn tùy ý
    forged_ciphertext_blocks = [target]  # lưu theo thứ tự xuôi dần sẽ đảo sau

    for i in range(n - 1, -1, -1):
        print(f"--- Dang forge khoi {i+1}/{n} ---")
        intermediate = find_intermediate(target)
        p = plaintext_blocks[i]
        prev_block = bytes(a ^ b for a, b in zip(intermediate, p))
        forged_ciphertext_blocks.append(prev_block)
        target = prev_block  # khối này trở thành target của vòng lặp kế (lùi tiếp)

    # forged_ciphertext_blocks hiện đang là [C_n, C_{n-1}, ..., C_0(=IV)]
    forged_ciphertext_blocks.reverse()  # đảo lại thành [IV, C_1, ..., C_n]

    iv = forged_ciphertext_blocks[0]
    ciphertext = b"".join(forged_ciphertext_blocks[1:])
    return iv, ciphertext


def main():
    # Nhận token ban đầu (không thực sự cần dùng vì CBC-R forge từ đầu,
    # nhưng vẫn phải recv để dọn buffer).
    data = recv_json()
    print("Token nhan duoc (khong dung):", data["token"])

    admin_id = ADMINS[0]
    plaintext = json.dumps({"user_id": admin_id}).encode()

    # Tự pad PKCS#7 thủ công để biết chính xác từng khối cần forge
    pad_len = BLOCK_SIZE - (len(plaintext) % BLOCK_SIZE)
    padded = plaintext + bytes([pad_len]) * pad_len

    plaintext_blocks = [
        padded[i : i + BLOCK_SIZE] for i in range(0, len(padded), BLOCK_SIZE)
    ]
    print(f"So khoi plaintext can forge: {len(plaintext_blocks)}")

    iv, forged_ct = cbc_r_forge(plaintext_blocks)

    final_payload = iv + forged_ct
    print("Gui ciphertext da forge, kiem tra flag...")
    res = send_ciphertext(final_payload)
    print(res)


if __name__ == "__main__":
    main()
    
