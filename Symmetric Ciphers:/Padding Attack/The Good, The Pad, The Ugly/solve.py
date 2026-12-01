import socket
import json

Host = "socket.cryptohack.org"
Port = 13422

r = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
r.settimeout(15)
r.connect((Host, Port))

def send_json(data):
    r.send((json.dumps(data) + "\n").encode())

def recv_json():
    line = r.recv(8192)
    return json.loads(line.decode())

def oracle(data: bytes) -> bool:
    send_json({"option": "unpad", "ct": data.hex()})
    return recv_json()["result"]

banner = r.recv(4096)
print("Banner:", banner.decode().strip())

HEX_ALPHABET = b"0123456789abcdef"


def candidates_for(pad_val: int, prev_byte: int):
    out = []
    for p in HEX_ALPHABET:
        intermediate_guess = p ^ prev_byte
        fake_byte = intermediate_guess ^ pad_val
        out.append((fake_byte, p))
    return out


def resolve_byte_noisy(fake_block_template: bytearray, pos: int, pad_val: int,
                        prev_byte: int, target_block: bytes, max_rounds: int = 40):
    cands = candidates_for(pad_val, prev_byte)

    for round_num in range(max_rounds):
        survivors = []
        for fake_byte, p in cands:
            fb = bytearray(fake_block_template)
            fb[pos] = fake_byte
            if oracle(bytes(fb) + target_block):
                survivors.append((fake_byte, p))
        cands = survivors

        if len(cands) == 1:
            fake_byte, p = cands[0]
            intermediate_val = fake_byte ^ pad_val
            return fake_byte, p, intermediate_val

        if len(cands) == 0:
            # extremely unlikely (would mean the assumption failed) --
            # reset and retry from the full candidate set once
            cands = candidates_for(pad_val, prev_byte)

    # fallback: after max_rounds, just take whichever candidate(s) remain
    fake_byte, p = cands[0]
    intermediate_val = fake_byte ^ pad_val
    return fake_byte, p, intermediate_val


def decrypt_block(target_block: bytes, prev_block: bytes):
    intermediate = [0] * 16
    plaintext = [0] * 16
    fake_block = bytearray(16)

    for pos in range(15, -1, -1):
        pad_val = 16 - pos

        # keep already-solved positions forcing the current pad_val
        for k in range(pos + 1, 16):
            fake_block[k] = intermediate[k] ^ pad_val

        prev_byte = prev_block[pos]
        fake_byte, p, inter_val = resolve_byte_noisy(
            fake_block, pos, pad_val, prev_byte, target_block
        )
        fake_block[pos] = fake_byte
        intermediate[pos] = inter_val
        plaintext[pos] = p
        print(f"  pos {pos}: recovered '{chr(p)}'")

    return bytes(plaintext)


def decrypt_all(blocks, prev_blocks) -> bytes:
    plaintext = b""
    for i, (blk, prev) in enumerate(zip(blocks, prev_blocks)):
        print(f"[*] Attacking block {i+1}/{len(blocks)} ...")
        pt_block = decrypt_block(blk, prev)
        plaintext += pt_block
        print(f"    -> {pt_block}")
    return plaintext


send_json({"option": "encrypt"})
resp = recv_json()
full = bytes.fromhex(resp["ct"])

iv = full[:16]
ct = full[16:]
blocks = [ct[i:i+16] for i in range(0, len(ct), 16)]
prev_blocks = [iv] + blocks[:-1]

print(f"IV: {iv.hex()}")
print(f"CT blocks: {[b.hex() for b in blocks]}")

plaintext = decrypt_all(blocks, prev_blocks)
print("Recovered plaintext:", plaintext)

message_str = plaintext.decode("ascii")
send_json({"option": "check", "message": message_str})
print(recv_json())
