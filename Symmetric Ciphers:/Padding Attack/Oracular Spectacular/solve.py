import socket
import json
import math

Host = "socket.cryptohack.org"
Port = 13423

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

P_TRUE_CORRECT = 0.4
P_TRUE_WRONG = 0.6

CONFIDENCE = 0.9999

QUERY_LIMIT = 11500
query_count = 0


def oracle_counted(data: bytes) -> bool:
    global query_count

    if query_count >= QUERY_LIMIT:
        raise RuntimeError("query budget exhausted")

    query_count += 1
    return oracle(data)


def candidates_for(pad_val: int, prev_byte: int):
    out = []

    for p in HEX_ALPHABET:
        fake_byte = p ^ prev_byte ^ pad_val
        out.append((fake_byte, p))

    return out


def resolve_byte_noisy(
    fake_block_template: bytearray,
    pos: int,
    pad_val: int,
    prev_byte: int,
    target_block: bytes,
):
   
    cands = candidates_for(pad_val, prev_byte)

    log_scores = [-math.log(len(cands))] * len(cands)

    while True:
        m = max(log_scores)
        weights = [math.exp(x - m) for x in log_scores]
        total = sum(weights)
        posteriors = [w / total for w in weights]

        best_idx = max(range(len(cands)), key=lambda i: posteriors[i])
        best_posterior = posteriors[best_idx]

        if best_posterior >= CONFIDENCE:
            fake_byte, p = cands[best_idx]
            intermediate_val = fake_byte ^ pad_val
            return fake_byte, p, intermediate_val
        fake_byte, _ = cands[best_idx]

        fb = bytearray(fake_block_template)
        fb[pos] = fake_byte

        result = oracle_counted(bytes(fb) + target_block)

        if result:
            log_scores[best_idx] += math.log(P_TRUE_CORRECT)
            for i in range(len(cands)):
                if i != best_idx:
                    log_scores[i] += math.log(P_TRUE_WRONG)
        else:
            log_scores[best_idx] += math.log(1.0 - P_TRUE_CORRECT)
            for i in range(len(cands)):
                if i != best_idx:
                    log_scores[i] += math.log(1.0 - P_TRUE_WRONG)


def decrypt_block(target_block: bytes, prev_block: bytes):
    intermediate = [0] * 16
    plaintext = [0] * 16
    fake_block = bytearray(16)

    for pos in range(15, -1, -1):
        pad_val = 16 - pos

        for k in range(pos + 1, 16):
            fake_block[k] = intermediate[k] ^ pad_val

        prev_byte = prev_block[pos]
        fake_byte, p, inter_val = resolve_byte_noisy(
            fake_block,
            pos,
            pad_val,
            prev_byte,
            target_block,
        )

        fake_block[pos] = fake_byte
        intermediate[pos] = inter_val
        plaintext[pos] = p

        print(
            f"  pos {pos}: recovered '{chr(p)}' "
            f"(queries={query_count})"
        )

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
blocks = [ct[i:i + 16] for i in range(0, len(ct), 16)]
prev_blocks = [iv] + blocks[:-1]

print(f"IV: {iv.hex()}")
print(f"CT blocks: {[b.hex() for b in blocks]}")

plaintext = decrypt_all(blocks, prev_blocks)
print("Recovered plaintext:", plaintext)
print("Total queries:", query_count)

message_str = plaintext.decode("ascii")
send_json({"option": "check", "message": message_str})
print(recv_json())
