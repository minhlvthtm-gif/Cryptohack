import socket
import json
from Crypto.Util.Padding import unpad
from Crypto.Cipher import AES
import os

Host = "socket.cryptohack.org"
Port = 13421

options = ['encrypt','unpad','check']

r = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
r.connect((Host,Port))

def send_json(data):
    r.send((json.dumps(data) + "\n").encode())
def recv_json():
    line = r.recv(4096)
    return json.loads(line.decode())
def oracle(data):
    send_json({"option": "unpad", "ct": data.hex()})
    resp = recv_json()
    return resp["result"]
def decrypt_block(block):
    intermediate = [0] * 16 # will hold D(K, target_block) -- raw AES decrypt, not yet XORed with the real previous block/IV
    for pos in range(15,-1,-1): #brute-force from the back to the start
        pad_val = 16 - pos
        found = False 
        for guess in range(256): # brute-force all byte exist
            fake_block = bytearray(16) # genearate byte array have 16 bytes b"\x00"
            for k in range(pos+1,16): # goes through the next position to 16 to make the latter part of the block follow PKCS#7
                fake_block[k] = intermediate[k] ^ pad_val
            fake_block[pos] = guess # the previous byte of the padding is the guess we have right here.

            if oracle(bytes(fake_block) + block): # if oracle return True, it maybe have false positive so double check it.
                if pos == 15: # check false positive in case it accidentally valid but not what we aim for
                    fake_block2 = bytearray(fake_block)
                    fake_block2[14] ^= 0xFF # just change the previous version of fake block to a completely different one to check if it is positive of not
                    if not oracle(bytes(fake_block2) + block): # if false positive move to next index
                        continue
                intermediate[pos] = guess ^ pad_val # change the intermediate accordingly
                found = True
                break
        if not found:
            raise Exception(f"Failed")
    return bytes(intermediate)
def decrypt_entirely(block, prev_block):
    plaintext = b""
    for i, (curr,prev) in enumerate(zip(block,prev_block)): # enumarte and i only to show progress, if dont want it just delete it
        print(f"Attacking {i+1}/{len(block)}")
        intermediate = decrypt_block(curr) # return guess 
        plt_blk = bytes(b1 ^ b2 for b1,b2 in zip(intermediate,prev)) # XOR
        plaintext += plt_blk
        print(f"found: {plt_blk}")
    return plaintext

banner = r.recv(4096)
print("Banner:", banner.decode())
send_json({"option":"encrypt"})
temp = recv_json()
print(temp)

recv = temp['ct']
recv = bytes.fromhex(recv)
iv, ct = recv[:16], recv[16:]
# divide ciphertext into blocks
blocks = [ct[i:i+16] for i in range(0,len(ct),16)]
# duplicate this but in the reversed order to XOR it later
prev_blocks = [iv] + blocks[:-1]
print("IV:", iv.hex())
print(f"Block 1: {blocks[0].hex()}, Block 2: {blocks[1].hex()}")
# attack
plaintext = decrypt_entirely(blocks, prev_blocks)
print("recovered: ",plaintext)
# checking
string = plaintext.decode("ascii")
send_json({"option":"check","message":string})
print(recv_json())
