import json
from pwn import *
import random
io = remote("socket.cryptohack.org", 13403)

def get_prime():
    io.recvuntil(b'Prime generated: "')
    prime = io.recvuntil(b'"', drop=True).decode()
    return int(prime[2:],16)
def find_gn(p):
    return p*p, p + 1
def find_x(h,p):
    return ((h-1)//p) % p
def solve():
    p = get_prime()
    n,g = find_gn(p)
    io.sendline(json.dumps({"g": hex(g), "n": hex(n)}).encode())

    io.recvuntil(b'Generated my public key: "')
    h = int(io.recvuntil(b'"', drop=True), 16)

    x = find_x(h,p)
    io.sendline(json.dumps({"x": hex(x)}).encode())
    return io.recvall()
flag = solve()
print(flag)
