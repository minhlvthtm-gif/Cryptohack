from Crypto.Cipher import AES
import hmac
import os


SECRET = os.urandom(32)
FLAG = ?


def decrypt(key, nonce, ciphertext, tag):
    if len(key) != 16 or len(nonce) != 12 or len(tag) != 16:
        raise ValueError("Invalid parameters")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(b"CryptoHack")
    return cipher.decrypt_and_verify(ciphertext, tag)

def sign(nonce, ciphertext, tag):
    return hmac.new(SECRET, nonce + ciphertext + tag, 'sha256').digest()



@chal.route('/unseen_newt/download/<key>/<nonce>/<ciphertext>/<tag>/<receipt>/')
def download(key, nonce, ciphertext, tag, receipt):
    key = bytes.fromhex(key)
    nonce = bytes.fromhex(nonce)
    ciphertext = bytes.fromhex(ciphertext)
    tag = bytes.fromhex(tag)
    receipt = bytes.fromhex(receipt)

    if not hmac.compare_digest(receipt, sign(nonce, ciphertext, tag)):
        return {"error": "File has not been scanned"}

    try:
        plaintext = decrypt(key, nonce, ciphertext, tag)
    except ValueError:
        return {"error": "Invalid download"}

    if b'give me the flag' in plaintext:
        return {"plaintext": FLAG.encode().hex()}

    return {"plaintext": plaintext.hex()}


@chal.route('/unseen_newt/upload/<key>/<nonce>/<ciphertext>/<tag>/')
def upload(key, nonce, ciphertext, tag):
    key = bytes.fromhex(key)
    nonce = bytes.fromhex(nonce)
    ciphertext = bytes.fromhex(ciphertext)
    tag = bytes.fromhex(tag)

    try:
        plaintext = decrypt(key, nonce, ciphertext, tag)
    except ValueError:
        return {"error": "Invalid upload"}

    if b'flag' in plaintext:
        return {"error": "Upload rejected by content scanner"}

    return {"receipt": sign(nonce, ciphertext, tag).hex()}
