#!/usr/bin/env python3
import argparse, base64, getpass, hashlib, json, os, sys, urllib.error, urllib.request
from mnemonic import Mnemonic
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

API = os.environ.get("JORMA_API", "https://onrender.com").rstrip("/")
WALLET_FILE = os.path.expanduser("~/.jorma_wallets.json")
MNEMO = Mnemonic("english")

def h256(s): return hashlib.sha256(s.encode("utf-8")).hexdigest()

def mnemonic_to_keypair(words: str):
    if not MNEMO.check(words):
        print("[Error] Invalid 12-word BIP-39 recovery phrase.", file=sys.stderr)
        sys.exit(1)
    priv_32 = MNEMO.to_seed(words, passphrase="")[:32]
    sk = ed25519.Ed25519PrivateKey.from_private_bytes(priv_32)
    priv_hex = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()).hex()
    pub_hex = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return f"jrm1{h256(pub_hex)[:36]}", pub_hex, priv_hex

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))

def encrypt_key(priv_hex: str, password: str) -> dict:
    salt = os.urandom(16)
    token = Fernet(derive_key(password, salt)).encrypt(priv_hex.encode("utf-8")).decode("utf-8")
    return {"salt_b64": base64.b64encode(salt).decode("utf-8"), "ciphertext": token}

def decrypt_key(enc: dict, password: str) -> str:
    try:
        return Fernet(derive_key(password, base64.b64decode(enc["salt_b64"]))).decrypt(enc["ciphertext"].encode("utf-8")).decode("utf-8")
    except InvalidToken:
        print("[Security Error] Incorrect wallet password!", file=sys.stderr)
        sys.exit(1)

def load_wallets():
    return json.load(open(WALLET_FILE)) if os.path.exists(WALLET_FILE) else {}

def save_wallets(w):
    with open(WALLET_FILE, "w") as f:
        json.dump(w, f, indent=2)
    os.chmod(WALLET_FILE, 0o600)

def api_post(path, data):
    req = urllib.request.Request(API + path, data=json.dumps(data).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        print(f"[Error {e.code}] {e.read().decode()}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[Network Error] Could not reach {API}: {e}", file=sys.stderr)
        sys.exit(1)

def api_get(path):
    try:
        with urllib.request.urlopen(API + path, timeout=15) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        print(f"[Error {e.code}] {e.read().decode()}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[Network Error] Could not reach {API}: {e}", file=sys.stderr)
        sys.exit(1)

def cmd_new(args):
    wallets = load_wallets()
    if args.name in wallets:
        print(f"Wallet '{args.name}' already exists locally.")
        sys.exit(1)
    pw1 = getpass.getpass(f"Set password for '{args.name}': ")
    pw2 = getpass.getpass("Confirm password: ")
    if not pw1 or pw1 != pw2:
        print("[Error] Passwords did not match.", file=sys.stderr)
        sys.exit(1)
    words = MNEMO.generate(strength=128)
    addr, pub_hex, priv_hex = mnemonic_to_keypair(words)
    api_post("/wallet/new", {"public_key_hex": pub_hex})
    wallets[args.name] = {"address": addr, "public_key_hex": pub_hex, "encrypted_private_key": encrypt_key(priv_hex, pw1)}
    del priv_hex
    save_wallets(wallets)
    print(f"\nCreated African Coins (AFC) wallet '{args.name}'")
    print(f"Address: {addr}")
    print("=" * 62)
    print("12-WORD RECOVERY PHRASE (WRITE THIS DOWN & KEEP SECRET):")
    print(f"\n  {words}\n")
    print("=" * 62)

def cmd_recover(args):
    wallets = load_wallets()
    words = getpass.getpass("Enter 12-word recovery phrase: ").strip().lower()
    addr, pub_hex, priv_hex = mnemonic_to_keypair(words)
    pw1 = getpass.getpass(f"Set new password for '{args.name}': ")
    pw2 = getpass.getpass("Confirm password: ")
    if not pw1 or pw1 != pw2:
        print("[Error] Passwords did not match.", file=sys.stderr)
        sys.exit(1)
    api_post("/wallet/new", {"public_key_hex": pub_hex})
    wallets[args.name] = {"address": addr, "public_key_hex": pub_hex, "encrypted_private_key": encrypt_key(priv_hex, pw1)}
    del priv_hex, words
    save_wallets(wallets)
    print(f"Restored '{args.name}' -> {addr}")

def cmd_list(args):
    wallets = load_wallets()
    if not wallets:
        print("No local wallets. Create one with: jorma new <name>")
        return
    for k, v in wallets.items():
        print(f"{k:<15} {v['address']}")

def cmd_balance(args):
    wallets = load_wallets()
    addr = wallets[args.target]["address"] if args.target in wallets else args.target
    s = api_get(f"/wallet/{addr}")
    print(f"Address: {s['address']}\nBalance: {s['balance']:,} AFC (Nonce: {s['nonce']})")

def cmd_send(args):
    wallets = load_wallets()
    if args.sender not in wallets:
        print(f"Sender '{args.sender}' not found locally.", file=sys.stderr)
        sys.exit(1)
    w = wallets[args.sender]
    s_addr = w["address"]
    r_addr = wallets[args.recipient]["address"] if args.recipient in wallets else args.recipient
    pw = getpass.getpass(f"Password for '{args.sender}': ")
    priv_hex = decrypt_key(w["encrypted_private_key"], pw)

    nonce = api_get(f"/wallet/{s_addr}")["nonce"] + 1
    msg = json.dumps({"sender": s_addr, "recipient": r_addr, "amount": args.amount, "nonce": nonce}, sort_keys=True).encode("utf-8")
    sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    sig_hex = sk.sign(msg).hex()
    del priv_hex, sk

    res = api_post("/transfer", {"sender_address": s_addr, "recipient_address": r_addr, "amount": args.amount, "nonce": nonce, "signature_hex": sig_hex})
    print(f"Sent {args.amount:,} AFC -> {r_addr}")
    print(f"Confirmed in Block: {res['block_hash']}")

def cmd_audit(args):
    print(json.dumps(api_get("/verify-chain"), indent=2))

def main():
    p = argparse.ArgumentParser(prog="jorma", description="Jorma — African Coins (AFC) Kali Linux Terminal Wallet")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("new", help="Create encrypted AFC wallet").add_argument("name")
    sub.add_parser("recover", help="Restore wallet from 12-word seed").add_argument("name")
    sub.add_parser("list", help="List saved local wallets")
    sub.add_parser("balance", help="Check AFC balance").add_argument("target")
    s_send = sub.add_parser("send", help="Send signed AFC payment")
    s_send.add_argument("sender")
    s_send.add_argument("recipient")
    s_send.add_argument("amount", type=int)
    sub.add_parser("audit", help="Audit Jorma blockchain integrity")
    args = p.parse_args()
    {"new": cmd_new, "recover": cmd_recover, "list": cmd_list, "balance": cmd_balance, "send": cmd_send, "audit": cmd_audit}[args.cmd](args)

if __name__ == "__main__":
    main()
