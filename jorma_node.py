import sqlite3, hashlib, json
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

app = FastAPI(title="Jorma Immutable Ledger — African Coins (AFC)")
DB = "jorma_chain.db"
MINTING_LOCKED = True  # Hard supply cap: no new AFC can ever be minted

def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def h256(s): return hashlib.sha256(s.encode()).hexdigest()

with db() as c:
    c.executescript('''
    CREATE TABLE IF NOT EXISTS wallets (address TEXT PRIMARY KEY, pub TEXT, balance INT DEFAULT 0, nonce INT DEFAULT 0);
    CREATE TABLE IF NOT EXISTS blocks (idx INTEGER PRIMARY KEY AUTOINCREMENT, prev TEXT, payload TEXT, sig TEXT, hash TEXT);

    -- Database-level immutability: block any UPDATE or DELETE on historical blocks
    CREATE TRIGGER IF NOT EXISTS prevent_block_update
    BEFORE UPDATE ON blocks
    BEGIN
        SELECT RAISE(ABORT, 'SECURITY VIOLATION: Historical blocks are immutable');
    END;

    CREATE TRIGGER IF NOT EXISTS prevent_block_delete
    BEFORE DELETE ON blocks
    BEGIN
        SELECT RAISE(ABORT, 'SECURITY VIOLATION: Historical blocks cannot be deleted');
    END;
    ''')

class Mint(BaseModel):
    address: str
    amount: int

class Tx(BaseModel):
    sender_address: str
    recipient_address: str
    amount: int
    nonce: int
    signature_hex: str

def audit_full_ledger(c):
    blocks = c.execute("SELECT * FROM blocks ORDER BY idx ASC").fetchall()
    expected_prev = "0" * 64
    computed_balances = {}

    for b in blocks:
        # 1. Verify SHA-256 hash chain linkage
        if b["prev"] != expected_prev or b["hash"] != h256(b["prev"] + b["payload"] + b["sig"]):
            return {"valid": False, "error": f"Hash mismatch at block #{b['idx']}"}
        expected_prev = b["hash"]

        # 2. Replay every transaction to verify balances were never manually altered
        p = json.loads(b["payload"])
        if p.get("type") == "MINT":
            computed_balances[p["to"]] = computed_balances.get(p["to"], 0) + p["amount"]
        elif "sender" in p and "recipient" in p:
            s, r, amt = p["sender"], p["recipient"], p["amount"]
            if computed_balances.get(s, 0) < amt:
                return {"valid": False, "error": f"Overspend detected at block #{b['idx']}"}
            computed_balances[s] -= amt
            computed_balances[r] = computed_balances.get(r, 0) + amt

    # 3. Compare replayed balances against stored wallet balances
    for w in c.execute("SELECT address, balance FROM wallets").fetchall():
        if w["balance"] != computed_balances.get(w["address"], 0):
            return {"valid": False, "error": f"Balance tampering detected on {w['address']}!"}

    return {"valid": True, "total_blocks": len(blocks), "latest_hash": expected_prev}

@app.post("/wallet/new")
def new_wallet(body: dict = {}):
    pub = body.get("public_key_hex")
    priv = None
    if not pub:
        sk = ed25519.Ed25519PrivateKey.generate()
        priv = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()).hex()
        pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    addr = "jrm1" + h256(pub)[:36]
    with db() as c:
        c.execute("INSERT OR IGNORE INTO wallets VALUES (?, ?, 0, 0)", (addr, pub))
    return {"address": addr, "public_key_hex": pub, **({"private_key_hex": priv} if priv else {})}

@app.post("/faucet/mint")
def mint(m: Mint):
    if MINTING_LOCKED:
        raise HTTPException(403, "SUPPLY LOCKED: Minting is permanently disabled. Total AFC supply is fixed.")

@app.post("/transfer")
def transfer(t: Tx):
    if t.amount <= 0:
        raise HTTPException(400, "Amount must be positive")
    with db() as c:
        # Verify chain integrity before allowing any new transfer
        audit = audit_full_ledger(c)
        if not audit["valid"]:
            raise HTTPException(500, f"LEDGER FROZEN: {audit['error']}")

        s = c.execute("SELECT * FROM wallets WHERE address=?", (t.sender_address,)).fetchone()
        r = c.execute("SELECT * FROM wallets WHERE address=?", (t.recipient_address,)).fetchone()
        if not s or not r or t.nonce != s["nonce"]+1 or s["balance"] < t.amount:
            raise HTTPException(400, "Invalid transaction, nonce, or insufficient balance")

        msg = json.dumps({"sender":t.sender_address,"recipient":t.recipient_address,"amount":t.amount,"nonce":t.nonce}, sort_keys=True).encode()
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(s["pub"])).verify(bytes.fromhex(t.signature_hex), msg)
        except Exception:
            raise HTTPException(401, "INVALID ED25519 SIGNATURE: Unauthorized transfer blocked")

        last = c.execute("SELECT * FROM blocks ORDER BY idx DESC LIMIT 1").fetchone()
        bh = h256(last["hash"] + msg.decode() + t.signature_hex)
        c.execute("UPDATE wallets SET balance=balance-?, nonce=? WHERE address=?", (t.amount, t.nonce, t.sender_address))
        c.execute("UPDATE wallets SET balance=balance+? WHERE address=?", (t.amount, t.recipient_address))
        c.execute("INSERT INTO blocks (prev,payload,sig,hash) VALUES (?,?,?,?)", (last["hash"], msg.decode(), t.signature_hex, bh))
    return {"status": "confirmed", "nonce": t.nonce, "block_hash": bh}

@app.get("/wallet/{addr}")
def get_w(addr: str):
    with db() as c:
        w = c.execute("SELECT address, balance, nonce FROM wallets WHERE address=?", (addr,)).fetchone()
        if not w: raise HTTPException(404, "Not found")
        return dict(w)

@app.get("/verify-chain")
def verify():
    with db() as c:
        return audit_full_ledger(c)

@app.get("/", response_class=HTMLResponse)
def home():
    with db() as c:
        audit = audit_full_ledger(c)
        ws = c.execute("SELECT * FROM wallets ORDER BY balance DESC").fetchall()
        bs = c.execute("SELECT * FROM blocks ORDER BY idx DESC LIMIT 20").fetchall()
    status_badge = "<span style='color:#10b981'>VERIFIED IMMUTABLE</span>" if audit["valid"] else f"<span style='color:#ef4444'>ALERT: {audit['error']}</span>"
    w_rows = "".join(f"<tr><td>{w['address']}</td><td><b>{w['balance']:,} AFC</b></td><td>{w['nonce']}</td></tr>" for w in ws)
    b_rows = "".join(f"<tr><td>#{b['idx']}</td><td><code>{b['payload']}</code></td><td>{b['hash'][:18]}...</td></tr>" for b in bs)
    return f'''<html><head><meta http-equiv="refresh" content="3"><title>Jorma — African Coins (AFC)</title>
    <style>body{{background:#0b0f17;color:#e2e8f0;font-family:monospace;padding:20px}}table{{width:100%;border-collapse:collapse;margin-bottom:20px}}td,th{{border:1px solid #1f2a3d;padding:10px;text-align:left}}h1{{color:#38bdf8}}</style>
    </head><body><h1>JORMA IMMUTABLE LEDGER — AFRICAN COINS (AFC)</h1>
    <p>Supply Cap: <b>LOCKED</b> | Ledger Audit: {status_badge}</p>
    <h3>Wallets</h3><table><tr><th>Address</th><th>Balance</th><th>Nonce</th></tr>{w_rows or "<tr><td colspan=3>No wallets yet</td></tr>"}</table>
    <h3>Immutable Block History</h3><table><tr><th>#</th><th>Transaction</th><th>SHA-256 Hash</th></tr>{b_rows}</table></body></html>'''