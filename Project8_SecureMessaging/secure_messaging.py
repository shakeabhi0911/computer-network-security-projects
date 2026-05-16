"""
Project 8: Secure Messaging Application with End-to-End Encryption using DES and RSA
CSE3752 - Computer Networking: Security
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import time
import math
import random
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

# ──────── RSA Helpers ────────
def is_prime(n):
    if n < 2: return False
    if n == 2: return True
    if n % 2 == 0: return False
    for i in range(3, int(n**0.5)+1, 2):
        if n % i == 0: return False
    return True

def extended_gcd(a, b):
    if a == 0: return b, 0, 1
    g, x, y = extended_gcd(b % a, a)
    return g, y - (b // a) * x, x

def mod_inverse(e, phi):
    g, x, _ = extended_gcd(e % phi, phi)
    return x % phi if g == 1 else None

def rsa_gen_keys(p, q):
    n = p * q
    phi = (p-1)*(q-1)
    e = 65537
    if math.gcd(e, phi) != 1:
        for e in range(3, phi, 2):
            if math.gcd(e, phi) == 1: break
    d = mod_inverse(e, phi)
    return (e, n), (d, n)

def rsa_encrypt_bytes(data, e, n):
    return [pow(b, e, n) for b in data]

def rsa_decrypt_bytes(enc_list, d, n):
    return bytes([pow(c, d, n) for c in enc_list])


class SecureMessagingApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Project 8: Secure Messaging — E2E Encryption (DES + RSA)")
        self.root.geometry("1100x780")
        self.root.configure(bg="#1e1e2e")

        tk.Label(root, text="Secure Messaging App — End-to-End Encryption (DES + RSA Hybrid)",
                 font=("Courier", 13, "bold"), bg="#1e1e2e", fg="#cdd6f4").pack(pady=8)

        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=10, pady=5)
        style = ttk.Style(); style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e")
        style.configure("TNotebook.Tab", background="#313244", foreground="#cdd6f4", padding=[12, 5])
        style.map("TNotebook.Tab", background=[("selected", "#cba6f7")])

        self.frames = []
        for t in ["  Key Setup  ", "  Send Message  ", "  Message Log  ", "  Protocol Flow  "]:
            f = tk.Frame(nb, bg="#1e1e2e"); nb.add(f, text=t); self.frames.append(f)

        # State
        self.alice_pub = None; self.alice_priv = None
        self.bob_pub   = None; self.bob_priv   = None
        self.messages  = []
        self.current_session_key = None

        self._build_key_tab()
        self._build_send_tab()
        self._build_log_tab()
        self._build_flow_tab()

    def _lbl(self, p, t, fg="#a6e3a1"):
        return tk.Label(p, text=t, bg="#1e1e2e", fg=fg, font=("Courier", 10))

    def _btn(self, p, t, cmd, color="#a6e3a1"):
        return tk.Button(p, text=t, command=cmd, bg=color, fg="#1e1e2e",
                         font=("Courier", 10, "bold"), relief="flat", padx=8, pady=4)

    def _stxt(self, p, w=80, h=10):
        return scrolledtext.ScrolledText(p, width=w, height=h, bg="#313244",
                                          fg="#cdd6f4", font=("Courier", 10))

    # ──────── Tab 1: Key Setup ────────
    def _build_key_tab(self):
        f = self.frames[0]
        tk.Label(f, text="Generate RSA Key Pairs for Alice and Bob",
                 bg="#1e1e2e", fg="#cba6f7", font=("Courier", 11, "bold")).pack(pady=8)

        users_f = tk.Frame(f, bg="#1e1e2e"); users_f.pack(pady=4, fill="x", padx=10)

        for col, (name, color, pattr, qattr) in enumerate([
            ("Alice", "#a6e3a1", "alice_p", "alice_q"),
            ("Bob",   "#89dceb",  "bob_p",   "bob_q"),
        ]):
            lf = tk.LabelFrame(users_f, text=f" {name}'s RSA Keys ", bg="#1e1e2e",
                                fg=color, font=("Courier", 10))
            lf.grid(row=0, column=col, padx=20, pady=4, sticky="nsew")
            self._lbl(lf, "Prime p:").grid(row=0, column=0, padx=8, pady=3, sticky="w")
            e_p = tk.Entry(lf, width=10, bg="#313244", fg="#cdd6f4",
                           insertbackground="white", font=("Courier", 11))
            e_p.grid(row=0, column=1, padx=8); e_p.insert(0, "257" if name=="Alice" else "277")
            setattr(self, pattr, e_p)

            self._lbl(lf, "Prime q:").grid(row=1, column=0, padx=8, pady=3, sticky="w")
            e_q = tk.Entry(lf, width=10, bg="#313244", fg="#cdd6f4",
                           insertbackground="white", font=("Courier", 11))
            e_q.grid(row=1, column=1, padx=8); e_q.insert(0, "263" if name=="Alice" else "281")
            setattr(self, qattr, e_q)

        self._btn(f, "  GENERATE KEYS FOR ALICE & BOB  ", self._gen_both_keys, "#cba6f7").pack(pady=10)
        self.key_out = self._stxt(f, 88, 22)
        self.key_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _gen_both_keys(self):
        try:
            ap = int(self.alice_p.get()); aq = int(self.alice_q.get())
            bp = int(self.bob_p.get());   bq = int(self.bob_q.get())
        except:
            messagebox.showerror("Error", "Enter valid integers."); return

        for val, name in [(ap,"Alice p"),(aq,"Alice q"),(bp,"Bob p"),(bq,"Bob q")]:
            if not is_prime(val):
                messagebox.showerror("Error", f"{name}={val} is NOT prime!"); return

        self.alice_pub, self.alice_priv = rsa_gen_keys(ap, aq)
        self.bob_pub,   self.bob_priv   = rsa_gen_keys(bp, bq)

        ae, an = self.alice_pub; ad, _ = self.alice_priv
        be, bn = self.bob_pub;   bd, _ = self.bob_priv

        out = ("=" * 70 + "\nRSA KEY GENERATION — ALICE & BOB\n" + "=" * 70 + "\n\n"
               f"ALICE:\n"
               f"  p={ap}, q={aq}  →  n = {an}  |  φ(n) = {(ap-1)*(aq-1)}\n"
               f"  Public Key  (e, n) : ({ae}, {an})\n"
               f"  Private Key (d, n) : ({ad}, {an})\n\n"
               f"BOB:\n"
               f"  p={bp}, q={bq}  →  n = {bn}  |  φ(n) = {(bp-1)*(bq-1)}\n"
               f"  Public Key  (e, n) : ({be}, {bn})\n"
               f"  Private Key (d, n) : ({bd}, {bn})\n\n"
               "─" * 70 + "\n"
               "KEY DISTRIBUTION:\n"
               "  Alice shares her PUBLIC key (e={ae}, n={an}) with Bob\n"
               "  Bob   shares his  PUBLIC key (e={be}, n={bn}) with Alice\n"
               "  Private keys NEVER leave their respective owners!\n\n"
               "HYBRID ENCRYPTION PROTOCOL:\n"
               "  1. Alice generates a random DES session key\n"
               "  2. Alice encrypts the DES key using BOB'S RSA public key\n"
               "  3. Alice encrypts the message with the DES session key\n"
               "  4. Bob uses his RSA private key to recover the DES session key\n"
               "  5. Bob decrypts the message using the recovered DES key\n\n"
               "✅ Keys generated! Go to 'Send Message' tab.\n"
               )
        self.key_out.delete("1.0", "end")
        self.key_out.insert("end", out)

    # ──────── Tab 2: Send Message ────────
    def _build_send_tab(self):
        f = self.frames[1]

        top = tk.Frame(f, bg="#1e1e2e"); top.pack(padx=10, pady=8, fill="x")

        self._lbl(top, "Sender:").grid(row=0, column=0, sticky="w", padx=6)
        self.sender_v = tk.StringVar(value="Alice")
        for col, v in enumerate(["Alice", "Bob"], 1):
            tk.Radiobutton(top, text=v, variable=self.sender_v, value=v,
                           bg="#1e1e2e", fg="#cdd6f4", selectcolor="#313244",
                           activebackground="#1e1e2e", font=("Courier", 11)).grid(row=0, column=col, padx=8)

        self._lbl(top, "Message:").grid(row=1, column=0, sticky="w", padx=6, pady=4)
        self.msg_entry = tk.Text(top, width=65, height=3, bg="#313244", fg="#cdd6f4",
                                  insertbackground="white", font=("Courier", 11))
        self.msg_entry.grid(row=1, column=1, columnspan=4, padx=8, pady=4)
        self.msg_entry.insert("1.0", "Hello Bob! This is a secret message from Alice.")

        btn_f = tk.Frame(f, bg="#1e1e2e"); btn_f.pack(pady=6)
        self._btn(btn_f, "  SEND ENCRYPTED MESSAGE  ", self._send_message, "#a6e3a1").pack(side="left", padx=8)
        self._btn(btn_f, "  CLEAR LOG  ", self._clear_log, "#313244").pack(side="left", padx=8)

        self.send_log = self._stxt(f, 88, 26)
        self.send_log.pack(padx=10, pady=5, fill="both", expand=True)

    def _send_message(self):
        if not self.alice_pub:
            messagebox.showwarning("No Keys", "Generate RSA keys first in 'Key Setup' tab."); return

        sender = self.sender_v.get()
        msg = self.msg_entry.get("1.0", "end").strip()
        if not msg:
            messagebox.showwarning("Empty", "Enter a message."); return

        receiver = "Bob" if sender == "Alice" else "Alice"
        sender_priv = self.alice_priv if sender == "Alice" else self.bob_priv
        recv_pub   = self.bob_pub    if sender == "Alice" else self.alice_pub
        recv_priv  = self.bob_priv   if sender == "Alice" else self.alice_priv

        be, bn = recv_pub; bd, _ = recv_priv

        # Step 1: Generate DES session key (8 bytes)
        t0 = time.perf_counter()
        session_key = get_random_bytes(8)

        # Step 2: Encrypt DES key with receiver's RSA public key
        enc_session_key = rsa_encrypt_bytes(session_key, be, bn)

        # Step 3: Encrypt message with DES session key
        iv = get_random_bytes(8)
        des = DES.new(session_key, DES.MODE_CBC, iv)
        enc_msg = des.encrypt(pad(msg.encode(), 8))

        # Step 4: Receiver decrypts session key with RSA private key
        dec_session_key = rsa_decrypt_bytes(enc_session_key, bd, bn)

        # Step 5: Receiver decrypts message with recovered DES key
        des2 = DES.new(dec_session_key, DES.MODE_CBC, iv)
        dec_msg = unpad(des2.decrypt(enc_msg), 8).decode()

        elapsed = time.perf_counter() - t0
        success = dec_msg == msg

        log_entry = (
            f"{'─'*70}\n"
            f"📤 {sender} → {receiver}\n"
            f"{'─'*70}\n"
            f"[1] Original Message    : {msg}\n\n"
            f"[2] DES Session Key     : {session_key.hex().upper()}  (random, 8 bytes)\n\n"
            f"[3] RSA-Encrypted Key   : {str(enc_session_key[:3])[:-1]}...]\n"
            f"    (RSA pub key of {receiver}: e={be}, n={bn})\n\n"
            f"[4] DES-Encrypted Msg   : {enc_msg.hex().upper()[:48]}...\n"
            f"    IV                  : {iv.hex().upper()}\n\n"
            f"[5] RSA-Decrypted Key   : {dec_session_key.hex().upper()}\n"
            f"    (using {receiver}'s RSA private key d={bd})\n\n"
            f"[6] Final Decrypted Msg : {dec_msg}\n\n"
            f"    {'✅ DELIVERY SUCCESS — E2E Encryption Verified!' if success else '❌ FAILED'}\n"
            f"    ⏱ Total time: {elapsed*1000:.2f} ms\n\n"
        )

        self.send_log.insert("end", log_entry)
        self.send_log.see("end")

        self.messages.append({
            "sender": sender, "receiver": receiver,
            "plaintext": msg, "ciphertext": enc_msg.hex().upper()[:32],
            "session_key": session_key.hex().upper(),
            "time": elapsed * 1000
        })
        self._update_message_log()

    def _clear_log(self):
        self.send_log.delete("1.0", "end")

    # ──────── Tab 3: Message Log ────────
    def _build_log_tab(self):
        f = self.frames[2]
        tk.Label(f, text="Message History", bg="#1e1e2e", fg="#89dceb",
                 font=("Courier", 11, "bold")).pack(pady=8)
        self.log_txt = self._stxt(f, 88, 32)
        self.log_txt.pack(padx=10, pady=5, fill="both", expand=True)
        self.log_txt.insert("end", "Messages will appear here after sending...\n")

    def _update_message_log(self):
        self.log_txt.delete("1.0", "end")
        self.log_txt.insert("end", f"{'='*70}\nSECURE MESSAGE LOG ({len(self.messages)} messages)\n{'='*70}\n\n")
        for i, m in enumerate(self.messages, 1):
            self.log_txt.insert("end",
                f"Msg #{i}: {m['sender']} → {m['receiver']}\n"
                f"  Plaintext   : {m['plaintext'][:50]}{'...' if len(m['plaintext'])>50 else ''}\n"
                f"  Ciphertext  : {m['ciphertext']}...\n"
                f"  Session Key : {m['session_key']}\n"
                f"  ⏱ Time      : {m['time']:.2f} ms\n\n"
            )

    # ──────── Tab 4: Protocol Flow ────────
    def _build_flow_tab(self):
        f = self.frames[3]
        txt = self._stxt(f, 88, 35)
        txt.pack(padx=10, pady=15, fill="both", expand=True)
        flow = """
HYBRID ENCRYPTION PROTOCOL — DES + RSA END-TO-END ENCRYPTION
══════════════════════════════════════════════════════════════

WHY HYBRID?
───────────
  • RSA is slow for large data (O(n³) for modular exponentiation)
  • DES/AES is fast but needs a secure key exchange channel
  • Hybrid uses RSA for KEY EXCHANGE and DES for DATA ENCRYPTION
  → Best of both worlds: security + performance

PROTOCOL STEPS (Alice → Bob):
───────────────────────────────

  SETUP PHASE:
  ┌─────────────────────────────────────────────────────┐
  │ 1. Alice generates RSA key pair (e_A, d_A, n_A)     │
  │ 2. Bob   generates RSA key pair (e_B, d_B, n_B)     │
  │ 3. Alice publishes public key (e_A, n_A)             │
  │ 4. Bob   publishes public key (e_B, n_B)             │
  └─────────────────────────────────────────────────────┘

  SENDING PHASE (each message):
  ┌─────────────────────────────────────────────────────┐
  │ Step 1: Generate random DES session key K_s (64-bit) │
  │ Step 2: Encrypt K_s using Bob's RSA public key:      │
  │         EK = RSA_Encrypt(K_s, e_B, n_B)             │
  │ Step 3: Encrypt message M using DES:                 │
  │         EM = DES_CBC_Encrypt(M, K_s, IV)             │
  │ Step 4: Transmit {EK, EM, IV} to Bob                 │
  └─────────────────────────────────────────────────────┘

  RECEIVING PHASE (Bob decrypts):
  ┌─────────────────────────────────────────────────────┐
  │ Step 5: Recover session key using RSA private key:   │
  │         K_s = RSA_Decrypt(EK, d_B, n_B)             │
  │ Step 6: Decrypt message:                             │
  │         M = DES_CBC_Decrypt(EM, K_s, IV)            │
  └─────────────────────────────────────────────────────┘

SECURITY PROPERTIES:
────────────────────
  ✓ Confidentiality : Only Bob can decrypt (only he has d_B)
  ✓ Session keys    : Fresh K_s per message (no key reuse)
  ✓ Eavesdropper    : Sees EK and EM but cannot decrypt either
  ✓ Key distribution: RSA solves the key exchange problem
  ✓ Performance     : DES encrypts bulk data efficiently

REAL-WORLD COMPARISON (TLS 1.2):
──────────────────────────────────
  This project:   RSA (key exchange) + DES (data encryption)
  TLS 1.2:        RSA/ECDHE (key exchange) + AES-GCM (data)
  TLS 1.3:        ECDHE only (key exchange) + AES-GCM (data)
  Signal App:     X3DH + Double Ratchet + AES-256

KNOWN LIMITATIONS OF THIS DEMO:
─────────────────────────────────
  ⚠ DES has 56-bit key — prefer AES in production
  ⚠ No authentication (no digital signature)
  ⚠ RSA PKCS#1 padding not implemented (textbook RSA)
  ⚠ For real E2E: use Signal Protocol or TLS 1.3
        """
        txt.insert("end", flow)
        txt.config(state="disabled")


if __name__ == "__main__":
    root = tk.Tk()
    app = SecureMessagingApp(root)
    root.mainloop()
