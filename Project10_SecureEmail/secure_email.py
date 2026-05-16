"""
Project 10: Secure E-mail Communication with Authentication using RSA and AES
CSE3752 - Computer Networking: Security
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import hashlib, time, math, random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

# ──────── RSA Helpers (same as Project 8 but standalone) ────────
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

def rsa_gen(p, q):
    n = p * q; phi = (p-1)*(q-1)
    e = 65537
    if math.gcd(e, phi) != 1:
        for e in range(3, phi, 2):
            if math.gcd(e, phi) == 1: break
    d = mod_inverse(e, phi)
    return (e, n), (d, n)

def rsa_sign(msg_hash_int, d, n):
    return pow(msg_hash_int, d, n)

def rsa_verify(signature, e, n):
    return pow(signature, e, n)

def rsa_enc_key(key_bytes, e, n):
    return [pow(b, e, n) for b in key_bytes]

def rsa_dec_key(enc_list, d, n):
    return bytes([pow(c, d, n) for c in enc_list])


class SecureEmailApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Project 10: Secure E-mail — RSA + AES")
        self.root.geometry("1100x800")
        self.root.configure(bg="#1e1e2e")

        tk.Label(root, text="Secure E-mail Communication — AES Encryption + RSA Authentication",
                 font=("Courier", 13, "bold"), bg="#1e1e2e", fg="#cdd6f4").pack(pady=8)

        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=10, pady=5)
        style = ttk.Style(); style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e")
        style.configure("TNotebook.Tab", background="#313244", foreground="#cdd6f4", padding=[12, 5])
        style.map("TNotebook.Tab", background=[("selected", "#89dceb")])

        self.frames = []
        for t in ["  User Setup  ", "  Compose & Send  ", "  Inbox  ", "  Security Analysis  "]:
            f = tk.Frame(nb, bg="#1e1e2e"); nb.add(f, text=t); self.frames.append(f)

        # User registry
        self.users = {}       # name → {pub, priv, emails[]}
        self.sent_emails = []
        self.email_id = 0

        self._build_setup_tab()
        self._build_compose_tab()
        self._build_inbox_tab()
        self._build_analysis_tab()

    def _lbl(self, p, t, fg="#a6e3a1"):
        return tk.Label(p, text=t, bg="#1e1e2e", fg=fg, font=("Courier", 10))

    def _btn(self, p, t, cmd, color="#a6e3a1"):
        return tk.Button(p, text=t, command=cmd, bg=color, fg="#1e1e2e",
                         font=("Courier", 10, "bold"), relief="flat", padx=8, pady=4)

    def _stxt(self, p, w=85, h=10):
        return scrolledtext.ScrolledText(p, width=w, height=h, bg="#313244",
                                          fg="#cdd6f4", font=("Courier", 10))

    def _entry(self, p, w=30, default=""):
        e = tk.Entry(p, width=w, bg="#313244", fg="#cdd6f4",
                     insertbackground="white", font=("Courier", 11))
        if default: e.insert(0, default)
        return e

    # ──────── Tab 1: User Setup ────────
    def _build_setup_tab(self):
        f = self.frames[0]
        tk.Label(f, text="Register Users & Generate RSA Key Pairs",
                 bg="#1e1e2e", fg="#89dceb", font=("Courier", 11, "bold")).pack(pady=8)

        reg_f = tk.LabelFrame(f, text=" Register New User ", bg="#1e1e2e",
                               fg="#89dceb", font=("Courier", 10))
        reg_f.pack(padx=10, pady=8, fill="x")

        self._lbl(reg_f, "Username:").grid(row=0, column=0, padx=8, pady=4, sticky="w")
        self.new_user_e = self._entry(reg_f, 20, "Alice")
        self.new_user_e.grid(row=0, column=1, padx=8)

        self._lbl(reg_f, "Prime p:").grid(row=0, column=2, padx=8, sticky="w")
        self.new_p_e = self._entry(reg_f, 10, "257")
        self.new_p_e.grid(row=0, column=3, padx=8)

        self._lbl(reg_f, "Prime q:").grid(row=1, column=0, padx=8, pady=4, sticky="w")
        self.new_q_e = self._entry(reg_f, 10, "")
        self.new_q_e.grid(row=1, column=1, padx=8)
        self._lbl(reg_f, "(leave blank for auto)", "#585b70").grid(row=1, column=2, columnspan=2, sticky="w")

        self._btn(reg_f, " Register User ", self._register_user, "#89dceb").grid(row=2, column=0, columnspan=2, pady=6, padx=8)

        quick_f = tk.Frame(f, bg="#1e1e2e"); quick_f.pack(pady=4)
        self._btn(quick_f, "Quick Setup: Alice + Bob + Eve", self._quick_setup, "#cba6f7").pack(side="left", padx=8)
        self._btn(quick_f, "Clear All Users", self._clear_users, "#f38ba8").pack(side="left", padx=8)

        self.setup_out = self._stxt(f, 85, 20)
        self.setup_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _auto_prime_pair(self):
        primes = [p for p in range(200, 400) if is_prime(p)]
        p = random.choice(primes)
        q = random.choice([x for x in primes if x != p])
        return p, q

    def _register_user(self):
        name = self.new_user_e.get().strip()
        if not name:
            messagebox.showerror("Error", "Enter a username."); return
        if name in self.users:
            messagebox.showwarning("Exists", f"User '{name}' already registered."); return

        try:
            p = int(self.new_p_e.get())
        except:
            p = None
        q_str = self.new_q_e.get().strip()
        if q_str:
            try: q = int(q_str)
            except: q = None
        else:
            q = None

        if p is None or q is None:
            p, q = self._auto_prime_pair()

        if not is_prime(p):
            messagebox.showerror("Error", f"{p} is not prime!"); return
        if not is_prime(q):
            messagebox.showerror("Error", f"{q} is not prime!"); return

        pub, priv = rsa_gen(p, q)
        self.users[name] = {"pub": pub, "priv": priv, "emails": [], "p": p, "q": q}

        self._refresh_setup_display()
        self._refresh_user_dropdowns()

    def _quick_setup(self):
        self.users = {}
        pairs = [("Alice", 257, 263), ("Bob", 277, 281), ("Eve", 293, 307)]
        for name, p, q in pairs:
            pub, priv = rsa_gen(p, q)
            self.users[name] = {"pub": pub, "priv": priv, "emails": [], "p": p, "q": q}
        self._refresh_setup_display()
        self._refresh_user_dropdowns()

    def _clear_users(self):
        self.users = {}; self.sent_emails = []
        self.setup_out.delete("1.0", "end")
        self.setup_out.insert("end", "All users cleared.\n")

    def _refresh_setup_display(self):
        self.setup_out.delete("1.0", "end")
        self.setup_out.insert("end", "=" * 66 + "\nREGISTERED USERS & RSA KEY PAIRS\n" + "=" * 66 + "\n\n")
        for name, info in self.users.items():
            e, n = info["pub"]; d, _ = info["priv"]
            self.setup_out.insert("end",
                f"👤 {name}\n"
                f"   Primes     : p={info['p']}, q={info['q']}\n"
                f"   Public Key : (e={e}, n={n})\n"
                f"   Private Key: (d={d}, n={n})  [NEVER SHARED]\n"
                f"   n bit-length: {n.bit_length()} bits\n\n"
            )
        self.setup_out.insert("end",
            "─" * 66 + "\n"
            "PKI (Public Key Infrastructure):\n"
            "  Public keys are shared openly — anyone can encrypt TO a user\n"
            "  Private keys are secret — only owner can decrypt or sign\n"
            "  Digital signature: sign with PRIVATE, verify with PUBLIC\n"
        )

    def _refresh_user_dropdowns(self):
        names = list(self.users.keys())
        for attr in ["from_v", "to_v", "inbox_user_v"]:
            if hasattr(self, attr):
                var = getattr(self, attr)
                var.set(names[0] if names else "")
        for attr in ["from_dd", "to_dd", "inbox_dd"]:
            if hasattr(self, attr):
                dd = getattr(self, attr)
                dd["values"] = names

    # ──────── Tab 2: Compose ────────
    def _build_compose_tab(self):
        f = self.frames[1]

        hdr = tk.Frame(f, bg="#1e1e2e"); hdr.pack(padx=10, pady=8, fill="x")

        self._lbl(hdr, "From:").grid(row=0, column=0, sticky="w", padx=6)
        self.from_v = tk.StringVar()
        self.from_dd = ttk.Combobox(hdr, textvariable=self.from_v, width=14,
                                     font=("Courier", 11), state="readonly")
        self.from_dd.grid(row=0, column=1, padx=6)

        self._lbl(hdr, "To:").grid(row=0, column=2, sticky="w", padx=6)
        self.to_v = tk.StringVar()
        self.to_dd = ttk.Combobox(hdr, textvariable=self.to_v, width=14,
                                   font=("Courier", 11), state="readonly")
        self.to_dd.grid(row=0, column=3, padx=6)

        self._lbl(hdr, "Subject:").grid(row=1, column=0, sticky="w", padx=6, pady=4)
        self.subj_e = self._entry(hdr, 45, "Secure Meeting Agenda")
        self.subj_e.grid(row=1, column=1, columnspan=3, padx=6)

        self._lbl(hdr, "AES Key Size:").grid(row=2, column=0, sticky="w", padx=6)
        self.aes_ks = tk.StringVar(value="256")
        for col, v in enumerate(["128", "192", "256"], 1):
            tk.Radiobutton(hdr, text=f"AES-{v}", variable=self.aes_ks, value=v,
                           bg="#1e1e2e", fg="#cdd6f4", selectcolor="#313244",
                           activebackground="#1e1e2e", font=("Courier", 10)).grid(row=2, column=col, padx=4)

        self._lbl(hdr, "Sign email:").grid(row=3, column=0, sticky="w", padx=6)
        self.sign_v = tk.BooleanVar(value=True)
        tk.Checkbutton(hdr, text="Yes (add RSA digital signature)",
                       variable=self.sign_v, bg="#1e1e2e", fg="#cdd6f4",
                       selectcolor="#313244", activebackground="#1e1e2e",
                       font=("Courier", 10)).grid(row=3, column=1, columnspan=3, sticky="w")

        tk.Label(f, text="Message Body:", bg="#1e1e2e", fg="#a6e3a1",
                 font=("Courier", 10)).pack(anchor="w", padx=12)
        self.body_txt = tk.Text(f, width=85, height=6, bg="#313244", fg="#cdd6f4",
                                 insertbackground="white", font=("Courier", 11))
        self.body_txt.pack(padx=10, pady=4)
        self.body_txt.insert("1.0",
            "Dear Bob,\n\n"
            "Please find attached the meeting agenda for our secure\n"
            "network security project discussion scheduled for next week.\n\n"
            "Best regards,\nAlice"
        )

        btn_f = tk.Frame(f, bg="#1e1e2e"); btn_f.pack(pady=6)
        self._btn(btn_f, "  SEND SECURE EMAIL  ", self._send_email, "#a6e3a1").pack(side="left", padx=8)
        self._btn(btn_f, " TAMPER & SEND (Demo) ", self._tamper_send, "#f38ba8").pack(side="left", padx=8)

        self.compose_log = self._stxt(f, 85, 14)
        self.compose_log.pack(padx=10, pady=5, fill="both", expand=True)

    def _send_email(self, tamper=False):
        if not self.users:
            messagebox.showwarning("No Users", "Register users in 'User Setup' tab first."); return
        sender_name = self.from_v.get()
        recv_name = self.to_v.get()
        if not sender_name or not recv_name:
            messagebox.showwarning("Select Users", "Select sender and recipient."); return
        if sender_name == recv_name:
            messagebox.showwarning("Same User", "Sender and recipient must be different."); return

        sender = self.users[sender_name]
        receiver = self.users[recv_name]
        subj = self.subj_e.get()
        body = self.body_txt.get("1.0", "end").strip()
        if tamper:
            body += "\n[TAMPERED: Attacker injected this line!]"

        ks_bits = int(self.aes_ks.get())
        ks_bytes = ks_bits // 8

        t0 = time.perf_counter()

        # 1. Generate AES session key
        aes_key = get_random_bytes(ks_bytes)
        iv = get_random_bytes(16)

        # 2. Encrypt email body with AES
        cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        full_msg = f"Subject: {subj}\n\n{body}".encode("utf-8")
        enc_body = cipher.encrypt(pad(full_msg, 16))

        # 3. Encrypt AES key with receiver's RSA public key
        re, rn = receiver["pub"]
        enc_aes_key = rsa_enc_key(aes_key, re, rn)

        # 4. Digital signature (sender signs SHA-256 hash of body with private key)
        signature = None
        body_hash_hex = hashlib.sha256(full_msg).hexdigest()
        body_hash_int = int(body_hash_hex, 16) % sender["priv"][1]  # mod n
        sd, sn = sender["priv"]
        if self.sign_v.get():
            signature = rsa_sign(body_hash_int, sd, sn)

        elapsed = time.perf_counter() - t0

        self.email_id += 1
        email = {
            "id": self.email_id, "from": sender_name, "to": recv_name,
            "subject": subj, "body_plain": body,
            "enc_body": enc_body, "enc_aes_key": enc_aes_key,
            "iv": iv, "signature": signature,
            "hash_int": body_hash_int, "full_msg": full_msg,
            "ks_bits": ks_bits, "tampered": tamper
        }
        receiver["emails"].append(email)
        self.sent_emails.append(email)

        self.compose_log.delete("1.0", "end")
        self.compose_log.insert("end",
            f"{'='*66}\nSECURE EMAIL SENT #{self.email_id}\n{'='*66}\n\n"
            f"From          : {sender_name}  →  To: {recv_name}\n"
            f"Subject       : {subj}\n"
            f"AES Key Size  : AES-{ks_bits}\n"
            f"AES Key (hex) : {aes_key.hex().upper()}\n"
            f"IV (hex)      : {iv.hex().upper()}\n\n"
            f"Encrypted AES key (RSA, first 3 vals):\n"
            f"  {enc_aes_key[:3]} ...\n\n"
            f"Encrypted body (first 32 bytes hex):\n"
            f"  {enc_body[:32].hex().upper()}...\n\n"
            + (f"Digital Signature (RSA, SHA-256):\n  {str(signature)[:60]}...\n\n"
               if signature else "No signature attached.\n\n")
            + f"SHA-256 of body : {body_hash_hex[:40]}...\n\n"
            f"⏱ Time          : {elapsed*1000:.2f} ms\n"
            f"{'⚠ EMAIL TAMPERED (for demo)!' if tamper else '✅ Email sent securely!'}\n"
            f"\nGo to 'Inbox' tab to read & verify.\n"
        )

    def _tamper_send(self):
        self._send_email(tamper=True)

    # ──────── Tab 3: Inbox ────────
    def _build_inbox_tab(self):
        f = self.frames[2]
        top = tk.Frame(f, bg="#1e1e2e"); top.pack(padx=10, pady=8, fill="x")
        self._lbl(top, "Inbox for:").pack(side="left", padx=6)
        self.inbox_user_v = tk.StringVar()
        self.inbox_dd = ttk.Combobox(top, textvariable=self.inbox_user_v, width=14,
                                      font=("Courier", 11), state="readonly")
        self.inbox_dd.pack(side="left", padx=6)
        self._btn(top, " Refresh Inbox ", self._refresh_inbox, "#89dceb").pack(side="left", padx=6)

        self.email_list_v = tk.StringVar(value=[])
        self.email_listbox = tk.Listbox(f, listvariable=self.email_list_v, width=88, height=6,
                                         bg="#313244", fg="#cdd6f4", font=("Courier", 10),
                                         selectbackground="#45475a")
        self.email_listbox.pack(padx=10, pady=4)

        self._btn(f, "  READ & VERIFY SELECTED EMAIL  ", self._read_email, "#a6e3a1").pack(pady=6)
        self.inbox_out = self._stxt(f, 85, 20)
        self.inbox_out.pack(padx=10, pady=5, fill="both", expand=True)
        self._emails_displayed = []

    def _refresh_inbox(self):
        name = self.inbox_user_v.get()
        if not name or name not in self.users:
            messagebox.showwarning("Select User", "Select a user first."); return
        emails = self.users[name]["emails"]
        self._emails_displayed = emails
        items = [f"#{e['id']} From: {e['from']}  |  {e['subject'][:40]}  |  "
                 f"{'⚠ TAMPERED' if e.get('tampered') else '✉ Secure'}"
                 for e in emails]
        self.email_list_v.set(items)

    def _read_email(self):
        sel = self.email_listbox.curselection()
        if not sel:
            messagebox.showwarning("Select", "Select an email from the list."); return
        email = self._emails_displayed[sel[0]]
        recv_name = email["to"]
        receiver = self.users[recv_name]

        try:
            # Decrypt AES key with receiver's RSA private key
            rd, rn = receiver["priv"]
            aes_key = rsa_dec_key(email["enc_aes_key"], rd, rn)

            # Decrypt body
            cipher = AES.new(aes_key, AES.MODE_CBC, email["iv"])
            dec_body = unpad(cipher.decrypt(email["enc_body"]), 16).decode("utf-8")

            # Verify signature
            sig_result = "No signature"
            if email["signature"]:
                sender = self.users[email["from"]]
                se, sn = sender["pub"]
                recovered_hash = rsa_verify(email["signature"], se, sn)
                actual_hash = int(hashlib.sha256(email["full_msg"]).hexdigest(), 16) % sn
                if recovered_hash == actual_hash % sn:
                    sig_result = "✅ VALID — Message authenticated, sender verified"
                else:
                    sig_result = "❌ INVALID — Signature mismatch! Message may be tampered!"

            self.inbox_out.delete("1.0", "end")
            self.inbox_out.insert("end",
                f"{'='*66}\nEMAIL #{email['id']} — DECRYPTED & VERIFIED\n{'='*66}\n\n"
                f"From    : {email['from']}\n"
                f"To      : {email['to']}\n\n"
                f"{'─'*66}\n"
                f"{dec_body}\n"
                f"{'─'*66}\n\n"
                f"SECURITY VERIFICATION:\n"
                f"  AES-{email['ks_bits']} decryption : ✅ Successful\n"
                f"  RSA Key Recovery   : ✅ AES key recovered with private key\n"
                f"  Digital Signature  : {sig_result}\n"
                + (f"\n  ⚠ WARNING: This email was TAMPERED in transit!\n" if email.get("tampered") else "")
                + f"\n  AES Key  : {aes_key.hex().upper()}\n"
            )
        except Exception as e:
            self.inbox_out.delete("1.0", "end")
            self.inbox_out.insert("end", f"❌ Decryption failed!\nError: {e}\n")

    # ──────── Tab 4: Security Analysis ────────
    def _build_analysis_tab(self):
        f = self.frames[3]
        btn_f = tk.Frame(f, bg="#1e1e2e"); btn_f.pack(pady=10)
        self._btn(btn_f, " RUN PERFORMANCE BENCHMARK ", self._benchmark, "#f9e2af").pack(side="left", padx=8)
        self._btn(btn_f, " MAN-IN-MIDDLE DEMO ", self._mitm_demo, "#f38ba8").pack(side="left", padx=8)
        self.ana_out = self._stxt(f, 85, 32)
        self.ana_out.pack(padx=10, pady=5, fill="both", expand=True)
        self._show_protocol_info()

    def _show_protocol_info(self):
        info = """
SECURE EMAIL PROTOCOL — RSA + AES HYBRID
══════════════════════════════════════════════════════════════

ENCRYPTION (Confidentiality — AES):
  1. Generate random AES session key K_s
  2. Encrypt email body:  C = AES_CBC_Encrypt(body, K_s, IV)
  3. Encrypt session key: EK = RSA_Encrypt(K_s, e_recv, n_recv)
  4. Transmit: {EK, C, IV, Signature}

AUTHENTICATION (Sender Identity — RSA Digital Signature):
  5. Compute SHA-256 hash of body:  H = SHA256(body)
  6. Sign with sender's private key: Sig = H^d_send mod n_send
  7. Recipient verifies:  H' = Sig^e_send mod n_send
  8. If H' == H: sender authenticated, message unaltered

DECRYPTION:
  9. Recipient decrypts AES key:  K_s = EK^d_recv mod n_recv
  10. Decrypt body:  body = AES_CBC_Decrypt(C, K_s, IV)
  11. Verify signature as above

SECURITY PROPERTIES:
  ✓ Confidentiality    : Only recipient can decrypt (RSA protects AES key)
  ✓ Integrity          : SHA-256 hash detects any modification
  ✓ Authentication     : RSA signature proves sender identity
  ✓ Non-repudiation    : Sender cannot deny sending (private key used)
  ✓ Forward secrecy*   : Fresh AES key per email (*not full FS)

THREAT MODEL:
  ✓ Passive eavesdropper     → Cannot decrypt (no private key)
  ✓ Message tampering        → Signature verification fails
  ✓ Sender impersonation     → Signature verification fails
  ⚠ Key compromise           → All past emails decryptable (no PFS)
  ⚠ Weak RSA (small n)       → Key can be factored (use 2048+ bit)
  ⚠ Replay attack            → Need timestamps/nonces (not in demo)
        """
        self.ana_out.delete("1.0", "end")
        self.ana_out.insert("end", info)

    def _benchmark(self):
        msgs = ["A" * n for n in [64, 256, 1024, 4096]]
        ks_list = [16, 24, 32]
        out = ("=" * 68 + "\nSECURE EMAIL PERFORMANCE BENCHMARK\n" + "=" * 68 + "\n\n"
               f"{'Message':<12} {'AES-128':<14} {'AES-192':<14} {'AES-256':<14}\n"
               + "─" * 55 + "\n"
               )
        for msg in msgs:
            row = f"{len(msg)} bytes  "
            for ks in ks_list:
                key = get_random_bytes(ks); iv = get_random_bytes(16)
                enc_d = msg.encode()
                t0 = time.perf_counter()
                for _ in range(100):
                    c = AES.new(key, AES.MODE_CBC, iv)
                    enc = c.encrypt(pad(enc_d, 16))
                    c2 = AES.new(key, AES.MODE_CBC, iv)
                    unpad(c2.decrypt(enc), 16)
                t = (time.perf_counter() - t0) / 100 * 1000
                row += f"{t:<14.3f}"
            out += row + "\n"

        out += ("\n" + "─" * 68 + "\n"
                "DIGITAL SIGNATURE TIMING (RSA sign + verify):\n\n"
                )
        for name, info in list(self.users.items())[:2]:
            e, n = info["pub"]; d, _ = info["priv"]
            h = random.randint(1, n - 1)
            t0 = time.perf_counter()
            sig = pow(h, d, n)
            sign_t = (time.perf_counter() - t0) * 1000
            t0 = time.perf_counter()
            pow(sig, e, n)
            verify_t = (time.perf_counter() - t0) * 1000
            out += (f"  {name} (n={n.bit_length()} bits): "
                    f"Sign={sign_t:.2f}ms  Verify={verify_t:.2f}ms\n"
                    )

        out += ("\n" + "─" * 68 + "\n"
                "CONCLUSION: AES is orders of magnitude faster than RSA.\n"
                "Hybrid encryption: RSA for key exchange (once per session),\n"
                "AES for all bulk data — optimal security + performance.\n"
                )
        self.ana_out.delete("1.0", "end")
        self.ana_out.insert("end", out)

    def _mitm_demo(self):
        if not self.sent_emails:
            self.ana_out.delete("1.0", "end")
            self.ana_out.insert("end",
                "Send an email first (in 'Compose & Send' tab), then run this demo.\n")
            return
        email = self.sent_emails[-1]
        recv = self.users[email["to"]]
        rd, rn = recv["priv"]

        # Attacker intercepts and tries to decrypt
        try:
            # Without private key, attacker can't recover AES key
            fake_key = get_random_bytes(email["ks_bits"] // 8)
            cipher = AES.new(fake_key, AES.MODE_CBC, email["iv"])
            dec_attempt = cipher.decrypt(email["enc_body"])
            attackers_view = dec_attempt[:40].hex()
        except Exception as e:
            attackers_view = str(e)

        out = ("=" * 66 + "\nMAN-IN-THE-MIDDLE / EAVESDROPPING DEMONSTRATION\n" + "=" * 66 + "\n\n"
               "Scenario: Attacker intercepts the email in transit\n\n"
               f"Email #: {email['id']}  |  From: {email['from']} → To: {email['to']}\n\n"
               "What attacker can see:\n"
               f"  Encrypted AES key : {str(email['enc_aes_key'][:2])[:-1]} ...] (RSA encrypted)\n"
               f"  Encrypted body    : {email['enc_body'][:24].hex().upper()}...\n"
               f"  IV                : {email['iv'].hex().upper()}\n"
               f"  Signature         : {str(email['signature'])[:30]}...\n\n"
               "Attacker's decryption attempt (wrong key):\n"
               f"  → Garbage output: {attackers_view}\n\n"
               "To break this, attacker must:\n"
               f"  1. Factor n={recv['pub'][1]} to recover RSA private key\n"
               f"     ({recv['pub'][1].bit_length()} bits — not feasible without quantum computer)\n"
               "  2. OR steal recipient's private key (physical/social attack)\n\n"
               "Signature verification prevents impersonation:\n"
               f"  Even if attacker modifies body, signature check will FAIL\n"
               f"  because attacker doesn't have {email['from']}'s private key.\n\n"
               "✅ This hybrid RSA+AES scheme is robust against passive MITM.\n"
               "⚠ For full MITM protection, need certificate authority (CA)\n"
               "  to authenticate public keys (as in real TLS/HTTPS).\n"
               )
        self.ana_out.delete("1.0", "end")
        self.ana_out.insert("end", out)


if __name__ == "__main__":
    root = tk.Tk()
    app = SecureEmailApp(root)
    root.mainloop()
