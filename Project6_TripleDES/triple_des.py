"""
Project 6: Secure Message Encryption and Decryption using Triple DES (3DES)
CSE3752 - Computer Networking: Security
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import time
from Crypto.Cipher import DES3, DES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import os

class TripleDESApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Project 6: Triple DES (3DES) Secure Messaging")
        self.root.geometry("960x720")
        self.root.configure(bg="#1e1e2e")

        tk.Label(root, text="Triple DES (3DES) — Secure Message Encryption & Decryption",
                 font=("Courier", 13, "bold"), bg="#1e1e2e", fg="#cdd6f4").pack(pady=8)

        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=10, pady=5)
        style = ttk.Style(); style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e")
        style.configure("TNotebook.Tab", background="#313244", foreground="#cdd6f4", padding=[12, 5])
        style.map("TNotebook.Tab", background=[("selected", "#f38ba8")])

        self.frames = []
        for t in ["  Encrypt / Decrypt  ", "  Key Management  ", "  3DES vs DES vs AES  "]:
            f = tk.Frame(nb, bg="#1e1e2e"); nb.add(f, text=t); self.frames.append(f)

        self.current_key = None
        self.current_iv = None
        self.last_ciphertext = None

        self._build_enc_tab()
        self._build_key_tab()
        self._build_compare_tab()

    def _lbl(self, p, t, fg="#a6e3a1"):
        return tk.Label(p, text=t, bg="#1e1e2e", fg=fg, font=("Courier", 10))

    def _btn(self, p, t, cmd, color="#a6e3a1"):
        return tk.Button(p, text=t, command=cmd, bg=color, fg="#1e1e2e",
                         font=("Courier", 10, "bold"), relief="flat", padx=8, pady=4)

    def _stxt(self, p, h=10):
        return scrolledtext.ScrolledText(p, width=82, height=h, bg="#313244",
                                          fg="#cdd6f4", font=("Courier", 10))

    def _entry(self, p, w=50):
        return tk.Entry(p, width=w, bg="#313244", fg="#cdd6f4",
                        insertbackground="white", font=("Courier", 11))

    # ──────── 3DES Operations ────────
    def tdes_encrypt(self, plaintext, key_hex):
        key = bytes.fromhex(key_hex)
        # DES3 requires 16 or 24 byte key
        if len(key) == 16:
            key = key + key[:8]  # make 24-byte (EDE2 → EDE3)
        iv = get_random_bytes(8)
        cipher = DES3.new(key, DES3.MODE_CBC, iv)
        padded = pad(plaintext.encode("utf-8"), 8)
        encrypted = cipher.encrypt(padded)
        return encrypted.hex().upper(), iv.hex().upper()

    def tdes_decrypt(self, ciphertext_hex, key_hex, iv_hex):
        key = bytes.fromhex(key_hex)
        if len(key) == 16:
            key = key + key[:8]
        iv = bytes.fromhex(iv_hex)
        cipher = DES3.new(key, DES3.MODE_CBC, iv)
        decrypted_padded = cipher.decrypt(bytes.fromhex(ciphertext_hex))
        decrypted = unpad(decrypted_padded, 8)
        return decrypted.decode("utf-8")

    # ──────── Tab 1 ────────
    def _build_enc_tab(self):
        f = self.frames[0]

        # Key area
        key_frame = tk.LabelFrame(f, text=" Key Setup ", bg="#1e1e2e", fg="#cba6f7",
                                   font=("Courier", 10))
        key_frame.pack(padx=10, pady=8, fill="x")

        self._lbl(key_frame, "3DES Key (48 hex chars = 24 bytes):").grid(row=0, column=0, padx=8, sticky="w")
        self.key_var = tk.StringVar(value="0123456789ABCDEFFEDCBA9876543210FEDCBA9876543210")
        self.key_e = tk.Entry(key_frame, textvariable=self.key_var, width=52,
                               bg="#313244", fg="#a6e3a1", insertbackground="white",
                               font=("Courier", 10))
        self.key_e.grid(row=0, column=1, padx=8)
        self._btn(key_frame, "New Random Key", self._gen_key, "#f9e2af").grid(row=0, column=2, padx=4)

        self._lbl(key_frame, "Mode:", "#cdd6f4").grid(row=1, column=0, padx=8, sticky="w")
        self.mode_v = tk.StringVar(value="EDE3")
        for col, (val, lbl) in enumerate([("EDE3", "EDE3 (3 keys, 192-bit)"), ("EDE2", "EDE2 (2 keys, 128-bit)")]):
            tk.Radiobutton(key_frame, text=lbl, variable=self.mode_v, value=val,
                           bg="#1e1e2e", fg="#cdd6f4", selectcolor="#313244",
                           activebackground="#1e1e2e", font=("Courier", 10)).grid(row=1, column=col+1, padx=4)

        # Message area
        msg_frame = tk.LabelFrame(f, text=" Message ", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10))
        msg_frame.pack(padx=10, pady=5, fill="x")

        self._lbl(msg_frame, "Plaintext:").grid(row=0, column=0, padx=8, pady=4, sticky="w")
        self.pt_txt = tk.Text(msg_frame, width=65, height=4, bg="#313244", fg="#cdd6f4",
                               insertbackground="white", font=("Courier", 11))
        self.pt_txt.grid(row=0, column=1, padx=8, pady=4)
        self.pt_txt.insert("1.0", "This is a confidential message encrypted using Triple DES!")

        # Buttons
        btn_frame = tk.Frame(f, bg="#1e1e2e"); btn_frame.pack(pady=6)
        self._btn(btn_frame, "  ENCRYPT  ", self._encrypt, "#a6e3a1").pack(side="left", padx=8)
        self._btn(btn_frame, "  DECRYPT  ", self._decrypt, "#f38ba8").pack(side="left", padx=8)
        self._btn(btn_frame, "  CLEAR  ", self._clear, "#313244").pack(side="left", padx=8)

        # Output
        out_frame = tk.LabelFrame(f, text=" Output ", bg="#1e1e2e", fg="#89dceb", font=("Courier", 10))
        out_frame.pack(padx=10, pady=5, fill="both", expand=True)
        self.out_txt = self._stxt(out_frame, 12)
        self.out_txt.pack(padx=5, pady=5, fill="both", expand=True)

    def _gen_key(self):
        k = get_random_bytes(24).hex().upper()
        self.key_var.set(k)

    def _encrypt(self):
        key = self.key_var.get().strip()
        pt = self.pt_txt.get("1.0", "end").strip()
        if not pt:
            messagebox.showwarning("Warning", "Enter a message to encrypt."); return
        if len(key) not in [32, 48]:
            messagebox.showerror("Key Error", "Key must be 32 (EDE2) or 48 (EDE3) hex characters."); return

        try:
            t0 = time.perf_counter()
            ct, iv = self.tdes_encrypt(pt, key)
            elapsed = time.perf_counter() - t0
            self.last_ciphertext = ct
            self.current_iv = iv

            self.out_txt.delete("1.0", "end")
            self.out_txt.insert("end",
                f"{'='*62}\nENCRYPTION RESULT\n{'='*62}\n\n"
                f"Plaintext    : {pt}\n\n"
                f"Key (hex)    : {key}\n"
                f"IV (hex)     : {iv}\n"
                f"Algorithm    : Triple DES (3DES) CBC mode\n"
                f"Mode type    : {self.mode_v.get()} (Encrypt-Decrypt-Encrypt)\n\n"
                f"Ciphertext   : {ct}\n\n"
                f"Input bytes  : {len(pt.encode())} bytes\n"
                f"Output bytes : {len(bytes.fromhex(ct))} bytes\n"
                f"⏱ Time       : {elapsed*1000:.4f} ms\n\n"
                "Ciphertext stored. Click DECRYPT to verify.\n"
            )
        except Exception as e:
            messagebox.showerror("Encryption Error", str(e))

    def _decrypt(self):
        if not self.last_ciphertext:
            messagebox.showwarning("Warning", "Encrypt a message first."); return
        key = self.key_var.get().strip()

        try:
            t0 = time.perf_counter()
            dt = self.tdes_decrypt(self.last_ciphertext, key, self.current_iv)
            elapsed = time.perf_counter() - t0

            orig = self.pt_txt.get("1.0", "end").strip()
            match = orig == dt

            self.out_txt.insert("end",
                f"\n{'='*62}\nDECRYPTION RESULT\n{'='*62}\n\n"
                f"Ciphertext   : {self.last_ciphertext[:40]}...\n"
                f"IV           : {self.current_iv}\n\n"
                f"Decrypted    : {dt}\n"
                f"⏱ Time       : {elapsed*1000:.4f} ms\n\n"
                f"{'✅ MATCH — Decryption successful!' if match else '❌ MISMATCH — Check key!'}\n"
            )
        except Exception as e:
            self.out_txt.insert("end",
                f"\n❌ Decryption FAILED!\nError: {e}\n"
                "Wrong key → unable to decrypt.\n"
            )

    def _clear(self):
        self.out_txt.delete("1.0", "end")
        self.last_ciphertext = None
        self.current_iv = None

    # ──────── Tab 2 ────────
    def _build_key_tab(self):
        f = self.frames[1]
        tk.Label(f, text="3DES Key Management & Secure Handling",
                 bg="#1e1e2e", fg="#f38ba8", font=("Courier", 11, "bold")).pack(pady=10)

        btn_f = tk.Frame(f, bg="#1e1e2e"); btn_f.pack(pady=5)
        self._btn(btn_f, "Generate EDE3 Key", lambda: self._show_keygen("EDE3"), "#f38ba8").pack(side="left", padx=6)
        self._btn(btn_f, "Generate EDE2 Key", lambda: self._show_keygen("EDE2"), "#cba6f7").pack(side="left", padx=6)
        self._btn(btn_f, "Show Key Analysis", self._key_analysis, "#89dceb").pack(side="left", padx=6)

        self.key_out = self._stxt(f, 28)
        self.key_out.pack(padx=10, pady=10, fill="both", expand=True)

    def _show_keygen(self, mode):
        if mode == "EDE3":
            k1 = get_random_bytes(8).hex().upper()
            k2 = get_random_bytes(8).hex().upper()
            k3 = get_random_bytes(8).hex().upper()
            full_key = k1 + k2 + k3
            out = (f"3DES {mode} Key Generation\n" + "─" * 50 + "\n\n"
                   f"K1 (bytes 0-7)  : {k1}\n"
                   f"K2 (bytes 8-15) : {k2}\n"
                   f"K3 (bytes 16-23): {k3}\n\n"
                   f"Full Key (48 hex chars):\n{full_key}\n\n"
                   f"Encrypt step 1: DES_Encrypt(M, K1)\n"
                   f"Decrypt step 2: DES_Decrypt(E1, K2)\n"
                   f"Encrypt step 3: DES_Encrypt(D2, K3)\n\n"
                   f"Security: 112 effective bits (meet-in-the-middle)\n"
                   )
        else:
            k1 = get_random_bytes(8).hex().upper()
            k2 = get_random_bytes(8).hex().upper()
            full_key = k1 + k2
            out = (f"3DES {mode} Key Generation\n" + "─" * 50 + "\n\n"
                   f"K1 (bytes 0-7)  : {k1}\n"
                   f"K2 (bytes 8-15) : {k2}\n"
                   f"K3 = K1 (reuse) : {k1}\n\n"
                   f"Full Key (32 hex chars):\n{full_key}\n\n"
                   f"Encrypt step 1: DES_Encrypt(M, K1)\n"
                   f"Decrypt step 2: DES_Decrypt(E1, K2)\n"
                   f"Encrypt step 3: DES_Encrypt(D2, K1)\n\n"
                   f"Security: 80 effective bits\n"
                   )
        self.key_out.delete("1.0", "end")
        self.key_out.insert("end", out)

    def _key_analysis(self):
        out = ("=" * 60 + "\n3DES KEY ANALYSIS & SECURITY\n" + "=" * 60 + "\n\n"
               "KEY STRUCTURE:\n"
               "─────────────\n"
               "EDE3 (Encrypt-Decrypt-Encrypt with 3 different keys):\n"
               "  C = E_K3(D_K2(E_K1(M)))\n"
               "  Total key material: 168 bits (3 × 56 effective bits)\n"
               "  Effective security: ~112 bits (meet-in-the-middle)\n\n"
               "EDE2 (Encrypt-Decrypt-Encrypt with 2 keys, K3=K1):\n"
               "  C = E_K1(D_K2(E_K1(M)))\n"
               "  Total key material: 112 bits\n"
               "  Effective security: ~80 bits\n\n"
               "BACKWARD COMPATIBILITY:\n"
               "  When K1=K2=K3: 3DES degrades to DES (for legacy)\n\n"
               "SECURE KEY HANDLING RULES:\n"
               "─────────────────────────\n"
               "  1. Generate keys using cryptographically secure RNG\n"
               "  2. Never store keys in plain text — use secure key store\n"
               "  3. Use unique IV for every encryption operation\n"
               "  4. Rotate keys regularly (session keys, data-at-rest)\n"
               "  5. Never transmit keys over unencrypted channels\n"
               "  6. Use key derivation functions (PBKDF2/scrypt) if\n"
               "     deriving keys from passwords\n\n"
               "3DES STATUS:\n"
               "  ⚠ NIST deprecated 3DES in 2017 (NIST SP 800-131A)\n"
               "  ✓ Still found in legacy banking/ATM systems (ANSI X9.52)\n"
               "  ✓ AES should be used for all new implementations\n"
               "  ✓ Sweet32 attack affects 3DES (birthday attack on 64-bit block)\n"
               )
        self.key_out.delete("1.0", "end")
        self.key_out.insert("end", out)

    # ──────── Tab 3 ────────
    def _build_compare_tab(self):
        f = self.frames[2]
        tk.Label(f, text="Performance: 3DES vs DES vs AES", bg="#1e1e2e",
                 fg="#89dceb", font=("Courier", 11, "bold")).pack(pady=8)
        self._btn(f, "  RUN PERFORMANCE BENCHMARK  ", self._benchmark, "#89dceb").pack(pady=8)
        self.cmp_out = self._stxt(f, 28)
        self.cmp_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _benchmark(self):
        from Crypto.Cipher import AES
        msg_sizes = [64, 256, 1024, 4096, 16384]
        rounds = 50

        out = ("=" * 70 + "\nCRYPTOGRAPHY PERFORMANCE BENCHMARK\nDES vs 3DES (EDE3) vs AES\n" + "=" * 70 + "\n\n"
               f"{'Message Size':<16} {'DES (ms)':<14} {'3DES (ms)':<14} {'AES-128 (ms)':<16} {'AES-256 (ms)'}\n"
               + "─" * 70 + "\n"
               )

        for size in msg_sizes:
            msg = os.urandom(size)
            # DES
            k = get_random_bytes(8); iv = get_random_bytes(8)
            t0 = time.perf_counter()
            for _ in range(rounds):
                c = DES.new(k, DES.MODE_CBC, iv); c.encrypt(pad(msg, 8))
            des_t = (time.perf_counter() - t0) / rounds * 1000

            # 3DES
            k3 = get_random_bytes(24); iv3 = get_random_bytes(8)
            t0 = time.perf_counter()
            for _ in range(rounds):
                c = DES3.new(k3, DES3.MODE_CBC, iv3); c.encrypt(pad(msg, 8))
            tdes_t = (time.perf_counter() - t0) / rounds * 1000

            # AES-128
            ka = get_random_bytes(16); iva = get_random_bytes(16)
            t0 = time.perf_counter()
            for _ in range(rounds):
                c = AES.new(ka, AES.MODE_CBC, iva); c.encrypt(pad(msg, 16))
            aes128_t = (time.perf_counter() - t0) / rounds * 1000

            # AES-256
            ka2 = get_random_bytes(32)
            t0 = time.perf_counter()
            for _ in range(rounds):
                c = AES.new(ka2, AES.MODE_CBC, iva); c.encrypt(pad(msg, 16))
            aes256_t = (time.perf_counter() - t0) / rounds * 1000

            out += f"{size:<16} {des_t:<14.3f} {tdes_t:<14.3f} {aes128_t:<16.3f} {aes256_t:.3f}\n"

        out += ("\n" + "─" * 70 + "\n"
                f"{'Algorithm':<12} {'Key Bits':<12} {'Block':<8} {'Security':<14} {'Status'}\n"
                + "─" * 70 + "\n"
                f"{'DES':<12} {'56':<12} {'64-bit':<8} {'BROKEN':<14} Deprecated\n"
                f"{'3DES-EDE2':<12} {'80 eff':<12} {'64-bit':<8} {'Marginal':<14} Deprecated (2023)\n"
                f"{'3DES-EDE3':<12} {'112 eff':<12} {'64-bit':<8} {'Acceptable':<14} Legacy use only\n"
                f"{'AES-128':<12} {'128':<12} {'128-bit':<8} {'Strong':<14} Current standard\n"
                f"{'AES-256':<12} {'256':<12} {'128-bit':<8} {'Very Strong':<14} High-security use\n\n"
                "CONCLUSION:\n"
                "3DES is ~3× slower than DES and ~3-5× slower than AES.\n"
                "AES-128 provides stronger security AND better performance.\n"
                "Use AES for all new applications — 3DES for legacy only.\n"
                )
        self.cmp_out.delete("1.0", "end")
        self.cmp_out.insert("end", out)


if __name__ == "__main__":
    root = tk.Tk()
    app = TripleDESApp(root)
    root.mainloop()
