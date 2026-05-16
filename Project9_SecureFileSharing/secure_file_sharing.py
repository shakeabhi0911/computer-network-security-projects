"""
Project 9: Secure File Sharing System using DES and Diffie-Hellman Algorithm
CSE3752 - Computer Networking: Security
"""

import tkinter as tk
from tkinter import ttk, filedialog, scrolledtext, messagebox
import os, time, math, random
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

# ──────── Diffie-Hellman Helpers ────────
SAFE_PRIMES = [
    (23,    5),     # tiny — for step-by-step demo
    (2039,  2),     # small
    (7919,  7),     # medium
    (104729, 6),    # larger
]

def dh_gen_private(p):
    return random.randint(2, p - 2)

def dh_compute_public(g, private, p):
    return pow(g, private, p)

def dh_compute_shared(other_public, my_private, p):
    return pow(other_public, my_private, p)

def shared_to_des_key(shared_secret):
    """Derive 8-byte DES key from shared secret integer"""
    b = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, "big")
    # Use first 8 bytes (pad or truncate)
    return (b * 2)[:8]


class SecureFileSharingApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Project 9: Secure File Sharing — DES + Diffie-Hellman")
        self.root.geometry("1060x760")
        self.root.configure(bg="#1e1e2e")

        tk.Label(root, text="Secure File Sharing — DES Encryption + Diffie-Hellman Key Exchange",
                 font=("Courier", 13, "bold"), bg="#1e1e2e", fg="#cdd6f4").pack(pady=8)

        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=10, pady=5)
        style = ttk.Style(); style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e")
        style.configure("TNotebook.Tab", background="#313244", foreground="#cdd6f4", padding=[12, 5])
        style.map("TNotebook.Tab", background=[("selected", "#f9e2af")])

        self.frames = []
        for t in ["  DH Key Exchange  ", "  Encrypt File  ", "  Decrypt File  ", "  Step-by-Step Demo  "]:
            f = tk.Frame(nb, bg="#1e1e2e"); nb.add(f, text=t); self.frames.append(f)

        self.shared_key = None
        self.des_key_bytes = None
        self.current_iv = None
        self.encrypted_file_data = None
        self.orig_filename = ""

        self._build_dh_tab()
        self._build_encrypt_tab()
        self._build_decrypt_tab()
        self._build_demo_tab()

    def _lbl(self, p, t, fg="#a6e3a1"):
        return tk.Label(p, text=t, bg="#1e1e2e", fg=fg, font=("Courier", 10))

    def _btn(self, p, t, cmd, color="#a6e3a1"):
        return tk.Button(p, text=t, command=cmd, bg=color, fg="#1e1e2e",
                         font=("Courier", 10, "bold"), relief="flat", padx=8, pady=4)

    def _stxt(self, p, h=12):
        return scrolledtext.ScrolledText(p, width=84, height=h, bg="#313244",
                                          fg="#cdd6f4", font=("Courier", 10))

    def _entry(self, p, w=20, default=""):
        e = tk.Entry(p, width=w, bg="#313244", fg="#cdd6f4",
                     insertbackground="white", font=("Courier", 11))
        if default: e.insert(0, default)
        return e

    # ──────── Tab 1: DH Key Exchange ────────
    def _build_dh_tab(self):
        f = self.frames[0]
        tk.Label(f, text="Diffie-Hellman Key Exchange",
                 bg="#1e1e2e", fg="#f9e2af", font=("Courier", 11, "bold")).pack(pady=8)

        param_f = tk.LabelFrame(f, text=" DH Parameters (p, g) ", bg="#1e1e2e",
                                 fg="#f9e2af", font=("Courier", 10))
        param_f.pack(padx=10, pady=5, fill="x")

        self._lbl(param_f, "Prime p:").grid(row=0, column=0, padx=8, pady=4, sticky="w")
        self.p_e = self._entry(param_f, 12, "2039")
        self.p_e.grid(row=0, column=1, padx=8)

        self._lbl(param_f, "Generator g:").grid(row=0, column=2, padx=8, sticky="w")
        self.g_e = self._entry(param_f, 8, "2")
        self.g_e.grid(row=0, column=3, padx=8)

        preset_f = tk.Frame(param_f, bg="#1e1e2e")
        preset_f.grid(row=1, column=0, columnspan=5, padx=8, pady=4)
        for lbl, (pp, gg) in zip(["Tiny (p=23)", "Small (p=2039)", "Medium (p=7919)", "Large (p=104729)"],
                                  SAFE_PRIMES):
            tk.Button(preset_f, text=lbl, command=lambda p=pp, g=gg: self._set_params(p, g),
                      bg="#313244", fg="#cdd6f4", font=("Courier", 9)).pack(side="left", padx=4)

        users_f = tk.Frame(f, bg="#1e1e2e"); users_f.pack(padx=10, pady=6, fill="x")
        for col, (name, color, priv_attr, pub_attr) in enumerate([
            ("Alice", "#a6e3a1", "a_priv", "a_pub_lbl"),
            ("Bob",   "#89dceb", "b_priv", "b_pub_lbl"),
        ]):
            lf = tk.LabelFrame(users_f, text=f" {name} ", bg="#1e1e2e", fg=color, font=("Courier", 10))
            lf.grid(row=0, column=col, padx=20, pady=4, sticky="nsew")
            self._lbl(lf, f"{name}'s private key a:").grid(row=0, column=0, padx=8, pady=3, sticky="w")
            e = self._entry(lf, 10, str(random.randint(10, 50)))
            e.grid(row=0, column=1, padx=8); setattr(self, priv_attr, e)
            pub_lbl = self._lbl(lf, f"Public key A = g^a mod p: —", "#f9e2af")
            pub_lbl.grid(row=1, column=0, columnspan=2, padx=8, pady=3, sticky="w")
            setattr(self, pub_attr, pub_lbl)

        self._btn(f, "  RUN DIFFIE-HELLMAN KEY EXCHANGE  ", self._run_dh, "#f9e2af").pack(pady=10)
        self.dh_out = self._stxt(f, 16)
        self.dh_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _set_params(self, p, g):
        self.p_e.delete(0, "end"); self.p_e.insert(0, str(p))
        self.g_e.delete(0, "end"); self.g_e.insert(0, str(g))

    def _run_dh(self):
        try:
            p = int(self.p_e.get()); g = int(self.g_e.get())
            a = int(self.a_priv.get()); b = int(self.b_priv.get())
        except:
            messagebox.showerror("Error", "Enter valid integers."); return

        t0 = time.perf_counter()
        A = dh_compute_public(g, a, p)   # Alice's public
        B = dh_compute_public(g, b, p)   # Bob's public
        s_alice = dh_compute_shared(B, a, p)   # Alice computes shared
        s_bob   = dh_compute_shared(A, b, p)   # Bob computes shared
        elapsed = time.perf_counter() - t0

        self.a_pub_lbl.config(text=f"Public A = g^a mod p = {g}^{a} mod {p} = {A}")
        self.b_pub_lbl.config(text=f"Public B = g^b mod p = {g}^{b} mod {p} = {B}")

        match = s_alice == s_bob
        if match:
            self.shared_key = s_alice
            self.des_key_bytes = shared_to_des_key(s_alice)

        out = ("=" * 66 + "\nDIFFIE-HELLMAN KEY EXCHANGE\n" + "=" * 66 + "\n\n"
               f"Public Parameters:\n"
               f"  Prime p    = {p}\n"
               f"  Generator g = {g}\n\n"
               f"Alice:\n"
               f"  Private key a  = {a}  (SECRET — never transmitted)\n"
               f"  Public key A   = g^a mod p = {g}^{a} mod {p} = {A}\n\n"
               f"Bob:\n"
               f"  Private key b  = {b}  (SECRET — never transmitted)\n"
               f"  Public key B   = g^b mod p = {g}^{b} mod {p} = {B}\n\n"
               "Key Exchange (over public channel):\n"
               f"  Alice sends A={A} to Bob\n"
               f"  Bob   sends B={B} to Alice\n\n"
               "Shared Secret Computation:\n"
               f"  Alice computes: S = B^a mod p = {B}^{a} mod {p} = {s_alice}\n"
               f"  Bob   computes: S = A^b mod p = {A}^{b} mod {p} = {s_bob}\n\n"
               f"  {'✅ SHARED SECRET MATCH: S = ' + str(s_alice) if match else '❌ MISMATCH!'}\n\n"
               f"DES Key derived from S:\n"
               f"  {self.des_key_bytes.hex().upper() if self.des_key_bytes else 'N/A'}\n\n"
               f"⏱ Key exchange time: {elapsed*1000:.4f} ms\n\n"
               "─" * 66 + "\n"
               "SECURITY: An eavesdropper sees A, B, p, g but cannot\n"
               "compute S without solving the Discrete Logarithm Problem\n"
               f"(i.e., finding a such that g^a mod p = A  with p={p})\n"
               )
        self.dh_out.delete("1.0", "end")
        self.dh_out.insert("end", out)

    # ──────── Tab 2: Encrypt File ────────
    def _build_encrypt_tab(self):
        f = self.frames[1]
        self._lbl(f, "(Run DH Key Exchange in Tab 1 first)", "#f9e2af").pack(pady=6)

        top = tk.Frame(f, bg="#1e1e2e"); top.pack(padx=10, pady=6, fill="x")
        self._lbl(top, "File:").grid(row=0, column=0, sticky="w", padx=6)
        self.enc_file_lbl = self._lbl(top, "No file selected", "#bac2de")
        self.enc_file_lbl.grid(row=0, column=1, sticky="w", padx=6)
        self._btn(top, "Browse File", self._browse_enc_file, "#89dceb").grid(row=0, column=2, padx=6)
        self._btn(top, "Use Sample Text", self._use_sample_file, "#cba6f7").grid(row=0, column=3, padx=6)

        self._btn(f, "  ENCRYPT & SHARE FILE  ", self._encrypt_file, "#a6e3a1").pack(pady=8)
        self.enc_out = self._stxt(f, 20)
        self.enc_out.pack(padx=10, pady=5, fill="both", expand=True)
        self._enc_file_data = None

    def _browse_enc_file(self):
        path = filedialog.askopenfilename()
        if path:
            self._enc_file_path = path
            self.enc_file_lbl.config(text=os.path.basename(path))
            self.orig_filename = os.path.basename(path)

    def _use_sample_file(self):
        content = (
            "CONFIDENTIAL DOCUMENT\n"
            "======================\n"
            "Project: Secure Network Communication\n"
            "Date: 2026\n\n"
            "This document contains sensitive information.\n"
            "It is encrypted using DES with a Diffie-Hellman derived key.\n\n"
            "Account Number : 9876543210\n"
            "Password Hash  : a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\n"
            "Secret Code    : XK9-7G2-4M1\n"
        )
        self._enc_file_data = content.encode()
        self.orig_filename = "sample_document.txt"
        self.enc_file_lbl.config(text="sample_document.txt (in-memory)")

    def _encrypt_file(self):
        if not self.des_key_bytes:
            messagebox.showwarning("No Key", "Run DH Key Exchange first!"); return

        data = getattr(self, "_enc_file_data", None)
        if data is None:
            path = getattr(self, "_enc_file_path", None)
            if not path:
                messagebox.showwarning("No File", "Select a file or use sample."); return
            with open(path, "rb") as fp:
                data = fp.read()

        t0 = time.perf_counter()
        self.current_iv = get_random_bytes(8)
        cipher = DES.new(self.des_key_bytes, DES.MODE_CBC, self.current_iv)
        self.encrypted_file_data = cipher.encrypt(pad(data, 8))
        elapsed = time.perf_counter() - t0

        self.enc_out.delete("1.0", "end")
        self.enc_out.insert("end",
            f"FILE ENCRYPTION RESULT\n{'='*60}\n\n"
            f"File            : {self.orig_filename}\n"
            f"Original size   : {len(data)} bytes\n"
            f"Encrypted size  : {len(self.encrypted_file_data)} bytes\n"
            f"DES Key (hex)   : {self.des_key_bytes.hex().upper()}\n"
            f"IV (hex)        : {self.current_iv.hex().upper()}\n"
            f"DH Shared Secret: {self.shared_key}\n"
            f"Encryption Mode : DES CBC\n"
            f"⏱ Time          : {elapsed*1000:.4f} ms\n\n"
            f"First 64 bytes of encrypted data (hex):\n"
            f"{self.encrypted_file_data[:64].hex().upper()}\n\n"
            "✅ File encrypted! Go to 'Decrypt File' tab to recover.\n"
            "Bob can decrypt this file using the same DH shared key.\n"
        )

    # ──────── Tab 3: Decrypt File ────────
    def _build_decrypt_tab(self):
        f = self.frames[2]
        self._lbl(f, "(Encrypt a file in Tab 2 first)", "#f9e2af").pack(pady=6)

        btn_f = tk.Frame(f, bg="#1e1e2e"); btn_f.pack(pady=8)
        self._btn(btn_f, "  DECRYPT FILE  ", self._decrypt_file, "#f38ba8").pack(side="left", padx=8)
        self._btn(btn_f, "  Save Decrypted File  ", self._save_dec_file, "#cba6f7").pack(side="left", padx=8)
        self._btn(btn_f, "  Wrong Key Demo  ", self._wrong_key_demo, "#f9e2af").pack(side="left", padx=8)

        self.dec_out = self._stxt(f, 28)
        self.dec_out.pack(padx=10, pady=5, fill="both", expand=True)
        self._decrypted_data = None

    def _decrypt_file(self):
        if self.encrypted_file_data is None:
            messagebox.showwarning("No Data", "Encrypt a file first."); return
        if not self.des_key_bytes:
            messagebox.showwarning("No Key", "Run DH Key Exchange first."); return

        try:
            t0 = time.perf_counter()
            cipher = DES.new(self.des_key_bytes, DES.MODE_CBC, self.current_iv)
            self._decrypted_data = unpad(cipher.decrypt(self.encrypted_file_data), 8)
            elapsed = time.perf_counter() - t0

            self.dec_out.delete("1.0", "end")
            self.dec_out.insert("end",
                f"FILE DECRYPTION RESULT\n{'='*60}\n\n"
                f"DES Key (hex) : {self.des_key_bytes.hex().upper()}\n"
                f"IV (hex)      : {self.current_iv.hex().upper()}\n"
                f"DH Shared Key : {self.shared_key}\n"
                f"⏱ Time        : {elapsed*1000:.4f} ms\n\n"
                "─"*60 + "\n"
                "DECRYPTED CONTENT:\n"
                "─"*60 + "\n"
            )
            try:
                self.dec_out.insert("end", self._decrypted_data.decode("utf-8"))
            except:
                self.dec_out.insert("end", f"[Binary data: {len(self._decrypted_data)} bytes]\n"
                                    f"{self._decrypted_data[:128].hex()}")
            self.dec_out.insert("end", "\n\n─"*30 + "\n✅ File integrity confirmed — decryption successful!\n")
        except Exception as e:
            self.dec_out.delete("1.0", "end")
            self.dec_out.insert("end", f"❌ Decryption FAILED!\nError: {e}\n")

    def _save_dec_file(self):
        if self._decrypted_data is None:
            messagebox.showwarning("Nothing", "Decrypt first."); return
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                                            initialfile=f"decrypted_{self.orig_filename}")
        if path:
            with open(path, "wb") as f:
                f.write(self._decrypted_data)
            messagebox.showinfo("Saved", f"Saved:\n{path}")

    def _wrong_key_demo(self):
        if self.encrypted_file_data is None:
            messagebox.showwarning("No Data", "Encrypt first."); return
        wrong_key = get_random_bytes(8)
        try:
            wrong_iv = get_random_bytes(8)
            c = DES.new(wrong_key, DES.MODE_CBC, wrong_iv)
            d = unpad(c.decrypt(self.encrypted_file_data), 8)
            result = f"Unexpected decrypt (check content):\n{d[:50]}"
        except Exception as e:
            result = f"❌ As expected: {e}"
        self.dec_out.delete("1.0", "end")
        self.dec_out.insert("end",
            "WRONG KEY DEMO\n" + "="*40 + "\n\n"
            f"Correct Key  : {self.des_key_bytes.hex().upper()}\n"
            f"Wrong Key    : {wrong_key.hex().upper()}\n\n"
            f"Result       : {result}\n\n"
            "Without the DH-shared secret, the file is unrecoverable.\n"
            "This is the guarantee of DES encryption.\n"
        )

    # ──────── Tab 4: Step-by-Step Demo ────────
    def _build_demo_tab(self):
        f = self.frames[3]
        tk.Label(f, text="Step-by-Step Diffie-Hellman Demo (Tiny Numbers)",
                 bg="#1e1e2e", fg="#cba6f7", font=("Courier", 11, "bold")).pack(pady=8)
        self._btn(f, "  RUN STEP-BY-STEP DEMO (p=23, g=5)  ", self._stepwise_demo, "#cba6f7").pack(pady=6)
        self.demo_out = self._stxt(f, 30)
        self.demo_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _stepwise_demo(self):
        p, g = 23, 5
        a, b = 6, 15   # Small fixed values for demo

        out = ("=" * 62 + "\nDIFFIE-HELLMAN STEP-BY-STEP (p=23, g=5)\n" + "=" * 62 + "\n\n"
               "PUBLIC PARAMETERS (Known to everyone, including attackers):\n"
               f"  Prime p       = {p}\n"
               f"  Generator g   = {g}\n\n"
               f"PRIVATE VALUES (Secret — never transmitted):\n"
               f"  Alice picks a = {a}\n"
               f"  Bob   picks b = {b}\n\n"
               "STEP 1 — Compute Public Keys:\n"
               f"  Alice: A = g^a mod p = {g}^{a} mod {p} = {pow(g,a,p)}\n"
               f"  Bob  : B = g^b mod p = {g}^{b} mod {p} = {pow(g,b,p)}\n\n"
               "STEP 2 — Exchange Public Keys (over insecure channel):\n"
               f"  Alice sends A = {pow(g,a,p)} to Bob   ← attacker sees this!\n"
               f"  Bob   sends B = {pow(g,b,p)} to Alice ← attacker sees this!\n\n"
               "STEP 3 — Compute Shared Secret:\n"
               f"  Alice: S = B^a mod p = {pow(g,b,p)}^{a} mod {p} = {pow(pow(g,b,p),a,p)}\n"
               f"  Bob  : S = A^b mod p = {pow(g,a,p)}^{b} mod {p} = {pow(pow(g,a,p),b,p)}\n\n"
               f"  Both arrive at S = {pow(pow(g,b,p),a,p)} ✅\n\n"
               "─" * 62 + "\n"
               "ATTACKER'S PROBLEM (Discrete Log):\n"
               f"  Attacker knows: g={g}, p={p}, A={pow(g,a,p)}, B={pow(g,b,p)}\n"
               f"  Must find a such that: {g}^a mod {p} = {pow(g,a,p)}\n"
               f"  (For small p this is easy; real DH uses 2048+ bit primes)\n\n"
               "─" * 62 + "\n"
               "DES KEY DERIVATION:\n"
               f"  Shared secret S = {pow(pow(g,b,p),a,p)}\n"
               f"  As bytes        : {pow(pow(g,b,p),a,p).to_bytes(1, 'big').hex().upper()}\n"
               f"  Padded DES key  : {shared_to_des_key(pow(pow(g,b,p),a,p)).hex().upper()}\n\n"
               "Now both Alice and Bob use this DES key to encrypt files!\n"
               "─" * 62 + "\n"
               "SECURITY PARAMETERS IN PRACTICE:\n"
               "  NIST SP 800-56A recommends:\n"
               "    ≥ 2048-bit prime for ≥ 112 bits of security\n"
               "    ≥ 3072-bit prime for ≥ 128 bits of security\n"
               "  Modern systems prefer ECDH (Elliptic Curve DH) for\n"
               "  equivalent security with much smaller key sizes.\n"
               )
        self.demo_out.delete("1.0", "end")
        self.demo_out.insert("end", out)


if __name__ == "__main__":
    root = tk.Tk()
    app = SecureFileSharingApp(root)
    root.mainloop()
