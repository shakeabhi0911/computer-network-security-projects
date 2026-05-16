"""
Project 4: RSA Cryptosystem Demonstration
CSE3752 - Computer Networking: Security
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import random
import time
import math

class RSAApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Project 4: RSA Cryptosystem")
        self.root.geometry("960x720")
        self.root.configure(bg="#1e1e2e")

        tk.Label(root, text="RSA Cryptosystem — Key Generation, Encrypt & Decrypt",
                 font=("Courier", 14, "bold"), bg="#1e1e2e", fg="#cdd6f4").pack(pady=8)

        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=10, pady=5)
        style = ttk.Style(); style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e")
        style.configure("TNotebook.Tab", background="#313244", foreground="#cdd6f4", padding=[10, 5])
        style.map("TNotebook.Tab", background=[("selected", "#cba6f7")])

        self.frames = []
        for t in ["  Key Generation  ", "  Encrypt / Decrypt  ", "  ASCII Mode  ", "  RSA Theory  "]:
            f = tk.Frame(nb, bg="#1e1e2e"); nb.add(f, text=t); self.frames.append(f)

        self.public_key = None
        self.private_key = None
        self.n = None

        self._build_keygen_tab()
        self._build_enc_tab()
        self._build_ascii_tab()
        self._build_theory_tab()

    # ──────── RSA Core ────────
    def is_prime(self, n):
        if n < 2: return False
        if n == 2: return True
        if n % 2 == 0: return False
        for i in range(3, int(n**0.5)+1, 2):
            if n % i == 0: return False
        return True

    def extended_gcd(self, a, b):
        if a == 0:
            return b, 0, 1
        g, x, y = self.extended_gcd(b % a, a)
        return g, y - (b // a) * x, x

    def mod_inverse(self, e, phi):
        g, x, _ = self.extended_gcd(e % phi, phi)
        if g != 1:
            return None
        return x % phi

    def rsa_encrypt(self, m, e, n):
        return pow(m, e, n)

    def rsa_decrypt(self, c, d, n):
        return pow(c, d, n)

    def generate_keys(self, p, q):
        if not self.is_prime(p): return None, None, None, "p is not prime"
        if not self.is_prime(q): return None, None, None, "q is not prime"
        if p == q: return None, None, None, "p and q must be different"
        n = p * q
        phi = (p - 1) * (q - 1)
        # Find e
        e = 65537
        if math.gcd(e, phi) != 1:
            for e in range(3, phi, 2):
                if math.gcd(e, phi) == 1:
                    break
        d = self.mod_inverse(e, phi)
        if d is None:
            return None, None, None, "Could not find modular inverse"
        return (e, n), (d, n), phi, "OK"

    # ──────── Tab 1 ────────
    def _build_keygen_tab(self):
        f = self.frames[0]
        p = dict(padx=8, pady=5)

        tk.Label(f, text="Enter two prime numbers p and q:", bg="#1e1e2e", fg="#a6e3a1",
                 font=("Courier", 10)).grid(row=0, column=0, columnspan=4, sticky="w", **p)

        tk.Label(f, text="p:", bg="#1e1e2e", fg="#cba6f7", font=("Courier", 11)).grid(row=1, column=0, **p)
        self.p_e = tk.Entry(f, width=12, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 12))
        self.p_e.grid(row=1, column=1, **p)
        self.p_e.insert(0, "61")

        tk.Label(f, text="q:", bg="#1e1e2e", fg="#cba6f7", font=("Courier", 11)).grid(row=1, column=2, **p)
        self.q_e = tk.Entry(f, width=12, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 12))
        self.q_e.grid(row=1, column=3, **p)
        self.q_e.insert(0, "53")

        frm = tk.Frame(f, bg="#1e1e2e")
        frm.grid(row=2, column=0, columnspan=4, **p)
        for lbl, vals in [("Small", ("61", "53")), ("Medium", ("257", "263")), ("Large", ("1009", "1013"))]:
            tk.Button(frm, text=f"Use {lbl} Primes ({vals[0]},{vals[1]})",
                      command=lambda v=vals: self._set_primes(*v),
                      bg="#313244", fg="#cdd6f4", font=("Courier", 9)).pack(side="left", padx=4)

        tk.Button(f, text="  GENERATE RSA KEYS  ", command=self._gen_keys,
                  bg="#a6e3a1", fg="#1e1e2e", font=("Courier", 11, "bold")).grid(row=3, column=0, columnspan=4, pady=10)

        self.key_out = scrolledtext.ScrolledText(f, width=80, height=18, bg="#313244", fg="#cdd6f4", font=("Courier", 10))
        self.key_out.grid(row=4, column=0, columnspan=4, padx=8, pady=5)

    def _set_primes(self, p, q):
        self.p_e.delete(0, "end"); self.p_e.insert(0, p)
        self.q_e.delete(0, "end"); self.q_e.insert(0, q)

    def _gen_keys(self):
        try:
            p, q = int(self.p_e.get()), int(self.q_e.get())
        except:
            messagebox.showerror("Error", "Enter valid integers for p and q."); return

        # Validate primes
        if not self.is_prime(p):
            messagebox.showerror("Validation Error", f"{p} is NOT a prime number!\nPlease enter a prime.")
            return
        if not self.is_prime(q):
            messagebox.showerror("Validation Error", f"{q} is NOT a prime number!\nPlease enter a prime.")
            return

        t0 = time.perf_counter()
        pub, priv, phi, status = self.generate_keys(p, q)
        elapsed = time.perf_counter() - t0

        if status != "OK":
            messagebox.showerror("Error", status); return

        self.public_key = pub; self.private_key = priv; self.n = pub[1]
        e, n = pub; d, _ = priv

        out = ("=" * 62 + "\n"
               "RSA KEY GENERATION\n"
               "=" * 62 + "\n\n"
               f"Prime p           = {p}\n"
               f"Prime q           = {q}\n"
               f"  └─ Validated using trial division ✓\n\n"
               f"n = p × q         = {p} × {q} = {n}\n"
               f"φ(n) = (p-1)(q-1) = {p-1} × {q-1} = {phi}\n\n"
               f"Public key (e, n) : ({e}, {n})\n"
               f"  e chosen s.t. gcd(e, φ(n)) = 1\n"
               f"  gcd({e}, {phi}) = {math.gcd(e, phi)}\n\n"
               f"Private key (d, n): ({d}, {n})\n"
               f"  d = e⁻¹ mod φ(n) computed via Extended Euclidean Algo\n"
               f"  Verification: (e × d) mod φ(n) = {(e * d) % phi}\n\n"
               f"Key Sizes: n = {n.bit_length()} bits\n"
               f"⏱ Key generation time: {elapsed*1000:.4f} ms\n\n"
               "─" * 62 + "\n"
               "Keys stored in memory. Go to 'Encrypt/Decrypt' tab.\n"
               )
        self.key_out.delete("1.0", "end")
        self.key_out.insert("end", out)

    # ──────── Tab 2 ────────
    def _build_enc_tab(self):
        f = self.frames[1]
        p = dict(padx=8, pady=5)
        tk.Label(f, text="(Generate keys first in 'Key Generation' tab)",
                 bg="#1e1e2e", fg="#f9e2af", font=("Courier", 9)).grid(row=0, column=0, columnspan=3, **p)

        tk.Label(f, text="Message (integer < n):", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10)).grid(row=1, column=0, sticky="w", **p)
        self.msg_e = tk.Entry(f, width=20, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 12))
        self.msg_e.grid(row=1, column=1, **p)
        self.msg_e.insert(0, "42")

        tk.Button(f, text=" ENCRYPT ", command=self._encrypt,
                  bg="#a6e3a1", fg="#1e1e2e", font=("Courier", 10, "bold")).grid(row=2, column=1, **p)
        tk.Button(f, text=" DECRYPT ", command=self._decrypt,
                  bg="#f38ba8", fg="#1e1e2e", font=("Courier", 10, "bold")).grid(row=2, column=2, **p)
        tk.Button(f, text=" FULL DEMO ", command=self._full_demo,
                  bg="#89dceb", fg="#1e1e2e", font=("Courier", 10, "bold")).grid(row=2, column=3, **p)

        self.enc_out = scrolledtext.ScrolledText(f, width=80, height=22, bg="#313244", fg="#cdd6f4", font=("Courier", 10))
        self.enc_out.grid(row=3, column=0, columnspan=4, padx=8, pady=5)

    def _check_keys(self):
        if not self.public_key:
            messagebox.showwarning("No Keys", "Please generate RSA keys first!")
            return False
        return True

    def _encrypt(self):
        if not self._check_keys(): return
        try:
            m = int(self.msg_e.get())
        except:
            messagebox.showerror("Error", "Enter a valid integer message."); return
        e, n = self.public_key
        if m >= n:
            messagebox.showerror("Error", f"Message must be < n ({n})"); return
        t0 = time.perf_counter()
        c = self.rsa_encrypt(m, e, n)
        elapsed = time.perf_counter() - t0
        self.enc_out.delete("1.0", "end")
        self.enc_out.insert("end", f"Public Key  : (e={e}, n={n})\n")
        self.enc_out.insert("end", f"Plaintext m : {m}\n")
        self.enc_out.insert("end", f"Ciphertext  : C = m^e mod n = {m}^{e} mod {n}\n")
        self.enc_out.insert("end", f"           C = {c}\n")
        self.enc_out.insert("end", f"\n⏱ {elapsed*1000:.4f} ms\n")
        self._last_cipher = c

    def _decrypt(self):
        if not self._check_keys(): return
        c = getattr(self, "_last_cipher", None)
        if c is None:
            messagebox.showwarning("Warning", "Encrypt a message first."); return
        d, n = self.private_key
        t0 = time.perf_counter()
        m = self.rsa_decrypt(c, d, n)
        elapsed = time.perf_counter() - t0
        self.enc_out.insert("end", f"\nPrivate Key : (d={d}, n={n})\n")
        self.enc_out.insert("end", f"Ciphertext C: {c}\n")
        self.enc_out.insert("end", f"Decrypted m : m = C^d mod n = {m}\n")
        self.enc_out.insert("end", f"\n⏱ {elapsed*1000:.4f} ms\n")
        orig = int(self.msg_e.get())
        self.enc_out.insert("end", f"\n{'✅ Decryption SUCCESSFUL — matches original!' if m == orig else '❌ Mismatch'}\n")

    def _full_demo(self):
        if not self._check_keys(): return
        e, n = self.public_key; d, _ = self.private_key
        msgs = [2, 10, 42, 99, n//2 - 1]
        out = "=" * 62 + "\nFULL RSA DEMONSTRATION\n" + "=" * 62 + "\n\n"
        out += f"Public Key (e,n)  = ({e}, {n})\nPrivate Key (d,n) = ({d}, {n})\n\n"
        out += f"{'Message':<12} {'Ciphertext':<20} {'Decrypted':<12} {'Match'}\n" + "─" * 50 + "\n"
        all_ok = True
        for m in msgs:
            if m >= n: continue
            c = self.rsa_encrypt(m, e, n)
            dec = self.rsa_decrypt(c, d, n)
            ok = "✓" if dec == m else "✗"
            if dec != m: all_ok = False
            out += f"{m:<12} {c:<20} {dec:<12} {ok}\n"
        out += "\n" + ("✅ ALL tests passed!\n" if all_ok else "❌ Some tests failed!\n")
        self.enc_out.delete("1.0", "end")
        self.enc_out.insert("end", out)

    # ──────── Tab 3 ────────
    def _build_ascii_tab(self):
        f = self.frames[2]
        p = dict(padx=8, pady=5)
        tk.Label(f, text="Encrypt string messages using ASCII values",
                 bg="#1e1e2e", fg="#cba6f7", font=("Courier", 11, "bold")).pack(pady=8)
        tk.Label(f, text="(Requires keys generated in 'Key Generation' tab with n > 127)",
                 bg="#1e1e2e", fg="#f9e2af", font=("Courier", 9)).pack()
        tk.Label(f, text="Message:", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10)).pack(pady=(8,2))
        self.asc_msg = tk.Entry(f, width=40, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 12))
        self.asc_msg.pack(pady=4)
        self.asc_msg.insert(0, "Hello RSA")
        tk.Button(f, text="  ENCRYPT & DECRYPT STRING  ", command=self._ascii_demo,
                  bg="#cba6f7", fg="#1e1e2e", font=("Courier", 11, "bold")).pack(pady=8)
        self.asc_out = scrolledtext.ScrolledText(f, width=80, height=22, bg="#313244", fg="#cdd6f4", font=("Courier", 10))
        self.asc_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _ascii_demo(self):
        if not self._check_keys(): return
        e, n = self.public_key; d, _ = self.private_key
        msg = self.asc_msg.get()
        if n <= 127:
            messagebox.showwarning("Key Too Small",
                "n must be > 127 for ASCII. Use 'Use Medium Primes' in Key Generation."); return

        out = ("=" * 62 + "\n"
               "RSA STRING ENCRYPTION via ASCII\n"
               "=" * 62 + "\n\n"
               f"Message       : {msg}\n"
               f"Public Key    : (e={e}, n={n})\n"
               f"Private Key   : (d={d}, n={n})\n\n"
               "Encryption (each character → ASCII → RSA encrypt):\n\n"
               f"{'Char':<6} {'ASCII':<8} {'Ciphertext':<20} {'Decrypted'}\n"
               + "─" * 50 + "\n"
               )

        ciphers = []
        decrypted = []
        all_ok = True

        for ch in msg:
            ascii_val = ord(ch)
            c = self.rsa_encrypt(ascii_val, e, n)
            dec = self.rsa_decrypt(c, d, n)
            ciphers.append(c)
            decrypted.append(chr(dec))
            ok = "✓" if dec == ascii_val else "✗"
            if dec != ascii_val: all_ok = False
            out += f"{ch!r:<6} {ascii_val:<8} {c:<20} {chr(dec)!r}  {ok}\n"

        out += ("\n" + "─" * 62 + "\n"
                f"Original  : {msg}\n"
                f"Encrypted : {' '.join(str(c) for c in ciphers)}\n"
                f"Decrypted : {''.join(decrypted)}\n\n"
                + ("✅ All characters successfully encrypted & decrypted!\n" if all_ok
                   else "❌ Some characters failed — n may be too small.\n")
                )
        self.asc_out.delete("1.0", "end")
        self.asc_out.insert("end", out)

    # ──────── Tab 4 ────────
    def _build_theory_tab(self):
        f = self.frames[3]
        txt = scrolledtext.ScrolledText(f, width=85, height=30, bg="#313244", fg="#cdd6f4", font=("Courier", 10))
        txt.pack(padx=10, pady=15, fill="both", expand=True)
        theory = """
RSA CRYPTOSYSTEM — THEORETICAL FOUNDATION
═══════════════════════════════════════════

1. KEY GENERATION:
   ─────────────────
   • Choose two large distinct primes p and q
   • Compute n = p × q  (modulus, public)
   • Compute φ(n) = (p-1)(q-1)  (Euler's totient)
   • Choose e: 1 < e < φ(n), gcd(e, φ(n)) = 1
   • Compute d: d × e ≡ 1 (mod φ(n))  using Extended Euclidean
   • Public key: (e, n)   Private key: (d, n)

2. ENCRYPTION:
   ─────────────
   C = M^e  mod n   (anyone with public key can encrypt)

3. DECRYPTION:
   ─────────────
   M = C^d  mod n   (only private key holder can decrypt)

4. EXTENDED EUCLIDEAN ALGORITHM (for finding d):
   ────────────────────────────────────────────────
   Finds x, y such that: ax + by = gcd(a, b)
   If gcd(e, φ(n)) = 1, then e × d ≡ 1 (mod φ(n))
   This gives us d = e⁻¹ mod φ(n)

5. SECURITY BASIS:
   ──────────────────
   • Integer Factorization Problem (IFP)
   • Given n = p × q, finding p and q is computationally hard
   • Best known classical algorithm: General Number Field Sieve
     — O(exp( (64n/9)^(1/3) × (ln n)^(2/3) ))
   • 2048-bit RSA: currently considered secure (est. 112 security bits)
   • 4096-bit RSA: long-term security

6. RSA APPLICATIONS:
   ────────────────────
   ✓ Secure key exchange (TLS/HTTPS handshake)
   ✓ Digital signatures (e-mail, code signing)
   ✓ Authentication (SSH, smart cards)
   ✓ Certificate authorities (PKI)

7. PRIME VALIDATION (implemented in this project):
   ──────────────────────────────────────────────────
   Trial division: test divisibility up to √n
   For large primes: Miller-Rabin probabilistic test
   Both p and q must be prime AND distinct

8. PRACTICAL NOTES:
   ───────────────────
   • Real RSA uses ≥ 2048-bit keys (617+ digit numbers)
   • Message padding (OAEP) prevents various attacks
   • Textbook RSA (no padding) is deterministic → insecure
   • Never use the same n for encryption AND signatures
        """
        txt.insert("end", theory)
        txt.config(state="disabled")


if __name__ == "__main__":
    root = tk.Tk()
    app = RSAApp(root)
    root.mainloop()
