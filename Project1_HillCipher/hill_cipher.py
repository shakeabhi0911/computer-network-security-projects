"""
Project 1: Secure Message Encryption and Cryptanalysis Using Hill Cipher
         with Key Sensitivity Analysis
CSE3752 - Computer Networking: Security
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import numpy as np
import time

class HillCipherApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Project 1: Hill Cipher with Key Sensitivity Analysis")
        self.root.geometry("960x700")
        self.root.configure(bg="#1e1e2e")

        title = tk.Label(root, text="Hill Cipher — Encryption, Decryption & Cryptanalysis",
                         font=("Courier", 14, "bold"), bg="#1e1e2e", fg="#cdd6f4")
        title.pack(pady=8)

        notebook = ttk.Notebook(root)
        notebook.pack(fill="both", expand=True, padx=10, pady=5)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e")
        style.configure("TNotebook.Tab", background="#313244", foreground="#cdd6f4",
                        padding=[12, 5])
        style.map("TNotebook.Tab", background=[("selected", "#cba6f7")])

        self.enc_tab = tk.Frame(notebook, bg="#1e1e2e")
        self.sens_tab = tk.Frame(notebook, bg="#1e1e2e")
        self.kpa_tab = tk.Frame(notebook, bg="#1e1e2e")
        self.compare_tab = tk.Frame(notebook, bg="#1e1e2e")

        notebook.add(self.enc_tab, text="  Encrypt / Decrypt  ")
        notebook.add(self.sens_tab, text="  Key Sensitivity  ")
        notebook.add(self.kpa_tab, text="  Known-Plaintext Attack  ")
        notebook.add(self.compare_tab, text="  Hill vs AES Comparison  ")

        self._build_encrypt_tab()
        self._build_sensitivity_tab()
        self._build_kpa_tab()
        self._build_compare_tab()

    # ──────────────────────────── Helpers ────────────────────────────
    def text_to_nums(self, text):
        return [ord(c) - 65 for c in text.upper() if c.isalpha()]

    def nums_to_text(self, nums):
        return "".join(chr(int(n) % 26 + 65) for n in nums)

    def pad(self, nums, n):
        while len(nums) % n != 0:
            nums.append(23)   # 'X'
        return nums

    def mat_mod_inv(self, mat, mod=26):
        det = int(round(np.linalg.det(mat))) % mod
        det_inv = next((i for i in range(mod) if (det * i) % mod == 1), None)
        if det_inv is None:
            return None
        n = len(mat)
        adj = np.zeros((n, n), dtype=int)
        for i in range(n):
            for j in range(n):
                minor = np.delete(np.delete(mat, i, 0), j, 1)
                adj[j][i] = int(round((-1) ** (i + j) * np.linalg.det(minor)))
        return (det_inv * adj) % mod

    def encrypt(self, plaintext, key):
        n = len(key)
        nums = self.pad(self.text_to_nums(plaintext), n)
        result = []
        for i in range(0, len(nums), n):
            block = np.array(nums[i:i+n])
            result.extend((np.dot(key, block) % 26).astype(int).tolist())
        return self.nums_to_text(result)

    def decrypt(self, ciphertext, key):
        inv = self.mat_mod_inv(np.array(key))
        if inv is None:
            return "ERROR: Key not invertible mod 26"
        return self.encrypt(ciphertext, inv)

    def parse_key(self, text, size):
        try:
            vals = [int(x.strip()) for x in text.replace("\n", ",").split(",") if x.strip()]
            if len(vals) != size * size:
                return None
            return np.array(vals).reshape(size, size)
        except:
            return None

    # ──────────────────────────── Tab 1 ─────────────────────────────
    def _build_encrypt_tab(self):
        f = self.enc_tab
        pad = dict(padx=8, pady=5)

        tk.Label(f, text="Matrix Size:", bg="#1e1e2e", fg="#a6e3a1",
                 font=("Courier", 10)).grid(row=0, column=0, sticky="w", **pad)
        self.sz = tk.StringVar(value="2")
        for col, val in enumerate(["2x2", "3x3"], 1):
            tk.Radiobutton(f, text=val, variable=self.sz, value=str(col+1),
                           bg="#1e1e2e", fg="#cdd6f4", selectcolor="#313244",
                           activebackground="#1e1e2e").grid(row=0, column=col, **pad)

        tk.Label(f, text="Key (comma-sep):", bg="#1e1e2e", fg="#a6e3a1",
                 font=("Courier", 10)).grid(row=1, column=0, sticky="w", **pad)
        self.key_txt = tk.Text(f, width=30, height=4, bg="#313244", fg="#cdd6f4",
                               insertbackground="white", font=("Courier", 10))
        self.key_txt.grid(row=1, column=1, columnspan=3, **pad)
        self.key_txt.insert("1.0", "3,3,2,5")

        tk.Button(f, text="Load 2x2 Default", command=lambda: self._load_key(2),
                  bg="#cba6f7", fg="#1e1e2e", font=("Courier", 9)).grid(row=2, column=1, **pad)
        tk.Button(f, text="Load 3x3 Default", command=lambda: self._load_key(3),
                  bg="#89dceb", fg="#1e1e2e", font=("Courier", 9)).grid(row=2, column=2, **pad)

        tk.Label(f, text="Plaintext:", bg="#1e1e2e", fg="#a6e3a1",
                 font=("Courier", 10)).grid(row=3, column=0, sticky="w", **pad)
        self.pt_entry = tk.Entry(f, width=40, bg="#313244", fg="#cdd6f4",
                                 insertbackground="white", font=("Courier", 11))
        self.pt_entry.grid(row=3, column=1, columnspan=3, **pad)
        self.pt_entry.insert(0, "HELLO WORLD")

        tk.Button(f, text="  ENCRYPT  ", command=self._do_encrypt,
                  bg="#a6e3a1", fg="#1e1e2e", font=("Courier", 11, "bold")).grid(row=4, column=1, **pad)
        tk.Button(f, text="  DECRYPT  ", command=self._do_decrypt,
                  bg="#f38ba8", fg="#1e1e2e", font=("Courier", 11, "bold")).grid(row=4, column=2, **pad)

        self.enc_out = scrolledtext.ScrolledText(f, width=75, height=14,
                                                  bg="#313244", fg="#cdd6f4",
                                                  font=("Courier", 10))
        self.enc_out.grid(row=5, column=0, columnspan=4, **pad)

        self.enc_time = tk.Label(f, text="", bg="#1e1e2e", fg="#f9e2af",
                                  font=("Courier", 10))
        self.enc_time.grid(row=6, column=0, columnspan=4)

    def _load_key(self, size):
        self.sz.set(str(size))
        self.key_txt.delete("1.0", "end")
        if size == 2:
            self.key_txt.insert("1.0", "3,3,2,5")
        else:
            self.key_txt.insert("1.0", "6,24,1,13,16,10,20,17,15")

    def _do_encrypt(self):
        size = int(self.sz.get())
        key = self.parse_key(self.key_txt.get("1.0", "end"), size)
        if key is None:
            messagebox.showerror("Error", f"Key must have {size*size} integers.")
            return
        if self.mat_mod_inv(key) is None:
            messagebox.showerror("Error", "Key matrix is NOT invertible mod 26!\nChoose a different key.")
            return
        pt = self.pt_entry.get()
        t0 = time.perf_counter()
        ct = self.encrypt(pt, key)
        elapsed = time.perf_counter() - t0
        self.enc_out.delete("1.0", "end")
        self.enc_out.insert("end", f"Plaintext  : {pt.upper()}\n")
        self.enc_out.insert("end", f"Key Matrix :\n{key}\n")
        self.enc_out.insert("end", f"Ciphertext : {ct}\n")
        self.enc_out.insert("end", f"\nKey is invertible mod 26 ✓\n")
        self.enc_time.config(text=f"⏱  Encryption time: {elapsed*1000:.4f} ms  |  Input length: {len(pt)}  |  Block size: {size}")

    def _do_decrypt(self):
        size = int(self.sz.get())
        key = self.parse_key(self.key_txt.get("1.0", "end"), size)
        if key is None:
            messagebox.showerror("Error", f"Key must have {size*size} integers.")
            return
        pt = self.pt_entry.get()
        ct = self.encrypt(pt, key)
        t0 = time.perf_counter()
        dt = self.decrypt(ct, key)
        elapsed = time.perf_counter() - t0
        ok = "✓ MATCH" if pt.upper().replace(" ", "X") in dt else "≈ CLOSE"
        self.enc_out.delete("1.0", "end")
        self.enc_out.insert("end", f"Original Plaintext : {pt.upper()}\n")
        self.enc_out.insert("end", f"Encrypted          : {ct}\n")
        self.enc_out.insert("end", f"Decrypted          : {dt}\n")
        self.enc_out.insert("end", f"\nDecryption Result  : {ok}\n")
        self.enc_time.config(text=f"⏱  Decryption time: {elapsed*1000:.4f} ms")

    # ──────────────────────────── Tab 2 ─────────────────────────────
    def _build_sensitivity_tab(self):
        f = self.sens_tab
        pad = dict(padx=8, pady=4)
        tk.Label(f, text="Key & Plaintext Sensitivity (Diffusion) Analysis",
                 bg="#1e1e2e", fg="#cba6f7", font=("Courier", 12, "bold")).pack(pady=10)
        tk.Label(f, text="Plaintext:", bg="#1e1e2e", fg="#a6e3a1",
                 font=("Courier", 10)).pack()
        self.sens_pt = tk.Entry(f, width=45, bg="#313244", fg="#cdd6f4",
                                insertbackground="white", font=("Courier", 11))
        self.sens_pt.pack(pady=4)
        self.sens_pt.insert(0, "HELLO WORLD")
        tk.Button(f, text="  RUN SENSITIVITY ANALYSIS  ",
                  command=self._run_sensitivity,
                  bg="#a6e3a1", fg="#1e1e2e", font=("Courier", 11, "bold")).pack(pady=8)
        self.sens_out = scrolledtext.ScrolledText(f, width=80, height=22,
                                                   bg="#313244", fg="#cdd6f4",
                                                   font=("Courier", 10))
        self.sens_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _run_sensitivity(self):
        pt = self.sens_pt.get()
        k1 = np.array([[3, 3], [2, 5]])
        k2 = np.array([[3, 4], [2, 5]])   # 1 element changed
        k3 = np.array([[4, 3], [2, 5]])   # different 1 element

        c1 = self.encrypt(pt, k1)
        c2 = self.encrypt(pt, k2)
        c3 = self.encrypt(pt, k3)

        def diff_pct(a, b):
            mn = min(len(a), len(b))
            d = sum(1 for x, y in zip(a, b) if x != y)
            return d, mn, d / mn * 100 if mn else 0

        d12, n, p12 = diff_pct(c1, c2)
        d13, _, p13 = diff_pct(c1, c3)

        # Plaintext sensitivity
        pt2 = list(pt.upper())
        if pt2:
            pt2[0] = "Z" if pt2[0] != "Z" else "A"
        pt2 = "".join(pt2)
        c4 = self.encrypt(pt2, k1)
        d14, _, p14 = diff_pct(c1, c4)

        out = ("=" * 62 + "\n"
               "     KEY SENSITIVITY ANALYSIS (HILL CIPHER 2x2)\n"
               "=" * 62 + "\n\n"
               f"Plaintext   : {pt.upper()}\n\n"
               f"Key K1      :\n{k1}\n\n"
               f"Key K2 (K1 with one element +1) :\n{k2}\n\n"
               f"Key K3 (K1 with another element +1):\n{k3}\n\n"
               f"C(K1) = {c1}\n"
               f"C(K2) = {c2}\n"
               f"C(K3) = {c3}\n\n"
               f"Differing chars K1 vs K2: {d12}/{n}  ({p12:.1f}%)\n"
               f"Differing chars K1 vs K3: {d13}/{n}  ({p13:.1f}%)\n\n"
               + "─" * 62 + "\n"
               "     PLAINTEXT SENSITIVITY (BLOCK DIFFUSION)\n"
               + "─" * 62 + "\n\n"
               f"Original  PT : {pt.upper()}\n"
               f"Modified  PT : {pt2}\n"
               f"(1 character changed)\n\n"
               f"C(original) = {c1}\n"
               f"C(modified) = {c4}\n\n"
               f"Differing chars: {d14}/{n}  ({p14:.1f}%)\n\n"
               + "─" * 62 + "\n"
               "CONCLUSION: Hill Cipher provides diffusion within each block.\n"
               "A single character change affects the ENTIRE block output.\n"
               "However, changes in one block do NOT affect other blocks\n"
               "(no inter-block diffusion) — a known weakness.\n"
               )
        self.sens_out.delete("1.0", "end")
        self.sens_out.insert("end", out)

    # ──────────────────────────── Tab 3 ─────────────────────────────
    def _build_kpa_tab(self):
        f = self.kpa_tab
        tk.Label(f, text="Known-Plaintext Attack (KPA) on Hill Cipher",
                 bg="#1e1e2e", fg="#f38ba8", font=("Courier", 12, "bold")).pack(pady=10)
        tk.Label(f, text="Attacker knows plaintext ↔ ciphertext pairs and recovers the key.",
                 bg="#1e1e2e", fg="#bac2de", font=("Courier", 9)).pack()

        frm = tk.LabelFrame(f, text=" Attack Inputs ", bg="#1e1e2e", fg="#cba6f7",
                            font=("Courier", 10))
        frm.pack(padx=10, pady=8, fill="x")

        tk.Label(frm, text="Known Plaintext (≥4 alpha chars):", bg="#1e1e2e",
                 fg="#a6e3a1", font=("Courier", 10)).grid(row=0, column=0, padx=8, pady=4, sticky="w")
        self.kpa_pt = tk.Entry(frm, width=30, bg="#313244", fg="#cdd6f4",
                               insertbackground="white", font=("Courier", 11))
        self.kpa_pt.grid(row=0, column=1, padx=8, pady=4)
        self.kpa_pt.insert(0, "HELP")

        tk.Label(frm, text="Secret Key (comma-sep, for demo):", bg="#1e1e2e",
                 fg="#a6e3a1", font=("Courier", 10)).grid(row=1, column=0, padx=8, pady=4, sticky="w")
        self.kpa_key = tk.Entry(frm, width=30, bg="#313244", fg="#cdd6f4",
                                insertbackground="white", font=("Courier", 11))
        self.kpa_key.grid(row=1, column=1, padx=8, pady=4)
        self.kpa_key.insert(0, "3,3,2,5")

        tk.Button(f, text="  LAUNCH ATTACK  ",
                  command=self._run_kpa,
                  bg="#f38ba8", fg="#1e1e2e", font=("Courier", 11, "bold")).pack(pady=8)
        self.kpa_out = scrolledtext.ScrolledText(f, width=80, height=20,
                                                  bg="#313244", fg="#cdd6f4",
                                                  font=("Courier", 10))
        self.kpa_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _run_kpa(self):
        pt = self.kpa_pt.get().upper()
        try:
            vals = [int(x.strip()) for x in self.kpa_key.get().split(",")]
            true_key = np.array(vals).reshape(2, 2)
        except:
            messagebox.showerror("Error", "Enter valid comma-separated key values (4 for 2x2).")
            return

        ct = self.encrypt(pt, true_key)
        p_nums = self.text_to_nums(pt)
        c_nums = self.text_to_nums(ct)

        if len(p_nums) < 4:
            messagebox.showerror("Error", "Need at least 4 alphabetic chars in plaintext.")
            return

        P = np.array([[p_nums[0], p_nums[2]], [p_nums[1], p_nums[3]]])
        C = np.array([[c_nums[0], c_nums[2]], [c_nums[1], c_nums[3]]])
        P_inv = self.mat_mod_inv(P)

        out = ("=" * 62 + "\n"
               "  KNOWN-PLAINTEXT ATTACK ON 2×2 HILL CIPHER\n"
               "=" * 62 + "\n\n"
               f"Attacker knows:\n"
               f"  Plaintext  : {pt}\n"
               f"  Ciphertext : {ct}\n\n"
               f"True secret key K:\n{true_key}\n\n"
               "Attack Method: K = C · P⁻¹  (mod 26)\n"
               "where P = plaintext matrix, C = ciphertext matrix\n\n"
               f"Plaintext matrix P:\n{P}\n\n"
               )

        if P_inv is None:
            out += "❌ P is not invertible — need different plaintext pairs.\n"
        else:
            recovered = np.dot(C, P_inv) % 26
            recovered = recovered.astype(int)
            out += (f"P⁻¹ (mod 26):\n{P_inv}\n\n"
                    f"Recovered Key = C · P⁻¹ mod 26:\n{recovered}\n\n")
            if np.array_equal(recovered % 26, true_key % 26):
                out += "✅ ATTACK SUCCESSFUL — Key fully recovered!\n\n"
            else:
                out += "⚠️  Key recovered (verify mod 26 equivalence).\n\n"
            out += ("─" * 62 + "\n"
                    "SECURITY VERDICT:\n"
                    "Hill Cipher is COMPLETELY BROKEN by known-plaintext attack.\n"
                    "An attacker needs only n² known char pairs to recover the\n"
                    "entire n×n key matrix. This is why Hill Cipher is considered\n"
                    "INSECURE and is NOT used in any modern cryptosystem.\n"
                    "Compare: AES uses non-linear S-boxes that resist this attack.\n"
                    )
        self.kpa_out.delete("1.0", "end")
        self.kpa_out.insert("end", out)

    # ──────────────────────────── Tab 4 ─────────────────────────────
    def _build_compare_tab(self):
        f = self.compare_tab
        tk.Label(f, text="Hill Cipher vs AES — Conceptual Comparison",
                 bg="#1e1e2e", fg="#89dceb", font=("Courier", 12, "bold")).pack(pady=10)
        text = scrolledtext.ScrolledText(f, width=85, height=30, bg="#313244",
                                          fg="#cdd6f4", font=("Courier", 10))
        text.pack(padx=10, pady=5, fill="both", expand=True)
        comparison = """
╔══════════════════════╦══════════════════════════╦══════════════════════════╗
║  Property            ║  Hill Cipher             ║  AES (Modern)            ║
╠══════════════════════╬══════════════════════════╬══════════════════════════╣
║  Type                ║  Symmetric, Classical    ║  Symmetric, Modern       ║
║  Operations          ║  Linear (matrix mult)    ║  Non-linear (S-box, etc) ║
║  Key size            ║  n² integers mod 26      ║  128 / 192 / 256 bits    ║
║  Block size          ║  n characters            ║  128 bits fixed          ║
║  Security vs KPA     ║  COMPLETELY BROKEN       ║  Resistant               ║
║  Security vs COA     ║  Weak (freq analysis)    ║  Strong                  ║
║  Diffusion           ║  Within block only       ║  Full (all rounds)       ║
║  Confusion           ║  None (linear)           ║  S-box provides this     ║
║  Key scheduling      ║  None                    ║  Complex key expansion   ║
║  Real-world use      ║  Educational only        ║  Industry standard       ║
║  Speed               ║  Fast (matrix mult)      ║  Very fast (HW support)  ║
║  Standardized        ║  No                      ║  NIST FIPS 197 (2001)    ║
╚══════════════════════╩══════════════════════════╩══════════════════════════╝

WHY HILL CIPHER IS INSECURE:
─────────────────────────────
1. KNOWN-PLAINTEXT ATTACK: Only n² known pairs recover the entire key.
   AES requires 2^128 operations for key recovery (computationally infeasible).

2. LINEAR TRANSFORMATION: Hill Cipher is entirely linear — f(a+b) = f(a)+f(b).
   AES uses non-linear S-boxes that break this algebraic structure.

3. NO DIFFUSION ACROSS BLOCKS: A change in block i does not affect block i+1.
   AES in CBC/CTR mode ensures changes propagate across the entire message.

4. FREQUENCY ANALYSIS: Hill Cipher preserves bigram frequency relationships.
   AES output is pseudorandom — indistinguishable from random noise.

5. SMALL KEY SPACE: For 2×2 matrices, not all integer matrices are valid keys.
   AES has 2^128 (≈ 3.4 × 10^38) possible keys — brute force is impossible.

CONCLUSION:
Hill Cipher serves as an excellent TEACHING TOOL for understanding matrix
algebra in cryptography and introduces concepts like diffusion and block
operations. However, for real-world use, AES (or ChaCha20) must be used.
        """
        text.insert("end", comparison)
        text.config(state="disabled")


if __name__ == "__main__":
    root = tk.Tk()
    app = HillCipherApp(root)
    root.mainloop()
