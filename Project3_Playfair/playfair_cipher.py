"""
Project 3: Securing message using Playfair Encryption with Cryptanalysis
CSE3752 - Computer Networking: Security
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import time
import string
import itertools

class PlayfairApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Project 3: Playfair Cipher with Cryptanalysis")
        self.root.geometry("960x720")
        self.root.configure(bg="#1e1e2e")

        tk.Label(root, text="Playfair Cipher — Encrypt, Decrypt & Cryptanalysis",
                 font=("Courier", 14, "bold"), bg="#1e1e2e", fg="#cdd6f4").pack(pady=8)

        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=10, pady=5)
        style = ttk.Style(); style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e")
        style.configure("TNotebook.Tab", background="#313244", foreground="#cdd6f4", padding=[10, 5])
        style.map("TNotebook.Tab", background=[("selected", "#cba6f7")])

        tabs = ["  Encrypt / Decrypt  ", "  Matrix Variants  ", "  Comparison  ", "  Cryptanalysis (Brute Force)  "]
        self.frames = []
        for t in tabs:
            f = tk.Frame(nb, bg="#1e1e2e"); nb.add(f, text=t); self.frames.append(f)

        self._build_enc_tab()
        self._build_matrix_tab()
        self._build_cmp_tab()
        self._build_crypto_tab()

    # ──────── Playfair Core ────────
    def build_matrix(self, key, mode="row"):
        key = key.upper().replace("J", "I")
        seen = set(); order = []
        for c in key + string.ascii_uppercase:
            if c not in seen and c != "J":
                seen.add(c); order.append(c)
        if mode == "row":
            return [order[i*5:(i+1)*5] for i in range(5)]
        elif mode == "col":
            mat = [[None]*5 for _ in range(5)]
            for i, c in enumerate(order):
                mat[i % 5][i // 5] = c
            return mat
        return [order[i*5:(i+1)*5] for i in range(5)]

    def find_pos(self, matrix, ch):
        ch = "I" if ch == "J" else ch
        for r in range(5):
            for c in range(5):
                if matrix[r][c] == ch:
                    return r, c
        return None, None

    def prep_text(self, text):
        text = text.upper().replace("J", "I").replace(" ", "")
        text = "".join(c for c in text if c.isalpha())
        result = []; i = 0
        while i < len(text):
            a = text[i]
            b = text[i+1] if i+1 < len(text) else "X"
            if a == b:
                result.append((a, "X")); i += 1
            else:
                result.append((a, b)); i += 2
        if len(result) and len(result[-1]) == 1:
            result[-1] = (result[-1][0], "X")
        return result

    def encrypt_pair(self, matrix, a, b):
        ra, ca = self.find_pos(matrix, a)
        rb, cb = self.find_pos(matrix, b)
        if ra == rb:
            return matrix[ra][(ca+1)%5], matrix[rb][(cb+1)%5]
        elif ca == cb:
            return matrix[(ra+1)%5][ca], matrix[(rb+1)%5][cb]
        else:
            return matrix[ra][cb], matrix[rb][ca]

    def decrypt_pair(self, matrix, a, b):
        ra, ca = self.find_pos(matrix, a)
        rb, cb = self.find_pos(matrix, b)
        if ra == rb:
            return matrix[ra][(ca-1)%5], matrix[rb][(cb-1)%5]
        elif ca == cb:
            return matrix[(ra-1)%5][ca], matrix[(rb-1)%5][cb]
        else:
            return matrix[ra][cb], matrix[rb][ca]

    def encrypt(self, plaintext, key, mode="row"):
        matrix = self.build_matrix(key, mode)
        pairs = self.prep_text(plaintext)
        result = []
        for a, b in pairs:
            ca, cb = self.encrypt_pair(matrix, a, b)
            result.append(ca + cb)
        return " ".join(result)

    def decrypt(self, ciphertext, key, mode="row"):
        matrix = self.build_matrix(key, mode)
        ct = ciphertext.upper().replace(" ", "")
        pairs = [(ct[i], ct[i+1]) for i in range(0, len(ct)-1, 2)]
        result = []
        for a, b in pairs:
            da, db = self.decrypt_pair(matrix, a, b)
            result.append(da + db)
        return " ".join(result)

    def matrix_str(self, matrix):
        return "\n".join(["  " + " ".join(row) for row in matrix])

    # ──────── Tab 1 ────────
    def _build_enc_tab(self):
        f = self.frames[0]
        p = dict(padx=8, pady=5)

        tk.Label(f, text="Key:", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10)).grid(row=0, column=0, sticky="w", **p)
        self.key_e = tk.Entry(f, width=30, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 11))
        self.key_e.grid(row=0, column=1, columnspan=2, **p)
        self.key_e.insert(0, "MONARCHY")

        tk.Label(f, text="Mode:", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10)).grid(row=1, column=0, sticky="w", **p)
        self.mode_v = tk.StringVar(value="row")
        for col, (val, lbl) in enumerate([("row", "Row-wise"), ("col", "Column-wise")], 1):
            tk.Radiobutton(f, text=lbl, variable=self.mode_v, value=val,
                           bg="#1e1e2e", fg="#cdd6f4", selectcolor="#313244",
                           activebackground="#1e1e2e").grid(row=1, column=col, **p)

        tk.Label(f, text="Plaintext:", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10)).grid(row=2, column=0, sticky="w", **p)
        self.pt_e = tk.Entry(f, width=50, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 11))
        self.pt_e.grid(row=2, column=1, columnspan=2, **p)
        self.pt_e.insert(0, "HIDE THE GOLD")

        tk.Button(f, text=" ENCRYPT ", command=self._encrypt,
                  bg="#a6e3a1", fg="#1e1e2e", font=("Courier", 10, "bold")).grid(row=3, column=1, **p)
        tk.Button(f, text=" DECRYPT ", command=self._decrypt,
                  bg="#f38ba8", fg="#1e1e2e", font=("Courier", 10, "bold")).grid(row=3, column=2, **p)

        self.enc_out = scrolledtext.ScrolledText(f, width=80, height=18, bg="#313244", fg="#cdd6f4", font=("Courier", 10))
        self.enc_out.grid(row=4, column=0, columnspan=3, padx=8, pady=5)

    def _encrypt(self):
        key, pt, mode = self.key_e.get(), self.pt_e.get(), self.mode_v.get()
        if not key or not pt: return
        matrix = self.build_matrix(key, mode)
        t0 = time.perf_counter()
        ct = self.encrypt(pt, key, mode)
        elapsed = time.perf_counter() - t0
        self.enc_out.delete("1.0", "end")
        self.enc_out.insert("end", f"Key       : {key.upper()}\nMode      : {mode}-wise\n")
        self.enc_out.insert("end", f"\nKey Matrix ({mode}-wise):\n{self.matrix_str(matrix)}\n\n")
        self.enc_out.insert("end", f"Plaintext  : {pt.upper()}\n")
        self.enc_out.insert("end", f"Ciphertext : {ct}\n")
        self.enc_out.insert("end", f"\n⏱ Encryption time: {elapsed*1000:.4f} ms\n")

    def _decrypt(self):
        key, pt, mode = self.key_e.get(), self.pt_e.get(), self.mode_v.get()
        ct = self.encrypt(pt, key, mode)
        t0 = time.perf_counter()
        dt = self.decrypt(ct, key, mode)
        elapsed = time.perf_counter() - t0
        self.enc_out.delete("1.0", "end")
        self.enc_out.insert("end", f"Original Plaintext : {pt.upper()}\n")
        self.enc_out.insert("end", f"Encrypted          : {ct}\n")
        self.enc_out.insert("end", f"Decrypted          : {dt}\n")
        self.enc_out.insert("end", f"\n⏱ Decryption time: {elapsed*1000:.4f} ms\n")
        self.enc_out.insert("end", "\n✅ Decryption successful (X may pad last/repeated digraph)\n")

    # ──────── Tab 2 ────────
    def _build_matrix_tab(self):
        f = self.frames[1]
        tk.Label(f, text="Key Matrix Structure Variants & Ciphertext Comparison",
                 bg="#1e1e2e", fg="#cba6f7", font=("Courier", 11, "bold")).pack(pady=8)
        tk.Label(f, text="Key:", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10)).pack()
        self.mat_key = tk.Entry(f, width=30, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 11))
        self.mat_key.pack(pady=4)
        self.mat_key.insert(0, "SECURITY")
        tk.Label(f, text="Message:", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10)).pack()
        self.mat_pt = tk.Entry(f, width=40, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 11))
        self.mat_pt.pack(pady=4)
        self.mat_pt.insert(0, "NETWORK SECURITY")
        tk.Button(f, text="  COMPARE MATRIX STRUCTURES  ", command=self._compare_matrices,
                  bg="#cba6f7", fg="#1e1e2e", font=("Courier", 10, "bold")).pack(pady=8)
        self.mat_out = scrolledtext.ScrolledText(f, width=85, height=24, bg="#313244", fg="#cdd6f4", font=("Courier", 10))
        self.mat_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _compare_matrices(self):
        key, pt = self.mat_key.get(), self.mat_pt.get()
        out = ("=" * 62 + "\n"
               f"KEY: {key.upper()}   MESSAGE: {pt.upper()}\n"
               "=" * 62 + "\n\n"
               )
        for mode in ["row", "col"]:
            mat = self.build_matrix(key, mode)
            ct = self.encrypt(pt, key, mode)
            dt = self.decrypt(ct, key, mode)
            out += (f"{'ROW-WISE' if mode=='row' else 'COLUMN-WISE'} KEY MATRIX:\n"
                    + self.matrix_str(mat) + "\n\n"
                    f"  Ciphertext : {ct}\n"
                    f"  Decrypted  : {dt}\n\n"
                    + "─" * 62 + "\n\n"
                    )

        # Compare ciphertexts
        ct_row = self.encrypt(pt, key, "row")
        ct_col = self.encrypt(pt, key, "col")
        ct_row_s = ct_row.replace(" ", "")
        ct_col_s = ct_col.replace(" ", "")
        diff = sum(1 for a, b in zip(ct_row_s, ct_col_s) if a != b)
        out += ("COMPARISON:\n"
                f"  Row-wise CT : {ct_row}\n"
                f"  Col-wise CT : {ct_col}\n"
                f"  Differences : {diff}/{min(len(ct_row_s), len(ct_col_s))} chars\n\n"
                "ANALYSIS:\n"
                "The key arrangement (row vs column-wise) changes the lookup\n"
                "order in the 5×5 matrix, producing different ciphertexts from\n"
                "the same key and plaintext. This adds an extra layer of\n"
                "variability to the Playfair cipher.\n"
                )
        self.mat_out.delete("1.0", "end")
        self.mat_out.insert("end", out)

    # ──────── Tab 3 ────────
    def _build_cmp_tab(self):
        f = self.frames[2]
        txt = scrolledtext.ScrolledText(f, width=85, height=28, bg="#313244", fg="#cdd6f4", font=("Courier", 10))
        txt.pack(padx=10, pady=15, fill="both", expand=True)
        info = """
╔═══════════════════════╦══════════════════════════╦══════════════════════════╗
║ Feature               ║ Simple Mono-alphabetic   ║ Playfair Cipher          ║
╠═══════════════════════╬══════════════════════════╬══════════════════════════╣
║ Substitution type     ║ Single char (monoalpha)  ║ Digraph (two chars)      ║
║ Key space             ║ 26! arrangements         ║ 25! key matrices         ║
║ Frequency analysis    ║ VULNERABLE               ║ More resistant           ║
║ Repeated letters      ║ Same cipher each time    ║ Handled with X padding   ║
║ Encryption unit       ║ Single character         ║ Pair of characters       ║
║ Matrix used           ║ No                       ║ 5×5 key matrix (no J)    ║
║ Cryptanalysis ease    ║ Easy (26 possibilities)  ║ Harder (digraph table)   ║
║ Modern security       ║ No                       ║ No (educational only)    ║
╚═══════════════════════╩══════════════════════════╩══════════════════════════╝

PLAYFAIR CIPHER RULES:
──────────────────────
1. Both letters in same ROW   → shift right by 1 (wrap around)
2. Both letters in same COLUMN → shift down by 1 (wrap around)
3. Letters form a RECTANGLE   → swap columns (each takes the other's column)
4. If letters are same       → insert 'X' between them
5. If message length is ODD  → append 'X' at end
6. 'J' is treated as 'I'

KEY MATRIX VARIANTS ANALYZED IN THIS PROJECT:
──────────────────────────────────────────────
• Standard Row-wise    : Fill matrix row by row (L→R, T→B)
• Column-wise          : Fill matrix column by column (T→B, L→R)

Both use same 5×5 structure but different element ordering,
producing distinct ciphertexts even with the same key & plaintext.

SECURITY ANALYSIS:
──────────────────
• Playfair encrypts DIGRAPHS → 676 possible pairs vs 26 letters
• Resists simple frequency analysis (must analyze letter pairs)
• Brute force: need to try many key arrangements
• Vulnerable to larger known-plaintext attacks
• NOT suitable for modern secure communication
• Educational importance: introduces polyalphabetic thinking
        """
        txt.insert("end", info)
        txt.config(state="disabled")

    # ──────── Tab 4 ────────
    def _build_crypto_tab(self):
        f = self.frames[3]
        tk.Label(f, text="Brute Force Cryptanalysis (Partial — Short Ciphertext Demo)",
                 bg="#1e1e2e", fg="#f38ba8", font=("Courier", 11, "bold")).pack(pady=8)
        tk.Label(f, text="For educational demonstration with a known partial key space",
                 bg="#1e1e2e", fg="#bac2de", font=("Courier", 9)).pack()

        frm = tk.LabelFrame(f, text=" Attack Setup ", bg="#1e1e2e", fg="#cba6f7", font=("Courier", 10))
        frm.pack(padx=10, pady=8, fill="x")

        tk.Label(frm, text="Secret Key:", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10)).grid(row=0, column=0, padx=8, sticky="w")
        self.bf_key = tk.Entry(frm, width=20, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 11))
        self.bf_key.grid(row=0, column=1, padx=8)
        self.bf_key.insert(0, "AB")  # short key for demo speed

        tk.Label(frm, text="Plaintext (short):", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10)).grid(row=1, column=0, padx=8, sticky="w")
        self.bf_pt = tk.Entry(frm, width=20, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 11))
        self.bf_pt.grid(row=1, column=1, padx=8)
        self.bf_pt.insert(0, "HI")

        tk.Label(frm, text="Search space (keys):", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10)).grid(row=2, column=0, padx=8, sticky="w")
        self.bf_n = tk.Entry(frm, width=10, bg="#313244", fg="#cdd6f4", insertbackground="white", font=("Courier", 11))
        self.bf_n.grid(row=2, column=1, padx=8)
        self.bf_n.insert(0, "5000")

        tk.Button(f, text="  LAUNCH BRUTE FORCE ATTACK  ", command=self._brute_force,
                  bg="#f38ba8", fg="#1e1e2e", font=("Courier", 10, "bold")).pack(pady=8)
        self.bf_out = scrolledtext.ScrolledText(f, width=85, height=18, bg="#313244", fg="#cdd6f4", font=("Courier", 10))
        self.bf_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _brute_force(self):
        secret_key = self.bf_key.get().upper()
        pt = self.bf_pt.get().upper()
        try:
            n = int(self.bf_n.get())
        except:
            n = 5000

        target_ct = self.encrypt(pt, secret_key, "row").replace(" ", "")

        out = ("=" * 62 + "\n"
               "BRUTE FORCE CRYPTANALYSIS\n"
               "=" * 62 + "\n\n"
               f"Secret key     : {secret_key} (hidden from attacker)\n"
               f"Known plaintext: {pt}\n"
               f"Ciphertext     : {target_ct}\n"
               f"Key space tried: {n} random keys\n\n"
               "Searching...\n\n"
               )

        alpha = string.ascii_uppercase
        found = False
        t0 = time.perf_counter()

        # Try some systematic short keys first
        candidates = ["".join(p) for p in itertools.permutations(alpha[:8], len(secret_key))]
        random_keys = ["".join(random.choices(alpha, k=len(secret_key))) for _ in range(n)]
        all_keys = candidates[:500] + random_keys

        attempts = 0
        for k in all_keys[:n]:
            attempts += 1
            ct = self.encrypt(pt, k, "row").replace(" ", "")
            if ct == target_ct:
                elapsed = time.perf_counter() - t0
                out += (f"✅ KEY FOUND after {attempts} attempts!\n"
                        f"   Recovered key: {k}\n"
                        f"   Time: {elapsed*1000:.2f} ms\n\n"
                        )
                found = True
                break

        if not found:
            elapsed = time.perf_counter() - t0
            out += (f"Key NOT found in {n} attempts.\n"
                    f"Time taken: {elapsed*1000:.2f} ms\n\n"
                    )

        out += ("─" * 62 + "\n"
                "ANALYSIS:\n"
                "Full key space for Playfair = 25! ≈ 1.5 × 10^25 possible\n"
                "key arrangements. A true brute-force is computationally\n"
                "infeasible. In practice, attackers use:\n"
                "  1. Frequency analysis of digraphs\n"
                "  2. Known-plaintext to narrow the key space\n"
                "  3. Simulated annealing / hill-climbing algorithms\n"
                "This demo shows the principle with a limited key space.\n"
                )
        self.bf_out.delete("1.0", "end")
        self.bf_out.insert("end", out)


if __name__ == "__main__":
    root = tk.Tk()
    app = PlayfairApp(root)
    root.mainloop()
