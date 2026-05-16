"""
Project 2: Secure Message Integrity and Collision Analysis Using SHA-1
CSE3752 - Computer Networking: Security
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import hashlib
import time
import random
import string

class SHA1App:
    def __init__(self, root):
        self.root = root
        self.root.title("Project 2: SHA-1 Message Integrity & Collision Analysis")
        self.root.geometry("960x700")
        self.root.configure(bg="#1e1e2e")

        tk.Label(root, text="SHA-1: Message Integrity & Collision Analysis",
                 font=("Courier", 14, "bold"), bg="#1e1e2e", fg="#cdd6f4").pack(pady=8)

        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=10, pady=5)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e")
        style.configure("TNotebook.Tab", background="#313244", foreground="#cdd6f4", padding=[12, 5])
        style.map("TNotebook.Tab", background=[("selected", "#cba6f7")])

        self.tab1 = tk.Frame(nb, bg="#1e1e2e")
        self.tab2 = tk.Frame(nb, bg="#1e1e2e")
        self.tab3 = tk.Frame(nb, bg="#1e1e2e")
        self.tab4 = tk.Frame(nb, bg="#1e1e2e")

        nb.add(self.tab1, text="  Hash Generator  ")
        nb.add(self.tab2, text="  Integrity Verifier  ")
        nb.add(self.tab3, text="  Avalanche Effect  ")
        nb.add(self.tab4, text="  SHA-1 vs SHA-256  ")

        self._build_hash_tab()
        self._build_verify_tab()
        self._build_avalanche_tab()
        self._build_compare_tab()

    def sha1(self, msg):
        return hashlib.sha1(msg.encode()).hexdigest()

    def sha256(self, msg):
        return hashlib.sha256(msg.encode()).hexdigest()

    def _lbl(self, parent, text, fg="#a6e3a1"):
        return tk.Label(parent, text=text, bg="#1e1e2e", fg=fg, font=("Courier", 10))

    def _entry(self, parent, width=50):
        e = tk.Entry(parent, width=width, bg="#313244", fg="#cdd6f4",
                     insertbackground="white", font=("Courier", 11))
        return e

    def _btn(self, parent, text, cmd, color="#a6e3a1"):
        return tk.Button(parent, text=text, command=cmd,
                         bg=color, fg="#1e1e2e", font=("Courier", 10, "bold"),
                         relief="flat", padx=10, pady=4)

    def _stxt(self, parent, h=14):
        return scrolledtext.ScrolledText(parent, width=80, height=h,
                                          bg="#313244", fg="#cdd6f4",
                                          font=("Courier", 10))

    # ── Tab 1: Hash Generator ──
    def _build_hash_tab(self):
        f = self.tab1
        self._lbl(f, "Enter message to hash:").pack(pady=(12, 4))
        self.hash_entry = self._entry(f)
        self.hash_entry.pack(pady=4)
        self.hash_entry.insert(0, "Hello, World!")
        self._btn(f, "  GENERATE SHA-1 HASH  ", self._gen_hash).pack(pady=8)
        self.hash_out = self._stxt(f, 16)
        self.hash_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _gen_hash(self):
        msg = self.hash_entry.get()
        if not msg:
            messagebox.showwarning("Warning", "Please enter a message.")
            return
        t0 = time.perf_counter()
        h = self.sha1(msg)
        elapsed = time.perf_counter() - t0

        out = ("=" * 62 + "\n"
               "SHA-1 HASH GENERATION\n"
               "=" * 62 + "\n\n"
               f"Input Message : {msg}\n"
               f"Length        : {len(msg)} characters  ({len(msg.encode())} bytes)\n\n"
               f"SHA-1 Hash    : {h}\n"
               f"Bits          : 160 bits (40 hex characters)\n\n"
               "Bit Representation:\n")

        # Show hash as bits (first 32 bits for display)
        bin_rep = bin(int(h, 16))[2:].zfill(160)
        for i in range(0, 32, 8):
            out += f"  Byte {i//8+1:02d}: {bin_rep[i:i+8]}\n"
        out += "  ... (160 bits total)\n\n"
        out += f"⏱  Time: {elapsed*1000:.4f} ms\n"
        out += f"\nProperties:\n"
        out += f"  ✓ Fixed 160-bit output regardless of input length\n"
        out += f"  ✓ Deterministic: same input always → same hash\n"
        out += f"  ✓ Pre-image resistance (cannot reverse hash)\n"
        out += f"  ⚠ SHA-1 is DEPRECATED for security use (collisions found)\n"
        self.hash_out.delete("1.0", "end")
        self.hash_out.insert("end", out)

    # ── Tab 2: Integrity Verifier ──
    def _build_verify_tab(self):
        f = self.tab2
        self._lbl(f, "Original Message:").pack(pady=(12, 2))
        self.orig_msg = self._entry(f)
        self.orig_msg.pack(pady=3)
        self.orig_msg.insert(0, "Transfer $500 to account 12345")

        self._btn(f, "  SIGN (Generate Hash)  ", self._sign_msg, "#89dceb").pack(pady=6)

        self._lbl(f, "Stored SHA-1 Hash (auto-filled after signing):").pack(pady=(8, 2))
        self.stored_hash = self._entry(f)
        self.stored_hash.pack(pady=3)

        self._lbl(f, "Received Message (simulate tampering by editing below):").pack(pady=(8, 2))
        self.recv_msg = self._entry(f)
        self.recv_msg.pack(pady=3)

        self._btn(f, "  VERIFY INTEGRITY  ", self._verify_msg, "#a6e3a1").pack(pady=6)
        self.verify_out = self._stxt(f, 14)
        self.verify_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _sign_msg(self):
        msg = self.orig_msg.get()
        h = self.sha1(msg)
        self.stored_hash.delete(0, "end")
        self.stored_hash.insert(0, h)
        self.recv_msg.delete(0, "end")
        self.recv_msg.insert(0, msg)
        self.verify_out.delete("1.0", "end")
        self.verify_out.insert("end", f"✅ Message signed.\nSHA-1 Hash: {h}\n\nNow modify the 'Received Message' field to simulate tampering,\nthen click VERIFY INTEGRITY.\n")

    def _verify_msg(self):
        orig = self.orig_msg.get()
        stored = self.stored_hash.get()
        received = self.recv_msg.get()
        recv_hash = self.sha1(received)
        tampered = stored != recv_hash

        out = ("=" * 62 + "\n"
               "INTEGRITY VERIFICATION\n"
               "=" * 62 + "\n\n"
               f"Original Message  : {orig}\n"
               f"Received Message  : {received}\n\n"
               f"Stored Hash       : {stored}\n"
               f"Computed Hash     : {recv_hash}\n\n"
               )
        if not tampered:
            out += "✅ INTEGRITY VERIFIED — Message is authentic and unaltered.\n"
        else:
            out += "❌ INTEGRITY VIOLATION — Message has been TAMPERED!\n"
            out += f"\nHash mismatch detected:\n"
            diffs = [(i, c1, c2) for i, (c1, c2) in enumerate(zip(stored, recv_hash)) if c1 != c2]
            out += f"  Positions differing: {len(diffs)}/40 hex chars\n"
            out += "\nEven a 1-character change produces a completely different hash.\n"
            out += "This is the AVALANCHE EFFECT.\n"
        self.verify_out.delete("1.0", "end")
        self.verify_out.insert("end", out)

    # ── Tab 3: Avalanche Effect ──
    def _build_avalanche_tab(self):
        f = self.tab3
        self._lbl(f, "Avalanche Effect: Small input change → massive hash change",
                  "#f9e2af").pack(pady=(12, 4))
        self._lbl(f, "Base Message:").pack(pady=2)
        self.av_msg = self._entry(f)
        self.av_msg.pack(pady=3)
        self.av_msg.insert(0, "The quick brown fox")
        self._btn(f, "  ANALYZE AVALANCHE EFFECT  ", self._avalanche, "#f9e2af").pack(pady=8)
        self.av_out = self._stxt(f, 20)
        self.av_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _avalanche(self):
        msg = self.av_msg.get()
        if not msg:
            return
        h_orig = self.sha1(msg)
        results = []

        # Test several 1-character modifications
        modifications = [
            (msg + ".", "Appended '.'"),
            (msg + " ", "Appended space"),
            (msg[:-1] + chr(ord(msg[-1]) + 1) if msg else msg, "Last char +1"),
            (msg[0].swapcase() + msg[1:], "First char case flip"),
            (msg.replace("e", "E", 1), "First 'e' → 'E'"),
        ]

        out = ("=" * 66 + "\n"
               "AVALANCHE EFFECT ANALYSIS — SHA-1\n"
               "=" * 66 + "\n\n"
               f"Original message : {msg}\n"
               f"SHA-1 hash       : {h_orig}\n"
               f"                   {''.join(['▓' if c != '0' else '░' for c in h_orig[:40]])}\n\n"
               "─" * 66 + "\n"
               )

        for modified, desc in modifications:
            h_mod = self.sha1(modified)
            hex_diffs = sum(1 for a, b in zip(h_orig, h_mod) if a != b)
            # Bit-level difference
            orig_bits = bin(int(h_orig, 16))[2:].zfill(160)
            mod_bits = bin(int(h_mod, 16))[2:].zfill(160)
            bit_diffs = sum(1 for a, b in zip(orig_bits, mod_bits) if a != b)

            out += (f"Modification     : {desc}\n"
                    f"Modified message : {modified}\n"
                    f"SHA-1 hash       : {h_mod}\n"
                    f"Hex diff         : {hex_diffs}/40 chars ({hex_diffs/40*100:.1f}%)\n"
                    f"Bit diff         : {bit_diffs}/160 bits ({bit_diffs/160*100:.1f}%)\n"
                    + "─" * 66 + "\n"
                    )

        out += ("\nCONCLUSION:\n"
                "Any change to the input (even 1 bit) causes ~50% of output\n"
                "bits to flip. This is ideal avalanche behavior and is a key\n"
                "security property of cryptographic hash functions.\n\n"
                "SHA-1 exhibits good avalanche effect, BUT has collision\n"
                "vulnerabilities — use SHA-256 or SHA-3 for new systems.\n"
                )
        self.av_out.delete("1.0", "end")
        self.av_out.insert("end", out)

    # ── Tab 4: SHA-1 vs SHA-256 ──
    def _build_compare_tab(self):
        f = self.tab4
        self._lbl(f, "SHA-1 vs SHA-256 Comparison", "#89dceb").pack(pady=(12, 4))
        self._lbl(f, "Message:").pack(pady=2)
        self.cmp_msg = self._entry(f)
        self.cmp_msg.pack(pady=3)
        self.cmp_msg.insert(0, "CSE3752 Network Security")
        self._btn(f, "  COMPARE SHA-1 vs SHA-256  ", self._compare, "#89dceb").pack(pady=8)
        self.cmp_out = self._stxt(f, 22)
        self.cmp_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _compare(self):
        msg = self.cmp_msg.get()
        msgs = [msg, msg + ".", msg.upper(), "A" * 1000, "B" * 10000]
        labels = ["Normal", "1 char added", "Uppercase", "1000 A's", "10000 B's"]

        out = ("=" * 66 + "\n"
               "SHA-1 vs SHA-256 COMPARISON\n"
               "=" * 66 + "\n\n"
               f"{'Property':<25} {'SHA-1':<20} {'SHA-256'}\n"
               + "─" * 66 + "\n"
               f"{'Output size':<25} {'160 bits':<20} {'256 bits'}\n"
               f"{'Hex length':<25} {'40 chars':<20} {'64 chars'}\n"
               f"{'Security bits':<25} {'< 80 (broken)':<20} {'128 bits'}\n"
               f"{'Collision resistance':<25} {'BROKEN (2017)':<20} {'Secure'}\n"
               f"{'NIST recommendation':<25} {'DEPRECATED':<20} {'Approved'}\n"
               f"{'Used in TLS/HTTPS':<25} {'No (removed)':<20} {'Yes'}\n"
               f"{'Certificate use':<25} {'Phased out':<20} {'Standard'}\n"
               + "=" * 66 + "\n\n"
               "HASH OUTPUTS:\n\n"
               )

        for label, m in zip(labels, msgs):
            t0 = time.perf_counter()
            h1 = self.sha1(m)
            t1 = time.perf_counter()
            h2 = self.sha256(m)
            t2 = time.perf_counter()
            out += (f"Message: {label} ({len(m)} chars)\n"
                    f"  SHA-1  : {h1}  ({(t1-t0)*1000:.3f}ms)\n"
                    f"  SHA-256: {h2}  ({(t2-t1)*1000:.3f}ms)\n\n"
                    )

        out += ("─" * 66 + "\n"
                "KEY FINDINGS:\n"
                "1. SHA-1 produces shorter hashes (160 bits) — less collision resistant.\n"
                "2. SHA-256 outputs 256 bits — 2^96 times harder to collide.\n"
                "3. Google demonstrated a SHA-1 collision in 2017 (SHAttered attack).\n"
                "4. Speed is similar — no reason to use SHA-1 for new applications.\n"
                "5. Use SHA-256 (minimum) or SHA-3 for all new security applications.\n"
                )
        self.cmp_out.delete("1.0", "end")
        self.cmp_out.insert("end", out)


if __name__ == "__main__":
    root = tk.Tk()
    app = SHA1App(root)
    root.mainloop()
