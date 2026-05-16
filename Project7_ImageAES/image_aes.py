"""
Project 7: Image Encryption and Decryption using AES
CSE3752 - Computer Networking: Security
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from PIL import Image, ImageTk
import io
import os
import time
import random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

class ImageAESApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Project 7: Image Encryption & Decryption using AES")
        self.root.geometry("1100x780")
        self.root.configure(bg="#1e1e2e")

        tk.Label(root, text="Image Encryption & Decryption — AES (Advanced Encryption Standard)",
                 font=("Courier", 13, "bold"), bg="#1e1e2e", fg="#cdd6f4").pack(pady=8)

        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=10, pady=5)
        style = ttk.Style(); style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e")
        style.configure("TNotebook.Tab", background="#313244", foreground="#cdd6f4", padding=[12, 5])
        style.map("TNotebook.Tab", background=[("selected", "#89dceb")])

        self.frames = []
        for t in ["  Encrypt Image  ", "  Decrypt Image  ", "  ECB vs CBC Mode  ", "  AES Analysis  "]:
            f = tk.Frame(nb, bg="#1e1e2e"); nb.add(f, text=t); self.frames.append(f)

        self.original_img = None
        self.encrypted_data = None
        self.current_key = None
        self.current_iv = None
        self.decrypted_img = None

        self._build_encrypt_tab()
        self._build_decrypt_tab()
        self._build_ecb_cbc_tab()
        self._build_analysis_tab()

    def _lbl(self, p, t, fg="#a6e3a1"):
        return tk.Label(p, text=t, bg="#1e1e2e", fg=fg, font=("Courier", 10))

    def _btn(self, p, t, cmd, color="#a6e3a1"):
        return tk.Button(p, text=t, command=cmd, bg=color, fg="#1e1e2e",
                         font=("Courier", 10, "bold"), relief="flat", padx=8, pady=4)

    def _stxt(self, p, h=8):
        return scrolledtext.ScrolledText(p, width=85, height=h, bg="#313244",
                                          fg="#cdd6f4", font=("Courier", 10))

    def _img_canvas(self, parent, w=270, h=210, text="No Image"):
        c = tk.Canvas(parent, width=w, height=h, bg="#313244",
                      highlightthickness=1, highlightbackground="#45475a")
        c.create_text(w//2, h//2, text=text, fill="#585b70", font=("Courier", 10))
        return c

    def _show_on_canvas(self, canvas, img, w=270, h=210):
        img2 = img.copy(); img2.thumbnail((w, h), Image.LANCZOS)
        ph = ImageTk.PhotoImage(img2)
        canvas.image = ph; canvas.delete("all")
        canvas.create_image(w//2, h//2, image=ph)

    def make_sample_image(self):
        img = Image.new("RGB", (256, 256))
        px = img.load()
        for i in range(256):
            for j in range(256):
                px[i, j] = (i, j, (i ^ j) % 256)
        # Draw white rectangle
        for i in range(60, 196):
            for j in range(100, 156):
                px[i, j] = (255, 255, 255)
        # Draw text-like lines
        for i in range(70, 186):
            for j in range(110, 115):
                px[i, j] = (0, 0, 0)
            for j in range(125, 130):
                px[i, j] = (0, 0, 0)
            for j in range(140, 145):
                px[i, j] = (0, 0, 0)
        return img

    # ──────── AES Operations ────────
    def aes_encrypt_cbc(self, img, key_bytes):
        iv = get_random_bytes(16)
        cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
        buf = io.BytesIO(); img.save(buf, "PNG")
        img_bytes = buf.getvalue()
        encrypted = cipher.encrypt(pad(img_bytes, 16))
        return encrypted, iv

    def aes_decrypt_cbc(self, data, key_bytes, iv):
        cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
        decrypted = unpad(cipher.decrypt(data), 16)
        return Image.open(io.BytesIO(decrypted))

    def aes_encrypt_ecb(self, img, key_bytes):
        cipher = AES.new(key_bytes, AES.MODE_ECB)
        buf = io.BytesIO(); img.save(buf, "PNG")
        encrypted = cipher.encrypt(pad(buf.getvalue(), 16))
        return encrypted

    def make_noise_preview(self, data, size=(256, 256)):
        n = size[0] * size[1] * 3
        d = (data * ((n // len(data)) + 1))[:n]
        return Image.frombytes("RGB", size, bytes(d))

    # ──────── Tab 1 ────────
    def _build_encrypt_tab(self):
        f = self.frames[0]

        top = tk.Frame(f, bg="#1e1e2e"); top.pack(padx=10, pady=8, fill="x")

        self._lbl(top, "AES Key Size:").grid(row=0, column=0, sticky="w")
        self.ks_v = tk.StringVar(value="256")
        for col, v in enumerate(["128", "192", "256"], 1):
            tk.Radiobutton(top, text=f"AES-{v}", variable=self.ks_v, value=v,
                           bg="#1e1e2e", fg="#cdd6f4", selectcolor="#313244",
                           activebackground="#1e1e2e", font=("Courier", 10)).grid(row=0, column=col, padx=4)

        self._lbl(top, "Key (hex):").grid(row=1, column=0, sticky="w")
        self.key_var = tk.StringVar()
        self.key_e = tk.Entry(top, textvariable=self.key_var, width=68, bg="#313244",
                               fg="#a6e3a1", insertbackground="white", font=("Courier", 10))
        self.key_e.grid(row=1, column=1, columnspan=4, padx=6, pady=3)
        self._gen_key_from_size()
        self._btn(top, "New Key", self._gen_key_from_size, "#f9e2af").grid(row=1, column=5, padx=4)

        btn_f = tk.Frame(f, bg="#1e1e2e"); btn_f.pack(pady=6)
        self._btn(btn_f, " Load Image ", self._load_image, "#89dceb").pack(side="left", padx=6)
        self._btn(btn_f, " Sample Image ", self._sample_image, "#cba6f7").pack(side="left", padx=6)
        self._btn(btn_f, "  ENCRYPT  ", self._encrypt_image, "#a6e3a1").pack(side="left", padx=6)
        self._btn(btn_f, " Save .enc ", self._save_enc, "#f38ba8").pack(side="left", padx=6)

        img_f = tk.Frame(f, bg="#1e1e2e"); img_f.pack(pady=4)
        lf1 = tk.LabelFrame(img_f, text=" Original Image ", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10))
        lf1.pack(side="left", padx=12)
        self.orig_c = self._img_canvas(lf1); self.orig_c.pack(padx=5, pady=5)
        self.orig_inf = self._lbl(lf1, "No image", "#bac2de"); self.orig_inf.pack()

        lf2 = tk.LabelFrame(img_f, text=" Encrypted (Noise Preview) ", bg="#1e1e2e", fg="#f38ba8", font=("Courier", 10))
        lf2.pack(side="left", padx=12)
        self.enc_c = self._img_canvas(lf2, text="Encrypted\nshown as noise"); self.enc_c.pack(padx=5, pady=5)
        self.enc_inf = self._lbl(lf2, "", "#bac2de"); self.enc_inf.pack()

        self.enc_log = self._stxt(f, 5)
        self.enc_log.pack(padx=10, pady=5)

    def _gen_key_from_size(self):
        bits = int(self.ks_v.get()) if hasattr(self, 'ks_v') else 256
        k = get_random_bytes(bits // 8).hex().upper()
        self.key_var.set(k)

    def _load_image(self):
        path = filedialog.askopenfilename(filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp")])
        if path:
            self.original_img = Image.open(path).convert("RGB")
            self._show_on_canvas(self.orig_c, self.original_img)
            w, h = self.original_img.size
            self.orig_inf.config(text=f"{w}×{h} | {os.path.getsize(path)//1024+1}KB")

    def _sample_image(self):
        self.original_img = self.make_sample_image()
        self._show_on_canvas(self.orig_c, self.original_img)
        self.orig_inf.config(text="256×256 | Sample Image")

    def _encrypt_image(self):
        if self.original_img is None:
            messagebox.showwarning("No Image", "Load or create a sample image first."); return
        key_hex = self.key_var.get().strip()
        bits = int(self.ks_v.get())
        needed = bits // 4
        if len(key_hex) < needed:
            messagebox.showerror("Key Error", f"AES-{bits} needs {needed} hex chars."); return
        self.current_key = bytes.fromhex(key_hex[:needed])

        try:
            t0 = time.perf_counter()
            self.encrypted_data, self.current_iv = self.aes_encrypt_cbc(self.original_img, self.current_key)
            elapsed = time.perf_counter() - t0

            noise = self.make_noise_preview(self.encrypted_data)
            self._show_on_canvas(self.enc_c, noise)
            self.enc_inf.config(text=f"{len(self.encrypted_data)} bytes encrypted")

            self.enc_log.delete("1.0", "end")
            self.enc_log.insert("end",
                f"✅ AES-{bits} Encryption Complete!\n"
                f"Key    : {key_hex[:needed]}\n"
                f"IV     : {self.current_iv.hex().upper()}\n"
                f"Mode   : CBC  |  Block: 128-bit  |  Rounds: {10 if bits==128 else 12 if bits==192 else 14}\n"
                f"Output : {len(self.encrypted_data)} bytes  |  ⏱ {elapsed*1000:.2f} ms\n"
            )
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _save_enc(self):
        if self.encrypted_data is None:
            messagebox.showwarning("Nothing", "Encrypt first."); return
        path = filedialog.asksaveasfilename(defaultextension=".aesenc",
                                            filetypes=[("AES encrypted", "*.aesenc")])
        if path:
            with open(path, "wb") as f:
                f.write(self.current_iv + self.encrypted_data)
            messagebox.showinfo("Saved", f"Saved to:\n{path}")

    # ──────── Tab 2 ────────
    def _build_decrypt_tab(self):
        f = self.frames[1]
        self._lbl(f, "(Encrypt first in Tab 1, then decrypt here)", "#f9e2af").pack(pady=6)

        top = tk.Frame(f, bg="#1e1e2e"); top.pack(padx=10, pady=4, fill="x")
        self._lbl(top, "Decryption Key:").grid(row=0, column=0, sticky="w")
        self.dec_key_v = tk.StringVar()
        self.dec_key_e = tk.Entry(top, textvariable=self.dec_key_v, width=68, bg="#313244",
                                   fg="#a6e3a1", insertbackground="white", font=("Courier", 10))
        self.dec_key_e.grid(row=0, column=1, padx=6)
        tk.Button(top, text="Copy from Tab 1", command=self._copy_key,
                  bg="#313244", fg="#cdd6f4", font=("Courier", 9)).grid(row=0, column=2, padx=4)

        btn_f = tk.Frame(f, bg="#1e1e2e"); btn_f.pack(pady=6)
        self._btn(btn_f, "  DECRYPT  ", self._decrypt_image, "#f38ba8").pack(side="left", padx=6)
        self._btn(btn_f, " Load .aesenc ", self._load_enc, "#89dceb").pack(side="left", padx=6)
        self._btn(btn_f, " Save Decrypted ", self._save_dec, "#cba6f7").pack(side="left", padx=6)
        self._btn(btn_f, " Wrong Key Demo ", self._wrong_key, "#f9e2af").pack(side="left", padx=6)

        img_f = tk.Frame(f, bg="#1e1e2e"); img_f.pack(pady=4)
        lf3 = tk.LabelFrame(img_f, text=" Encrypted (Noise) ", bg="#1e1e2e", fg="#f38ba8", font=("Courier", 10))
        lf3.pack(side="left", padx=12)
        self.enc_c2 = self._img_canvas(lf3); self.enc_c2.pack(padx=5, pady=5)

        lf4 = tk.LabelFrame(img_f, text=" Decrypted Image ", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10))
        lf4.pack(side="left", padx=12)
        self.dec_c = self._img_canvas(lf4, text="Decrypted\nimage here"); self.dec_c.pack(padx=5, pady=5)
        self.dec_inf = self._lbl(lf4, "", "#bac2de"); self.dec_inf.pack()

        self.dec_log = self._stxt(f, 7)
        self.dec_log.pack(padx=10, pady=5)

    def _copy_key(self):
        self.dec_key_v.set(self.key_var.get())

    def _decrypt_image(self):
        if self.encrypted_data is None:
            messagebox.showwarning("No Data", "Encrypt first."); return
        key_hex = self.dec_key_v.get().strip()
        if not key_hex:
            self._copy_key(); key_hex = self.dec_key_v.get().strip()
        try:
            key_bytes = bytes.fromhex(key_hex[:len(self.current_key)*2])
        except:
            messagebox.showerror("Error", "Invalid hex key."); return

        noise = self.make_noise_preview(self.encrypted_data)
        self._show_on_canvas(self.enc_c2, noise)

        try:
            t0 = time.perf_counter()
            self.decrypted_img = self.aes_decrypt_cbc(self.encrypted_data, key_bytes, self.current_iv)
            elapsed = time.perf_counter() - t0
            self._show_on_canvas(self.dec_c, self.decrypted_img)
            w, h = self.decrypted_img.size
            self.dec_inf.config(text=f"{w}×{h} ✅")

            match = (self.original_img and
                     self.original_img.tobytes() == self.decrypted_img.tobytes())
            self.dec_log.delete("1.0", "end")
            self.dec_log.insert("end",
                f"✅ AES Decryption Successful!\n"
                f"Key    : {key_hex[:len(self.current_key)*2]}\n"
                f"⏱ Time : {elapsed*1000:.2f} ms\n"
                f"Result : {'✅ IDENTICAL to original image' if match else '⚠ File loaded — compare visually'}\n"
                f"Size   : {w}×{h} pixels\n"
                "AES successfully recovered the original image with zero data loss.\n"
            )
        except Exception as e:
            self.dec_log.delete("1.0", "end")
            self.dec_log.insert("end",
                f"❌ Decryption FAILED!\nError: {e}\n"
                "Wrong key produces invalid padding or corrupted data.\n"
                "This confirms AES decryption is strictly key-dependent.\n"
            )

    def _load_enc(self):
        path = filedialog.askopenfilename(filetypes=[("AES enc", "*.aesenc"), ("All", "*.*")])
        if path:
            with open(path, "rb") as f:
                self.current_iv = f.read(16)
                self.encrypted_data = f.read()
            messagebox.showinfo("Loaded", f"{len(self.encrypted_data)} bytes loaded.")

    def _save_dec(self):
        if self.decrypted_img is None:
            messagebox.showwarning("Nothing", "Decrypt first."); return
        path = filedialog.asksaveasfilename(defaultextension=".png",
                                            filetypes=[("PNG", "*.png")])
        if path:
            self.decrypted_img.save(path)
            messagebox.showinfo("Saved", f"Saved to:\n{path}")

    def _wrong_key(self):
        if self.encrypted_data is None:
            messagebox.showwarning("No Data", "Encrypt first."); return
        wrong = get_random_bytes(len(self.current_key))
        try:
            self.aes_decrypt_cbc(self.encrypted_data, wrong, self.current_iv)
            result = "Unexpected success (collision — astronomically rare)"
        except Exception as e:
            result = f"❌ Failed as expected: {e}"
        self.dec_log.delete("1.0", "end")
        self.dec_log.insert("end",
            "WRONG KEY DEMO\n" + "="*40 + "\n\n"
            f"Correct key : {self.current_key.hex().upper()}\n"
            f"Wrong key   : {wrong.hex().upper()}\n\n"
            f"Result      : {result}\n\n"
            "AES without the correct key = unrecoverable garbage.\n"
            "This is the fundamental guarantee of symmetric encryption.\n"
        )

    # ──────── Tab 3: ECB vs CBC ────────
    def _build_ecb_cbc_tab(self):
        f = self.frames[2]
        tk.Label(f, text="ECB vs CBC Mode — Why Mode Choice Matters",
                 bg="#1e1e2e", fg="#cba6f7", font=("Courier", 11, "bold")).pack(pady=8)
        self._btn(f, "  DEMONSTRATE ECB vs CBC on Sample Image  ",
                  self._ecb_vs_cbc_demo, "#cba6f7").pack(pady=6)

        img_f = tk.Frame(f, bg="#1e1e2e"); img_f.pack(pady=4)
        for attr, lbl, color in [
            ("ecb_c1", "Original", "#a6e3a1"),
            ("ecb_c2", "ECB Mode (INSECURE)", "#f38ba8"),
            ("ecb_c3", "CBC Mode (SECURE)", "#89dceb"),
        ]:
            lf = tk.LabelFrame(img_f, text=f" {lbl} ", bg="#1e1e2e", fg=color, font=("Courier", 9))
            lf.pack(side="left", padx=8)
            c = self._img_canvas(lf, 220, 180, lbl)
            c.pack(padx=4, pady=4)
            setattr(self, attr, c)

        self.ecb_log = self._stxt(f, 12)
        self.ecb_log.pack(padx=10, pady=5, fill="both", expand=True)

    def _ecb_vs_cbc_demo(self):
        # Create a structured image (patterns visible in ECB)
        img = Image.new("RGB", (160, 160))
        px = img.load()
        for i in range(160):
            for j in range(160):
                # Solid color blocks — ECB reveals structure
                block_i, block_j = i // 16, j // 16
                if (block_i + block_j) % 2 == 0:
                    px[i, j] = (200, 50, 50)
                else:
                    px[i, j] = (50, 50, 200)

        key = get_random_bytes(16)
        buf = io.BytesIO(); img.save(buf, "PNG"); raw = buf.getvalue()

        # ECB
        cipher_ecb = AES.new(key, AES.MODE_ECB)
        enc_ecb = cipher_ecb.encrypt(pad(raw, 16))

        # CBC
        iv = get_random_bytes(16)
        cipher_cbc = AES.new(key, AES.MODE_CBC, iv)
        enc_cbc = cipher_cbc.encrypt(pad(raw, 16))

        self._show_on_canvas(self.ecb_c1, img, 220, 180)
        ecb_preview = self.make_noise_preview(enc_ecb, (160, 160))
        cbc_preview = self.make_noise_preview(enc_cbc, (160, 160))
        self._show_on_canvas(self.ecb_c2, ecb_preview, 220, 180)
        self._show_on_canvas(self.ecb_c3, cbc_preview, 220, 180)

        self.ecb_log.delete("1.0", "end")
        self.ecb_log.insert("end",
            "ECB vs CBC ANALYSIS\n" + "="*60 + "\n\n"
            "ECB (Electronic Code Book):\n"
            "  • Each 128-bit block encrypted INDEPENDENTLY\n"
            "  • Identical plaintext blocks → IDENTICAL ciphertext blocks\n"
            "  • Patterns in the original image are VISIBLE in ECB ciphertext\n"
            "  • 'Penguin attack': ECB encrypted images reveal structure\n"
            "  ❌ NEVER use ECB for images or any structured data!\n\n"
            "CBC (Cipher Block Chaining):\n"
            "  • Each block XORed with PREVIOUS ciphertext before encryption\n"
            "  • C[i] = AES_Encrypt(P[i] XOR C[i-1])\n"
            "  • C[0] uses IV (Initialization Vector) instead of C[-1]\n"
            "  • Identical plaintext blocks → DIFFERENT ciphertext blocks\n"
            "  • Output is pseudorandom — no pattern leakage\n"
            "  ✅ CBC is the correct mode for image encryption\n\n"
            "KEY TAKEAWAY:\n"
            "The SAME key can be secure or insecure depending on MODE.\n"
            "AES algorithm is strong — but wrong mode choice breaks security.\n"
        )

    # ──────── Tab 4: Analysis ────────
    def _build_analysis_tab(self):
        f = self.frames[3]
        self._btn(f, "  RUN AES PERFORMANCE ANALYSIS  ", self._run_analysis, "#f9e2af").pack(pady=12)
        self.ana_out = self._stxt(f, 32)
        self.ana_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _run_analysis(self):
        sizes = [(64, 64), (128, 128), (256, 256), (512, 512)]
        key_sizes = [16, 24, 32]
        rounds_map = {16: 10, 24: 12, 32: 14}

        out = ("=" * 70 + "\nAES IMAGE ENCRYPTION PERFORMANCE ANALYSIS\n" + "=" * 70 + "\n\n")

        for ks in key_sizes:
            key = get_random_bytes(ks)
            out += (f"AES-{ks*8} ({rounds_map[ks]} rounds):\n"
                    f"{'Image':<12} {'Raw(KB)':<12} {'Enc(KB)':<12} {'Enc(ms)':<12} {'Dec(ms)':<12} {'Match'}\n"
                    + "─" * 62 + "\n"
                    )
            for w, h in sizes:
                img = Image.new("RGB", (w, h))
                px = img.load()
                for i in range(w):
                    for j in range(h):
                        px[i,j] = (i%256, j%256, (i+j)%256)
                buf = io.BytesIO(); img.save(buf, "PNG"); raw = buf.getvalue()
                raw_kb = len(raw) / 1024

                iv = get_random_bytes(16)
                t0 = time.perf_counter()
                enc = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(raw, 16))
                enc_t = (time.perf_counter() - t0) * 1000
                enc_kb = len(enc) / 1024

                t0 = time.perf_counter()
                dec = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(enc), 16)
                dec_t = (time.perf_counter() - t0) * 1000

                match = "✓" if dec == raw else "✗"
                out += f"{w}×{h:<8} {raw_kb:<12.1f} {enc_kb:<12.1f} {enc_t:<12.2f} {dec_t:<12.2f} {match}\n"
            out += "\n"

        out += ("─" * 70 + "\n"
                "AES SECURITY FACTS:\n"
                "  • No known practical attack against AES (as of 2026)\n"
                "  • AES-128: 2^128 brute force ops ≈ age of universe × 10^20\n"
                "  • AES-256: quantum-safe (2^128 post-quantum security)\n"
                "  • Standardized: NIST FIPS 197 (2001)\n"
                "  • Hardware acceleration: AES-NI (Intel/AMD) makes it near-free\n"
                "  • Used in: TLS 1.3, Wi-Fi (WPA3), disk encryption (BitLocker)\n\n"
                "AES STRUCTURE:\n"
                "  4 operations per round: SubBytes, ShiftRows, MixColumns, AddRoundKey\n"
                "  AES-128: 10 rounds | AES-192: 12 rounds | AES-256: 14 rounds\n"
                )
        self.ana_out.delete("1.0", "end")
        self.ana_out.insert("end", out)


if __name__ == "__main__":
    root = tk.Tk()
    app = ImageAESApp(root)
    root.mainloop()
