"""
Project 5: Image Encryption and Decryption using DES
CSE3752 - Computer Networking: Security
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from PIL import Image, ImageTk
import io
import os
import time
import random
import struct
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

class ImageDESApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Project 5: Image Encryption & Decryption using DES")
        self.root.geometry("1100x750")
        self.root.configure(bg="#1e1e2e")

        tk.Label(root, text="Image Encryption & Decryption — DES (Data Encryption Standard)",
                 font=("Courier", 13, "bold"), bg="#1e1e2e", fg="#cdd6f4").pack(pady=8)

        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=10, pady=5)
        style = ttk.Style(); style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e")
        style.configure("TNotebook.Tab", background="#313244", foreground="#cdd6f4", padding=[12, 5])
        style.map("TNotebook.Tab", background=[("selected", "#a6e3a1")])

        self.frames = []
        for t in ["  Encrypt Image  ", "  Decrypt Image  ", "  Analysis  "]:
            f = tk.Frame(nb, bg="#1e1e2e"); nb.add(f, text=t); self.frames.append(f)

        self.original_img = None
        self.encrypted_data = None
        self.current_key = None
        self.current_iv = None
        self.img_ext = ".png"

        self._build_encrypt_tab()
        self._build_decrypt_tab()
        self._build_analysis_tab()

    def _lbl(self, p, t, fg="#a6e3a1"):
        return tk.Label(p, text=t, bg="#1e1e2e", fg=fg, font=("Courier", 10))

    def _btn(self, p, t, cmd, color="#a6e3a1"):
        return tk.Button(p, text=t, command=cmd, bg=color, fg="#1e1e2e",
                         font=("Courier", 10, "bold"), relief="flat", padx=8, pady=4)

    def _img_placeholder(self, parent, w=280, h=220, text="No Image"):
        canvas = tk.Canvas(parent, width=w, height=h, bg="#313244", highlightthickness=1,
                           highlightbackground="#45475a")
        canvas.create_text(w//2, h//2, text=text, fill="#585b70", font=("Courier", 11))
        return canvas

    def _show_image_on_canvas(self, canvas, img, w=280, h=220):
        img_copy = img.copy()
        img_copy.thumbnail((w, h), Image.LANCZOS)
        photo = ImageTk.PhotoImage(img_copy)
        canvas.image = photo
        canvas.delete("all")
        x = (w - img_copy.width) // 2 + img_copy.width // 2
        y = (h - img_copy.height) // 2 + img_copy.height // 2
        canvas.create_image(x, y, image=photo)

    def create_sample_image(self):
        """Create a colorful sample image for demo"""
        img = Image.new("RGB", (200, 200))
        pixels = img.load()
        for i in range(200):
            for j in range(200):
                r = int(255 * (i / 200))
                g = int(255 * (j / 200))
                b = int(255 * ((i + j) / 400))
                pixels[i, j] = (r, g, b)
        # Add some text-like pattern
        for i in range(50, 150):
            for j in range(90, 110):
                pixels[i, j] = (255, 255, 255)
        return img

    # ──────── DES Operations ────────
    def des_encrypt_image(self, img, key_hex):
        key_bytes = bytes.fromhex(key_hex)[:8]  # DES uses 8-byte key
        key_bytes = key_bytes.ljust(8, b'\x00')
        iv = get_random_bytes(8)
        cipher = DES.new(key_bytes, DES.MODE_CBC, iv)
        # Convert image to bytes
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        img_bytes = buf.getvalue()
        # Encrypt
        padded = pad(img_bytes, DES.block_size)
        encrypted = cipher.encrypt(padded)
        return encrypted, iv, key_bytes

    def des_decrypt_image(self, encrypted_data, key_bytes, iv):
        cipher = DES.new(key_bytes, DES.MODE_CBC, iv)
        decrypted_padded = cipher.decrypt(encrypted_data)
        decrypted = unpad(decrypted_padded, DES.block_size)
        img = Image.open(io.BytesIO(decrypted))
        return img

    def make_noise_preview(self, encrypted_data, size=(200, 200)):
        """Create a visual noise image from encrypted bytes"""
        n_pixels = size[0] * size[1]
        data_slice = (encrypted_data * ((n_pixels * 3 // len(encrypted_data)) + 1))[:n_pixels * 3]
        img = Image.frombytes("RGB", size, bytes(data_slice[:n_pixels*3]))
        return img

    # ──────── Tab 1 ────────
    def _build_encrypt_tab(self):
        f = self.frames[0]
        top = tk.Frame(f, bg="#1e1e2e"); top.pack(padx=10, pady=8, fill="x")

        # Key
        self._lbl(top, "DES Key (16 hex chars = 8 bytes):").grid(row=0, column=0, sticky="w")
        self.key_e = tk.Entry(top, width=20, bg="#313244", fg="#cdd6f4",
                               insertbackground="white", font=("Courier", 11))
        self.key_e.grid(row=0, column=1, padx=8)
        self.key_e.insert(0, "133457799BBCDFF1")
        self._btn(top, "Random Key", self._rand_key, "#f9e2af").grid(row=0, column=2, padx=4)

        btn_frame = tk.Frame(f, bg="#1e1e2e"); btn_frame.pack(pady=5)
        self._btn(btn_frame, "  Load Image  ", self._load_image, "#89dceb").pack(side="left", padx=8)
        self._btn(btn_frame, "  Use Sample Image  ", self._use_sample, "#cba6f7").pack(side="left", padx=8)
        self._btn(btn_frame, "  ENCRYPT IMAGE  ", self._encrypt_image, "#a6e3a1").pack(side="left", padx=8)
        self._btn(btn_frame, "  Save Encrypted  ", self._save_encrypted, "#f38ba8").pack(side="left", padx=8)

        img_frame = tk.Frame(f, bg="#1e1e2e"); img_frame.pack(pady=5)
        # Original
        lf1 = tk.LabelFrame(img_frame, text=" Original Image ", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10))
        lf1.pack(side="left", padx=10)
        self.orig_canvas = self._img_placeholder(lf1)
        self.orig_canvas.pack(padx=5, pady=5)
        self.orig_info = self._lbl(lf1, "No image loaded", "#bac2de")
        self.orig_info.pack()

        # Encrypted
        lf2 = tk.LabelFrame(img_frame, text=" Encrypted (Visual Noise) ", bg="#1e1e2e", fg="#f38ba8", font=("Courier", 10))
        lf2.pack(side="left", padx=10)
        self.enc_canvas = self._img_placeholder(lf2, text="Encrypted data\n(shown as noise)")
        self.enc_canvas.pack(padx=5, pady=5)
        self.enc_info = self._lbl(lf2, "", "#bac2de")
        self.enc_info.pack()

        self.enc_log = scrolledtext.ScrolledText(f, width=85, height=6, bg="#313244", fg="#cdd6f4", font=("Courier", 9))
        self.enc_log.pack(padx=10, pady=5)

    def _rand_key(self):
        k = get_random_bytes(8).hex().upper()
        self.key_e.delete(0, "end"); self.key_e.insert(0, k)

    def _load_image(self):
        path = filedialog.askopenfilename(filetypes=[("Image files", "*.png *.jpg *.jpeg *.bmp *.gif")])
        if path:
            self.original_img = Image.open(path).convert("RGB")
            self.img_ext = os.path.splitext(path)[1]
            self._show_image_on_canvas(self.orig_canvas, self.original_img)
            w, h = self.original_img.size
            self.orig_info.config(text=f"{w}×{h} | {os.path.getsize(path)//1024}KB")

    def _use_sample(self):
        self.original_img = self.create_sample_image()
        self._show_image_on_canvas(self.orig_canvas, self.original_img)
        self.orig_info.config(text="200×200 | Sample Image")

    def _encrypt_image(self):
        if self.original_img is None:
            messagebox.showwarning("No Image", "Load or use a sample image first."); return
        key = self.key_e.get().strip()
        if len(key) < 16:
            messagebox.showerror("Key Error", "Key must be 16 hex characters (8 bytes)."); return

        t0 = time.perf_counter()
        self.encrypted_data, self.current_iv, self.current_key = self.des_encrypt_image(self.original_img, key)
        elapsed = time.perf_counter() - t0

        noise_img = self.make_noise_preview(self.encrypted_data)
        self._show_image_on_canvas(self.enc_canvas, noise_img)
        self.enc_info.config(text=f"Encrypted: {len(self.encrypted_data)} bytes")

        self.enc_log.delete("1.0", "end")
        self.enc_log.insert("end",
            f"✅ DES Encryption Complete!\n"
            f"Key       : {key}\n"
            f"IV (hex)  : {self.current_iv.hex().upper()}\n"
            f"Mode      : CBC (Cipher Block Chaining)\n"
            f"Block size: 8 bytes (64 bits)\n"
            f"Data size : {len(self.encrypted_data)} bytes\n"
            f"⏱ Time    : {elapsed*1000:.2f} ms\n"
            f"Go to 'Decrypt Image' tab to verify.\n"
        )

    def _save_encrypted(self):
        if self.encrypted_data is None:
            messagebox.showwarning("Nothing to save", "Encrypt an image first."); return
        path = filedialog.asksaveasfilename(defaultextension=".enc",
                                            filetypes=[("Encrypted file", "*.enc")])
        if path:
            with open(path, "wb") as f:
                f.write(self.current_iv)
                f.write(self.encrypted_data)
            messagebox.showinfo("Saved", f"Encrypted data saved to:\n{path}")

    # ──────── Tab 2 ────────
    def _build_decrypt_tab(self):
        f = self.frames[1]
        tk.Label(f, text="Decrypt the encrypted image using the same key",
                 bg="#1e1e2e", fg="#f9e2af", font=("Courier", 10)).pack(pady=8)

        top = tk.Frame(f, bg="#1e1e2e"); top.pack(padx=10, pady=5, fill="x")
        self._lbl(top, "Decryption Key:").grid(row=0, column=0, sticky="w")
        self.dec_key_e = tk.Entry(top, width=25, bg="#313244", fg="#cdd6f4",
                                   insertbackground="white", font=("Courier", 11))
        self.dec_key_e.grid(row=0, column=1, padx=8)
        self.dec_key_e.insert(0, "133457799BBCDFF1")

        btn_f = tk.Frame(f, bg="#1e1e2e"); btn_f.pack(pady=5)
        self._btn(btn_f, "  DECRYPT IMAGE  ", self._decrypt_image, "#f38ba8").pack(side="left", padx=8)
        self._btn(btn_f, "  Load .enc File  ", self._load_enc, "#89dceb").pack(side="left", padx=8)
        self._btn(btn_f, "  Save Decrypted  ", self._save_decrypted, "#cba6f7").pack(side="left", padx=8)

        img_frame = tk.Frame(f, bg="#1e1e2e"); img_frame.pack(pady=5)
        lf3 = tk.LabelFrame(img_frame, text=" Encrypted (Noise) ", bg="#1e1e2e", fg="#f38ba8", font=("Courier", 10))
        lf3.pack(side="left", padx=10)
        self.enc_canvas2 = self._img_placeholder(lf3, text="Encrypted data")
        self.enc_canvas2.pack(padx=5, pady=5)

        lf4 = tk.LabelFrame(img_frame, text=" Decrypted Image ", bg="#1e1e2e", fg="#a6e3a1", font=("Courier", 10))
        lf4.pack(side="left", padx=10)
        self.dec_canvas = self._img_placeholder(lf4, text="Decrypted image\nappears here")
        self.dec_canvas.pack(padx=5, pady=5)
        self.dec_info = self._lbl(lf4, "", "#bac2de")
        self.dec_info.pack()

        self.dec_log = scrolledtext.ScrolledText(f, width=85, height=7, bg="#313244", fg="#cdd6f4", font=("Courier", 9))
        self.dec_log.pack(padx=10, pady=5)

        self.decrypted_img = None

    def _decrypt_image(self):
        if self.encrypted_data is None:
            messagebox.showwarning("No Data", "Encrypt an image first or load a .enc file."); return
        key = self.dec_key_e.get().strip()
        key_bytes = bytes.fromhex(key)[:8].ljust(8, b'\x00')

        try:
            noise_img = self.make_noise_preview(self.encrypted_data)
            self._show_image_on_canvas(self.enc_canvas2, noise_img)

            t0 = time.perf_counter()
            self.decrypted_img = self.des_decrypt_image(self.encrypted_data, key_bytes, self.current_iv)
            elapsed = time.perf_counter() - t0

            self._show_image_on_canvas(self.dec_canvas, self.decrypted_img)
            w, h = self.decrypted_img.size
            self.dec_info.config(text=f"{w}×{h} | Decrypted OK")

            # Compare with original
            match = "✅ IDENTICAL to original" if (self.original_img and
                     self.original_img.tobytes() == self.decrypted_img.tobytes()) else "⚠ Loaded from file"

            self.dec_log.delete("1.0", "end")
            self.dec_log.insert("end",
                f"✅ DES Decryption Complete!\n"
                f"Key       : {key}\n"
                f"Mode      : CBC\n"
                f"⏱ Time    : {elapsed*1000:.2f} ms\n"
                f"Result    : {match}\n"
                f"Image size: {w}×{h} pixels\n"
            )
        except Exception as e:
            self.dec_log.delete("1.0", "end")
            self.dec_log.insert("end", f"❌ Decryption FAILED!\nError: {e}\n"
                                "Wrong key produces garbled/unreadable data.\n"
                                "This demonstrates that DES is key-dependent.\n")

    def _load_enc(self):
        path = filedialog.askopenfilename(filetypes=[("Encrypted file", "*.enc")])
        if path:
            with open(path, "rb") as f:
                self.current_iv = f.read(8)
                self.encrypted_data = f.read()
            messagebox.showinfo("Loaded", f"Encrypted file loaded: {len(self.encrypted_data)} bytes")

    def _save_decrypted(self):
        if not hasattr(self, "decrypted_img") or self.decrypted_img is None:
            messagebox.showwarning("Nothing to save", "Decrypt an image first."); return
        path = filedialog.asksaveasfilename(defaultextension=".png",
                                            filetypes=[("PNG", "*.png"), ("JPEG", "*.jpg")])
        if path:
            self.decrypted_img.save(path)
            messagebox.showinfo("Saved", f"Decrypted image saved to:\n{path}")

    # ──────── Tab 3 ────────
    def _build_analysis_tab(self):
        f = self.frames[2]
        btn_f = tk.Frame(f, bg="#1e1e2e"); btn_f.pack(pady=10)
        self._btn(btn_f, "  RUN PERFORMANCE ANALYSIS  ", self._run_analysis, "#f9e2af").pack(side="left", padx=8)
        self._btn(btn_f, "  WRONG KEY DEMO  ", self._wrong_key_demo, "#f38ba8").pack(side="left", padx=8)

        self.analysis_out = scrolledtext.ScrolledText(f, width=88, height=30, bg="#313244", fg="#cdd6f4", font=("Courier", 10))
        self.analysis_out.pack(padx=10, pady=5, fill="both", expand=True)

    def _run_analysis(self):
        key = bytes.fromhex("133457799BBCDFF1")
        sizes = [(50, 50), (100, 100), (200, 200), (400, 400)]
        out = ("=" * 66 + "\nDES IMAGE ENCRYPTION PERFORMANCE ANALYSIS\n" + "=" * 66 + "\n\n"
               f"{'Image Size':<16} {'Raw (bytes)':<14} {'Enc (bytes)':<14} {'Enc Time':<12} {'Dec Time':<12} {'Overhead'}\n"
               + "─" * 66 + "\n"
               )
        for w, h in sizes:
            img = Image.new("RGB", (w, h), color=(random.randint(0,255), random.randint(0,255), random.randint(0,255)))
            buf = io.BytesIO(); img.save(buf, "PNG"); raw_size = len(buf.getvalue())

            t0 = time.perf_counter()
            iv = get_random_bytes(8)
            cipher = DES.new(key, DES.MODE_CBC, iv)
            enc_data = cipher.encrypt(pad(buf.getvalue(), 8))
            enc_time = time.perf_counter() - t0

            t0 = time.perf_counter()
            cipher2 = DES.new(key, DES.MODE_CBC, iv)
            dec = unpad(cipher2.decrypt(enc_data), 8)
            dec_time = time.perf_counter() - t0

            overhead = (len(enc_data) - raw_size) / raw_size * 100
            out += (f"{w}×{h:<12} {raw_size:<14} {len(enc_data):<14} "
                    f"{enc_time*1000:.2f}ms{'':8} {dec_time*1000:.2f}ms{'':8} {overhead:.1f}%\n"
                    )

        out += ("\n" + "─" * 66 + "\n"
                "DES SECURITY NOTES:\n"
                "  Key size   : 56 bits effective (8 bytes, 8 parity bits)\n"
                "  Block size : 64 bits (8 bytes)\n"
                "  Rounds     : 16 Feistel rounds\n"
                "  Mode used  : CBC (Cipher Block Chaining)\n"
                "  Weakness   : 56-bit key → brute force in ~2^56 ≈ 72 trillion ops\n"
                "  Status     : DEPRECATED for security-critical applications\n"
                "  Successor  : Triple-DES (3DES) → AES\n\n"
                "CBC MODE BENEFITS:\n"
                "  • Each block XORed with previous ciphertext before encryption\n"
                "  • Identical plaintext blocks → different ciphertext (unlike ECB)\n"
                "  • IV (Initialization Vector) must be random and unique per message\n"
                "  • Provides semantic security for image data\n"
                )
        self.analysis_out.delete("1.0", "end")
        self.analysis_out.insert("end", out)

    def _wrong_key_demo(self):
        if self.encrypted_data is None:
            messagebox.showwarning("No Data", "Encrypt an image first."); return
        wrong_key = get_random_bytes(8)
        try:
            cipher = DES.new(wrong_key, DES.MODE_CBC, self.current_iv)
            dec = cipher.decrypt(self.encrypted_data)
            Image.open(io.BytesIO(unpad(dec, 8)))
            result = "Decryption unexpectedly succeeded (extremely rare)"
        except Exception as e:
            result = f"❌ Decryption FAILED with wrong key (as expected)\n   Error: {e}"

        self.analysis_out.delete("1.0", "end")
        self.analysis_out.insert("end",
            "WRONG KEY DEMONSTRATION\n" + "=" * 40 + "\n\n"
            f"Correct key  : {self.current_key.hex().upper()}\n"
            f"Wrong key    : {wrong_key.hex().upper()}\n\n"
            f"Result       : {result}\n\n"
            "This confirms: DES decryption with incorrect key\n"
            "produces garbage data (padding error or corrupted image).\n"
            "The image is unrecoverable without the correct key.\n"
        )


if __name__ == "__main__":
    root = tk.Tk()
    app = ImageDESApp(root)
    root.mainloop()
