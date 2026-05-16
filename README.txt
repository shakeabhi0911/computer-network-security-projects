╔══════════════════════════════════════════════════════════════════╗
║   CSE3752 — Computer Networking: Security                        ║
║   All 10 Projects — Setup & Run Guide                            ║
║   Department of CSE, ITER, SOA University                        ║
╚══════════════════════════════════════════════════════════════════╝

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 STEP 1 — INSTALL PYTHON (one-time)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Download Python 3.10+ from: https://www.python.org/downloads/
  ✅ During install → CHECK "Add Python to PATH"

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 STEP 2 — INSTALL LIBRARIES (one-time, run this once)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Open Command Prompt / Terminal and run:

    pip install pycryptodome Pillow numpy

  On Linux/Mac if needed:
    pip3 install pycryptodome Pillow numpy

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 STEP 3 — RUN EACH PROJECT
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Navigate into each project folder and run:

  Project 1 — Hill Cipher:
    cd Project1_HillCipher
    python hill_cipher.py

  Project 2 — SHA-1 Analysis:
    cd Project2_SHA1
    python sha1_analysis.py

  Project 3 — Playfair Cipher:
    cd Project3_Playfair
    python playfair_cipher.py

  Project 4 — RSA Cryptosystem:
    cd Project4_RSA
    python rsa_demo.py

  Project 5 — Image DES:
    cd Project5_ImageDES
    python image_des.py

  Project 6 — Triple DES:
    cd Project6_TripleDES
    python triple_des.py

  Project 7 — Image AES:
    cd Project7_ImageAES
    python image_aes.py

  Project 8 — Secure Messaging (DES+RSA):
    cd Project8_SecureMessaging
    python secure_messaging.py

  Project 9 — Secure File Sharing (DES+DH):
    cd Project9_SecureFileSharing
    python secure_file_sharing.py

  Project 10 — Secure Email (AES+RSA):
    cd Project10_SecureEmail
    python secure_email.py

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 HOW TO TEST EACH PROJECT (for evaluation)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

PROJECT 1 — Hill Cipher
  Tab "Encrypt/Decrypt":
    → Enter plaintext "HELLO" → Click ENCRYPT → See ciphertext
    → Click DECRYPT → Confirm output matches original
    → Try 3x3 matrix using "Load 3x3 Default"
  Tab "Key Sensitivity":
    → Enter plaintext → Click RUN SENSITIVITY
    → Observe % of bits changed with 1-element key change
  Tab "Known-Plaintext Attack":
    → Click LAUNCH ATTACK → Key should be recovered ✅
  Tab "Hill vs AES Comparison":
    → Read the comparison table

PROJECT 2 — SHA-1
  Tab "Hash Generator":
    → Type any message → GENERATE SHA-1 → See 160-bit hash
  Tab "Integrity Verifier":
    → Click SIGN → Then modify the received message → VERIFY
    → Should say "INTEGRITY VIOLATION" ✅
  Tab "Avalanche Effect":
    → ANALYZE AVALANCHE → See ~50% bit change from 1-char diff
  Tab "SHA-1 vs SHA-256":
    → COMPARE → See both hashes + speed comparison

PROJECT 3 — Playfair Cipher
  Tab "Encrypt/Decrypt":
    → Key: MONARCHY, Plaintext: HIDE THE GOLD → ENCRYPT
    → Same key → DECRYPT → Verify match
  Tab "Matrix Variants":
    → COMPARE MATRIX STRUCTURES → See row vs col-wise ciphertext
  Tab "Cryptanalysis":
    → Click LAUNCH BRUTE FORCE ATTACK
    → Watch search attempts and result

PROJECT 4 — RSA
  Tab "Key Generation":
    → Click "Use Small Primes" → GENERATE RSA KEYS
    → Verify e×d mod φ(n) = 1 ✅
  Tab "Encrypt/Decrypt":
    → Message: 42 → ENCRYPT → DECRYPT → Verify match
    → FULL DEMO → All test cases pass ✅
  Tab "ASCII Mode":
    → First use "Use Medium Primes" for key gen (n > 127)
    → Type "Hello RSA" → ENCRYPT & DECRYPT STRING

PROJECT 5 — Image DES
  Tab "Encrypt Image":
    → Click "Use Sample Image" → ENCRYPT IMAGE
    → See colorful noise preview ✅
  Tab "Decrypt Image":
    → Click "Copy from Tab 1" (auto-fills key)
    → DECRYPT IMAGE → Should show original image ✅
    → Try "Wrong Key Demo" → Should fail ✅
  Tab "Analysis":
    → RUN PERFORMANCE ANALYSIS → See timing for diff sizes
    → WRONG KEY DEMO → Confirms key-dependency

PROJECT 6 — Triple DES
  Tab "Encrypt/Decrypt":
    → Type message → ENCRYPT → DECRYPT → Verify match ✅
    → Try wrong key to show failure
  Tab "Key Management":
    → Generate EDE3 Key → Show Key Analysis
  Tab "3DES vs DES vs AES":
    → RUN PERFORMANCE BENCHMARK → See speed comparison

PROJECT 7 — Image AES
  Tab "Encrypt Image":
    → "Sample Image" → Select AES-256 → ENCRYPT
    → See noise preview ✅
  Tab "Decrypt Image":
    → "Copy from Tab 1" → DECRYPT → Original image restored ✅
  Tab "ECB vs CBC":
    → DEMONSTRATE ECB vs CBC → See why CBC is secure ✅
  Tab "AES Analysis":
    → RUN ANALYSIS → Performance for AES-128/192/256

PROJECT 8 — Secure Messaging
  Tab "Key Setup":
    → Click "Use Small Primes" for both → GENERATE KEYS ✅
  Tab "Send Message":
    → From: Alice, To: Bob → Type message → SEND
    → Watch all 6 encryption steps in the log ✅
  Tab "Message Log":
    → See sent message history
  Tab "Protocol Flow":
    → Read the E2E protocol documentation

PROJECT 9 — Secure File Sharing
  Tab "DH Key Exchange":
    → Click "Small (p=2039)" preset
    → Set Alice private=10, Bob private=25
    → RUN DIFFIE-HELLMAN → Shared secret matches ✅
  Tab "Encrypt File":
    → "Use Sample Text" → ENCRYPT & SHARE FILE ✅
  Tab "Decrypt File":
    → DECRYPT FILE → See original content restored ✅
    → WRONG KEY DEMO → Decryption fails ✅
  Tab "Step-by-Step Demo":
    → RUN STEP-BY-STEP → See full DH calculation

PROJECT 10 — Secure Email
  Tab "User Setup":
    → "Quick Setup: Alice + Bob + Eve" → All 3 registered ✅
  Tab "Compose & Send":
    → From: Alice, To: Bob → SEND SECURE EMAIL ✅
    → Also click "TAMPER & SEND (Demo)"
  Tab "Inbox":
    → Select "Bob" → Refresh Inbox
    → Select an email → READ & VERIFY
    → Check: AES decryption ✅ + Signature ✅
    → Tampered email → Signature shows ❌ INVALID ✅
  Tab "Security Analysis":
    → RUN PERFORMANCE BENCHMARK
    → MAN-IN-MIDDLE DEMO → Attack fails ✅

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 TROUBLESHOOTING
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Error: "No module named Crypto"
  → Run: pip install pycryptodome

  Error: "No module named PIL"
  → Run: pip install Pillow

  Error: "No module named numpy"
  → Run: pip install numpy

  Error: "python not found"
  → Use python3 instead of python
  → Or reinstall Python with "Add to PATH" checked

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 LIBRARIES USED
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  pycryptodome  — DES, 3DES, AES, RSA operations
  Pillow        — Image loading, display, processing
  numpy         — Matrix operations (Hill Cipher)
  tkinter       — GUI (built into Python, no install needed)
  hashlib       — SHA-1, SHA-256 (built into Python)
  All other modules (math, random, os, time) are built-in.
