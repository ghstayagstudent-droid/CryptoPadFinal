# CryptoPad — ElGamal educational encryption demo

## Run locally

Requires Python 3.10+.

```bash
cd backend
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:8080 (or http://localhost:8080). Do not open the HTML files directly; the Flask API must be running. Set the `PORT` environment variable before starting the app to use a different port.

## Quick user guide

1. Open the app and create a master key with at least 12 characters. Remember it so you can edit saved notes.
2. In the workspace, type a new note or use **Open note file** to preview an existing file. You can also drop a note file onto the editor.
3. Choose **Encrypt message**, then **Save as .txt**. The exported file contains encrypted content and a master-key-protected private key. CryptoPad remembers its read-only preview locally in the browser.
4. Choose or drop a file on the home page to see the preview if this browser has saved or unlocked it, or has its original session key. Choose **Edit message**, then enter the master key to move it to the workspace. Plain text files use the active session’s master key. JSON packets require their original active session.
5. In the workspace, open a file or paste a note into the result area and choose **Preview message** to view it read-only. To edit a saved note, open it from the home page as described above. After editing, choose **Re-encrypt message**, then **Save as .txt**.

The in-app **User guide** has the same workflow. Plain text and JSON imports are limited to 5 MB, and saved CryptoPad notes to 16 MB.

## Code layout

- `backend/app.py` serves the pages and handles HTTP/session requests.
- `backend/crypto_utils.py` contains packet encryption/decryption, key derivation, and base64 helpers.
- `frontend/index.html` is the landing page and saved-note decrypt form.
- `frontend/workspace.html` is the text editor and encryption workspace.
- `frontend/app.js` contains the same-origin API client, page interactions, and file import/drop behavior.
- `frontend/styles.css` contains shared responsive styling.

## What works

- Creates a temporary ElGamal public/private keypair.
- Encrypts plaintext using ElGamal ephemeral key agreement, HKDF-SHA256 and AES-256-GCM.
- Saves notes as `.txt` containers holding encrypted content and a master-key-protected private key.
- Decrypts saved note files with the master key, including after the server restarts.
- Remembers read-only previews in the browser that saved or unlocked the note. Clearing site data removes these previews.
- Copies the public key / packet and saves the encrypted note as a `.txt` file.
- Locking the workspace clears the active key from process memory.

## Important security limitations

This is an educational prototype, not a production secure-notes product. The ElGamal group arithmetic is implemented in this application using Python big integers; the symmetric authenticated encryption, HKDF, and Scrypt key wrapping use the `cryptography` package. It has not had a security audit. The active private key is held in process memory for the current session; each saved `.txt` file also contains a copy wrapped with the master key. Anyone with the file can attempt offline guesses against that master key, so choose a strong, unique key and keep it safe. If it is lost, the file cannot be decrypted. Do not enter passwords, personal data, or other sensitive information. Use a standardized, reviewed hybrid-encryption protocol and vetted key management for real applications.

The backend binds to 127.0.0.1 by default and has debug mode disabled.

CryptoPad stores remembered preview copies and their non-exportable browser keys in IndexedDB on supported browsers. Anyone using the same browser profile can view remembered previews, including after locking the workspace. Version 2 and 3 files from earlier releases carry public previews. Unlock and re-save them for a new encrypted-only copy. Copies already shared still contain the public preview.
