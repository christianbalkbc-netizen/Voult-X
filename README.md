# VAULT X — Android password vault

A local-only Android password manager prototype built with Python/Kivy.

## Security model

- All vault entries are encrypted before they are written to the app's private storage.
- Key derivation uses scrypt (`N=16384, r=8, p=1`) with a random 16-byte salt.
- Data encryption uses AES-256-CBC through the pure-Python `pyaes` package.
- Encrypt-then-MAC authentication uses HMAC-SHA256 with a separate derived key.
- Each save uses a fresh salt and IV.
- The app requests no network permission.
- The app locks when Android pauses it.

## Important limitations

- This is a personal-use prototype, not an independently audited password manager.
- There is no password recovery. If the master password is lost, the vault cannot be decrypted.
- Do not use it as your only password store until you have tested it and reviewed its security.
- Clipboard contents can remain available to other apps temporarily. Avoid copying passwords on shared devices.
- Uninstalling the app or clearing its storage can delete the vault. Make a secure backup before relying on it.
- Do not upload `vault.json` or any real passwords to GitHub.

## Build the APK with GitHub Actions (phone-only workflow)

1. Create a new GitHub repository named `vault-x`.
2. Upload these project files and folders to the repository:
   - `main.py`
   - `buildozer.spec`
   - `.github/workflows/build.yml`
3. Open the repository's **Actions** tab.
4. Select **Build Vault X APK**.
5. Press **Run workflow** and wait for the job to finish.
6. Open the completed workflow run, scroll to **Artifacts**, and download `Vault-X-Android-APK`.
7. Extract the ZIP on your phone. Install the APK. Android may ask you to allow installation from that browser or file manager.

## First launch

1. Create a long master passphrase (at least 12 characters; 16+ is better).
2. Confirm it.
3. Add a website/app, username, and password.
4. Lock the vault when finished.

## Project files

- `main.py` — Kivy app and encryption logic
- `buildozer.spec` — Android build configuration
- `.github/workflows/build.yml` — cloud APK build
