import os
import json
import hmac
import base64
import hashlib
import secrets
import string
import tempfile

import pyaes
from kivy.app import App
from kivy.clock import Clock
from kivy.core.clipboard import Clipboard
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.gridlayout import GridLayout
from kivy.uix.label import Label
from kivy.uix.button import Button
from kivy.uix.textinput import TextInput
from kivy.uix.popup import Popup
from kivy.uix.scrollview import ScrollView
from kivy.utils import platform
from kivy.graphics import Color, Rectangle


APP_NAME = "VAULT X"
VAULT_FILE = "vault.json"
KDF_N = 2 ** 14
KDF_R = 8
KDF_P = 1


def b64e(value):
    return base64.b64encode(value).decode("ascii")


def b64d(value):
    return base64.b64decode(value.encode("ascii"))


def derive_keys(master_password, salt):
    # Scrypt derives separate encryption and authentication keys.
    material = hashlib.scrypt(
        master_password.encode("utf-8"),
        salt=salt,
        n=KDF_N,
        r=KDF_R,
        p=KDF_P,
        dklen=64
    )
    return material[:32], material[32:]


def pad_pkcs7(data):
    amount = 16 - (len(data) % 16)
    return data + bytes([amount]) * amount


def unpad_pkcs7(data):
    if not data:
        raise ValueError("Invalid encrypted data")
    amount = data[-1]
    if amount < 1 or amount > 16 or data[-amount:] != bytes([amount]) * amount:
        raise ValueError("Invalid encrypted data")
    return data[:-amount]


def encrypt_payload(master_password, payload):
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    enc_key, mac_key = derive_keys(master_password, salt)
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = pyaes.AESModeOfOperationCBC(enc_key, iv=iv)
    padded = pad_pkcs7(plaintext)
    ciphertext = b"".join(cipher.encrypt(padded[i:i + 16]) for i in range(0, len(padded), 16))
    tag = hmac.new(mac_key, salt + iv + ciphertext, hashlib.sha256).digest()
    return {
        "version": 1,
        "kdf": "scrypt",
        "salt": b64e(salt),
        "iv": b64e(iv),
        "ciphertext": b64e(ciphertext),
        "hmac": b64e(tag)
    }


def decrypt_payload(master_password, blob):
    if blob.get("version") != 1 or blob.get("kdf") != "scrypt":
        raise ValueError("Unsupported vault format")
    salt = b64d(blob["salt"])
    iv = b64d(blob["iv"])
    ciphertext = b64d(blob["ciphertext"])
    supplied_tag = b64d(blob["hmac"])
    enc_key, mac_key = derive_keys(master_password, salt)
    expected_tag = hmac.new(mac_key, salt + iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(supplied_tag, expected_tag):
        raise ValueError("Wrong master password or damaged vault")
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("Invalid encrypted data")
    cipher = pyaes.AESModeOfOperationCBC(enc_key, iv=iv)
    padded = b"".join(cipher.decrypt(ciphertext[i:i + 16]) for i in range(0, len(ciphertext), 16))
    data = json.loads(unpad_pkcs7(padded).decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError("Vault data is invalid")
    return data


class VaultApp(App):
    def build(self):
        self.title = APP_NAME
        self.master_password = None
        self.entries = []
        self.search_text = ""
        self.root_box = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(10))
        with self.root_box.canvas.before:
            Color(0.035, 0.035, 0.045, 1)
            self.background_rect = Rectangle(pos=self.root_box.pos, size=self.root_box.size)
        self.root_box.bind(
            pos=lambda widget, value: setattr(self.background_rect, "pos", value),
            size=lambda widget, value: setattr(self.background_rect, "size", value)
        )
        self.show_lock_screen()
        return self.root_box

    @property
    def vault_path(self):
        return os.path.join(self.user_data_dir, VAULT_FILE)

    def set_background_style(self, widget):
        return widget

    def label(self, text, size=16, color=(1, 1, 1, 1), height=None):
        w = Label(text=text, font_size=sp(size), color=color,
                  size_hint_y=None, height=dp(height or 34),
                  halign="left", valign="middle")
        w.bind(size=lambda inst, val: setattr(inst, "text_size", (val[0], None)))
        return w

    def button(self, text, callback, danger=False, height=46):
        b = Button(
            text=text,
            size_hint_y=None,
            height=dp(height),
            background_normal="",
            background_color=(0.55, 0.06, 0.08, 1) if danger else (0.17, 0.17, 0.20, 1),
            color=(1, 1, 1, 1),
            font_size=dp(15)
        )
        b.bind(on_release=lambda *_: callback())
        return b

    def field(self, hint, password=False, multiline=False):
        return TextInput(
            hint_text=hint,
            password=password,
            multiline=multiline,
            size_hint_y=None,
            height=dp(48 if not multiline else 90),
            padding=(dp(12), dp(12)),
            background_normal="",
            background_active="",
            background_color=(0.12, 0.12, 0.14, 1),
            foreground_color=(1, 1, 1, 1),
            hint_text_color=(0.65, 0.65, 0.68, 1),
            cursor_color=(1, 0.25, 0.28, 1)
        )

    def reset_root(self):
        self.root_box.clear_widgets()

    def show_lock_screen(self):
        self.reset_root()
        self.root_box.add_widget(self.label("VAULT X", 30, (1, 0.20, 0.23, 1), 52))
        self.root_box.add_widget(self.label("PRIVATE PASSWORD VAULT", 12, (0.75, 0.75, 0.78, 1), 28))
        self.root_box.add_widget(self.label("Your vault is stored locally on this device and encrypted.", 14, height=54))
        self.master_input = self.field("Master password", password=True)
        self.root_box.add_widget(self.master_input)

        if os.path.exists(self.vault_path):
            self.root_box.add_widget(self.button("UNLOCK VAULT", self.unlock, danger=True))
            self.root_box.add_widget(self.button("I forgot my master password", self.no_recovery_info))
        else:
            self.root_box.add_widget(self.label("Create a strong master password (12+ characters).", 13, (0.9, 0.7, 0.7, 1), 44))
            self.confirm_input = self.field("Confirm master password", password=True)
            self.root_box.add_widget(self.confirm_input)
            self.root_box.add_widget(self.button("CREATE ENCRYPTED VAULT", self.create_vault, danger=True))

        self.root_box.add_widget(self.label("Important: there is no password reset. If you forget the master password, the vault cannot be recovered.", 12, (0.9, 0.65, 0.65, 1), 70))

    def no_recovery_info(self):
        self.message("No recovery", "For security, the master password is not stored. If you forget it, the encrypted vault cannot be opened.")

    def create_vault(self):
        password = self.master_input.text
        confirm = self.confirm_input.text
        if len(password) < 12:
            self.message("Password too short", "Use at least 12 characters. A longer passphrase is better.")
            return
        if password != confirm:
            self.message("Passwords do not match", "Enter the same master password in both fields.")
            return
        self.master_password = password
        self.entries = []
        self.save_vault()
        self.show_vault()

    def unlock(self):
        password = self.master_input.text
        if not password:
            self.message("Enter password", "Type your master password first.")
            return
        try:
            with open(self.vault_path, "r", encoding="utf-8") as f:
                blob = json.load(f)
            self.entries = decrypt_payload(password, blob)
            self.master_password = password
            self.show_vault()
        except Exception:
            self.message("Cannot unlock", "The master password is incorrect, or the vault file is damaged.")

    def save_vault(self):
        blob = encrypt_payload(self.master_password, self.entries)
        folder = os.path.dirname(self.vault_path)
        os.makedirs(folder, exist_ok=True)
        fd, temp_path = tempfile.mkstemp(prefix="vault_", suffix=".tmp", dir=folder)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(blob, f, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp_path, self.vault_path)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def show_vault(self):
        self.reset_root()
        top = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(8))
        top.add_widget(self.label("VAULT X", 24, (1, 0.20, 0.23, 1), 42))
        top.add_widget(self.button("LOCK", self.lock_vault, danger=True, height=42))
        self.root_box.add_widget(top)

        self.search_field = self.field("Search websites or usernames")
        self.search_field.bind(text=lambda *_: self.refresh_entries())
        self.root_box.add_widget(self.search_field)
        self.root_box.add_widget(self.button("+ ADD PASSWORD", self.add_entry_popup, danger=True))
        self.entries_box = GridLayout(cols=1, spacing=dp(8), size_hint_y=None)
        self.entries_box.bind(minimum_height=self.entries_box.setter("height"))
        scroll = ScrollView()
        scroll.add_widget(self.entries_box)
        self.root_box.add_widget(scroll)
        self.root_box.add_widget(self.label("Stored only on this device · encrypted at rest", 11, (0.65, 0.65, 0.68, 1), 24))
        self.refresh_entries()

    def refresh_entries(self):
        if not hasattr(self, "entries_box"):
            return
        self.entries_box.clear_widgets()
        query = self.search_field.text.lower() if hasattr(self, "search_field") else ""
        matches = [e for e in self.entries if query in (e.get("site", "") + " " + e.get("username", "")).lower()]
        if not matches:
            self.entries_box.add_widget(self.label("No saved passwords yet.", 14, (0.7, 0.7, 0.72, 1), 50))
            return
        for entry in matches:
            card = BoxLayout(orientation="vertical", padding=dp(10), spacing=dp(5), size_hint_y=None, height=dp(132))
            card.add_widget(self.label(entry.get("site", "Untitled"), 17, (1, 0.35, 0.38, 1), 28))
            card.add_widget(self.label(entry.get("username", ""), 12, (0.82, 0.82, 0.84, 1), 24))
            actions = BoxLayout(size_hint_y=None, height=dp(38), spacing=dp(6))
            actions.add_widget(self.button("COPY PASSWORD", lambda e=entry: self.copy_password(e), height=36))
            actions.add_widget(self.button("EDIT", lambda e=entry: self.edit_entry_popup(e), height=36))
            actions.add_widget(self.button("DELETE", lambda e=entry: self.delete_entry(e), danger=True, height=36))
            card.add_widget(actions)
            self.entries_box.add_widget(card)

    def add_entry_popup(self):
        self.entry_popup(None)

    def edit_entry_popup(self, entry):
        self.entry_popup(entry)

    def entry_popup(self, existing):
        content = BoxLayout(orientation="vertical", padding=dp(12), spacing=dp(8))
        site = self.field("Website / app name")
        username = self.field("Username / email")
        password = self.field("Password")
        notes = self.field("Notes (optional)", multiline=True)
        if existing:
            site.text = existing.get("site", "")
            username.text = existing.get("username", "")
            password.text = existing.get("password", "")
            notes.text = existing.get("notes", "")
        for w in (site, username, password, notes):
            content.add_widget(w)
        buttons = BoxLayout(size_hint_y=None, height=dp(46), spacing=dp(8))
        popup = Popup(title="Edit password" if existing else "Add password", content=content, size_hint=(0.92, 0.82))
        buttons.add_widget(self.button("CANCEL", popup.dismiss, height=42))
        def save():
            if not site.text.strip() or not password.text:
                self.message("Missing information", "Website/app name and password are required.")
                return
            record = {
                "id": existing.get("id") if existing else secrets.token_hex(8),
                "site": site.text.strip(),
                "username": username.text.strip(),
                "password": password.text,
                "notes": notes.text
            }
            if existing:
                index = next((i for i, e in enumerate(self.entries) if e.get("id") == existing.get("id")), None)
                if index is not None:
                    self.entries[index] = record
            else:
                self.entries.append(record)
            self.save_vault()
            popup.dismiss()
            self.refresh_entries()
        buttons.add_widget(self.button("SAVE", save, danger=True, height=42))
        content.add_widget(buttons)
        popup.open()

    def copy_password(self, entry):
        Clipboard.copy(entry.get("password", ""))
        self.message("Copied", "Password copied. Clear your clipboard after pasting; Android may also clear it automatically.")

    def delete_entry(self, entry):
        content = BoxLayout(orientation="vertical", padding=dp(12), spacing=dp(10))
        content.add_widget(self.label("Delete this saved login?", 15, height=48))
        buttons = BoxLayout(size_hint_y=None, height=dp(44), spacing=dp(8))
        popup = Popup(title="Confirm deletion", content=content, size_hint=(0.85, 0.30))
        buttons.add_widget(self.button("CANCEL", popup.dismiss, height=40))
        def confirm():
            self.entries = [e for e in self.entries if e.get("id") != entry.get("id")]
            self.save_vault()
            popup.dismiss()
            self.refresh_entries()
        buttons.add_widget(self.button("DELETE", confirm, danger=True, height=40))
        content.add_widget(buttons)
        popup.open()

    def lock_vault(self):
        self.master_password = None
        self.entries = []
        self.show_lock_screen()

    def on_pause(self):
        # Lock whenever Android sends the app to the background.
        self.lock_vault()
        return True

    def on_resume(self):
        pass

    def message(self, title, body):
        content = BoxLayout(orientation="vertical", padding=dp(12), spacing=dp(10))
        content.add_widget(self.label(body, 14, height=100))
        popup = Popup(title=title, content=content, size_hint=(0.88, 0.42))
        content.add_widget(self.button("OK", popup.dismiss, danger=True))
        popup.open()


def sp(value):
    return dp(value)


if __name__ == "__main__":
    VaultApp().run()
