import os
import json
import base64
import hashlib
import datetime
from pathlib import Path
from Crypto.Cipher import AES, DES3, DES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
import secrets
import string
import zlib

# ==================== CONFIGURATION ====================
VAULT_DIR = Path(__file__).resolve().parent.parent / "vault"
METADATA_FILE = VAULT_DIR / "vault_metadata.json"
KEY_LENGTHS = {"AES": 32, "DES3": 24, "DES": 8}
ITERATIONS = 200_000
BLOCK_SIZES = {"AES": 16, "DES3": 8, "DES": 8}
SALT_FILE = VAULT_DIR / "salt.bin"
VERSIONS_DIR = VAULT_DIR / "versions"
VERSIONS_DIR.mkdir(parents=True, exist_ok=True)
AUDIT_LOG_FILE = VAULT_DIR / "vault_audit.log"
NOTES_FILE = VAULT_DIR / "vault_notes.json"
EXPORT_META_FILE = VAULT_DIR / "vault_metadata_export.json"

# Ensure vault directory exists
VAULT_DIR.mkdir(parents=True, exist_ok=True)

# ==================== UTILS ====================
def get_supported_algorithms():
    return ["AES", "DES3", "DES"]

def _get_salt() -> bytes:
    if SALT_FILE.exists():
        return SALT_FILE.read_bytes()
    salt = get_random_bytes(16)
    SALT_FILE.write_bytes(salt)
    return salt

def _derive_key(password: bytes, salt: bytes, algo: str) -> bytes:
    return PBKDF2(password, salt, dkLen=KEY_LENGTHS[algo], count=ITERATIONS)

def _pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - len(data) % block_size
    return data + bytes([pad_len] * pad_len)

def _unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    if not 0 < pad_len <= max(BLOCK_SIZES.values()):
        raise ValueError("Invalid padding detected.")
    return data[:-pad_len]

def compress_data(data: bytes) -> bytes:
    return zlib.compress(data)

def decompress_data(data: bytes) -> bytes:
    return zlib.decompress(data)

def log_audit(action, filename=None, details=None):
    entry = {
        "timestamp": datetime.datetime.now().isoformat(),
        "action": action,
        "file": filename,
        "details": details
    }
    with open(AUDIT_LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

def password_strength(password):
    score = 0
    issues = []
    if len(password) >= 8:
        score += 1
    else:
        issues.append("Too short")
    if any(c.islower() for c in password):
        score += 1
    else:
        issues.append("No lowercase")
    if any(c.isupper() for c in password):
        score += 1
    else:
        issues.append("No uppercase")
    if any(c.isdigit() for c in password):
        score += 1
    else:
        issues.append("No digit")
    if any(c in string.punctuation for c in password):
        score += 1
    else:
        issues.append("No symbol")
    return min(score, 4), issues

def random_password(length=20):
    chars = string.ascii_letters + string.digits + string.punctuation
    return ''.join(secrets.choice(chars) for _ in range(length))

# ==================== METADATA ====================
def _get_metadata() -> dict:
    if METADATA_FILE.exists():
        with open(METADATA_FILE, "r") as f:
            return json.load(f)
    return {}

def _save_metadata(data: dict):
    with open(METADATA_FILE, "w") as f:
        json.dump(data, f, indent=2)

def get_encrypted_files():
    return list(_get_metadata().keys())

def get_file_details(encrypted_filename: str):
    metadata = _get_metadata().get(encrypted_filename)
    if not metadata:
        raise FileNotFoundError("No metadata for this file.")
    path = VAULT_DIR / encrypted_filename
    details = {
        "encrypted_name": encrypted_filename,
        "original_name": metadata.get("original_name"),
        "size": metadata.get("size") if metadata.get("size") is not None else (path.stat().st_size if path.exists() else 0),
        "date": metadata.get("date"),
        "checksum": metadata.get("checksum"),
        "imported": metadata.get("imported", False),
        "last_modified": datetime.datetime.fromtimestamp(os.path.getmtime(path)).isoformat() if path.exists() else None,
        "algorithm": metadata.get("algorithm", "AES"),
        "extension": metadata.get("extension", "")
    }
    return details

def get_vault_stats():
    files = get_encrypted_files()
    total_size = sum(get_file_details(f)["size"] for f in files)
    last_activity = None
    if AUDIT_LOG_FILE.exists():
        with open(AUDIT_LOG_FILE) as f:
            lines = f.readlines()
            if lines:
                last_activity = json.loads(lines[-1])["timestamp"]
    return {
        "total_files": len(files),
        "total_size": total_size,
        "last_activity": last_activity
    }

# ==================== ENCRYPTION/DECRYPTION ====================
def encrypt_and_store(file_path: str, password: str, algorithm: str = "AES", compress=True):
    """
    Encrypt and store any file (docx, ppt, pdf, images, etc.) in the vault.
    Prompts for algorithm and password. Preserves file extension in metadata.
    """
    if algorithm not in get_supported_algorithms():
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    if not os.path.isfile(file_path):
        raise FileNotFoundError("File not found.")
    salt = _get_salt()
    key = _derive_key(password.encode(), salt, algorithm)
    block_size = BLOCK_SIZES[algorithm]
    if algorithm == "AES":
        cipher_cls = AES
    elif algorithm == "DES3":
        cipher_cls = DES3
    else:
        cipher_cls = DES
    iv = get_random_bytes(block_size)
    with open(file_path, "rb") as f:
        data = f.read()
    if compress:
        data = compress_data(data)
    padded = _pad(data, block_size)
    cipher = cipher_cls.new(key, cipher_cls.MODE_CBC, iv)
    encrypted = cipher.encrypt(padded)
    checksum = hashlib.sha256(data).hexdigest()
    original_name = os.path.basename(file_path)
    ext = os.path.splitext(original_name)[1]
    encrypted_name = original_name + f".{algorithm}.enc"
    encrypted_path = VAULT_DIR / encrypted_name
    # Versioning: move old file to versions dir
    if encrypted_path.exists():
        ts = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
        versioned = VERSIONS_DIR / f"{original_name}.{ts}.{algorithm}.enc"
        os.rename(encrypted_path, versioned)
        log_audit("versioned", encrypted_name, str(versioned))
    with open(encrypted_path, "wb") as f:
        f.write(iv + encrypted)
    metadata = _get_metadata()
    metadata[encrypted_name] = {
        "original_name": original_name,
        "checksum": checksum,
        "size": len(data),
        "iv": base64.b64encode(iv).decode(),
        "date": datetime.datetime.now().isoformat(),
        "compressed": compress,
        "algorithm": algorithm,
        "extension": ext
    }
    _save_metadata(metadata)
    log_audit("encrypt", encrypted_name, {"size": len(data), "compressed": compress, "algorithm": algorithm})
    return encrypted_name

def decrypt_file(encrypted_filename: str, save_path: str, password: str, algorithm: str = None):
    """
    Decrypt any file (docx, ppt, pdf, images, etc.) from the vault and restore the original file.
    Prompts for algorithm and password. Restores original extension.
    """
    full_path = VAULT_DIR / encrypted_filename
    if not full_path.exists():
        raise FileNotFoundError("Encrypted file not found.")
    meta = _get_metadata().get(encrypted_filename, {})
    algo = algorithm or meta.get("algorithm", "AES")
    if algo not in get_supported_algorithms():
        raise ValueError(f"Unsupported algorithm: {algo}")
    salt = _get_salt()
    key = _derive_key(password.encode(), salt, algo)
    block_size = BLOCK_SIZES[algo]
    if algo == "AES":
        cipher_cls = AES
    elif algo == "DES3":
        cipher_cls = DES3
    else:
        cipher_cls = DES
    with open(full_path, "rb") as f:
        content = f.read()
    iv = content[:block_size]
    encrypted = content[block_size:]
    cipher = cipher_cls.new(key, cipher_cls.MODE_CBC, iv)
    decrypted_padded = cipher.decrypt(encrypted)
    decrypted = _unpad(decrypted_padded)
    # Calculate checksum BEFORE decompression
    actual_checksum = hashlib.sha256(decrypted).hexdigest()
    expected_checksum = meta.get("checksum")
    if expected_checksum and actual_checksum != expected_checksum:
        raise ValueError("Checksum mismatch! File may be corrupted.")
    # Now decompress if needed
    if meta.get("compressed"):
        try:
            decrypted = decompress_data(decrypted)
        except Exception:
            pass
    # Save with correct extension if not provided
    ext = meta.get("extension", "")
    if not save_path.endswith(ext):
        save_path += ext
    with open(save_path, "wb") as f:
        f.write(decrypted)
    log_audit("decrypt", encrypted_filename, {"output": save_path, "algorithm": algo})

# ==================== NOTES & METADATA EXPORT ====================
def _get_notes():
    if NOTES_FILE.exists():
        with open(NOTES_FILE, "r") as f:
            return json.load(f)
    return {}

def _save_notes(notes):
    with open(NOTES_FILE, "w") as f:
        json.dump(notes, f, indent=2)

def set_file_note(filename, note):
    notes = _get_notes()
    notes[filename] = note
    _save_notes(notes)
    log_audit("note_set", filename, note)

def get_file_note(filename):
    return _get_notes().get(filename, "")

def export_metadata(export_path=None):
    meta = _get_metadata()
    notes = _get_notes()
    export = {"metadata": meta, "notes": notes}
    path = export_path or EXPORT_META_FILE
    with open(path, "w") as f:
        json.dump(export, f, indent=2)
    log_audit("export_metadata", details=str(path))
    return path

def import_metadata(import_path):
    with open(import_path, "r") as f:
        data = json.load(f)
    if "metadata" in data:
        _save_metadata(data["metadata"])
    if "notes" in data:
        _save_notes(data["notes"])
    log_audit("import_metadata", details=import_path)

def search_files(query):
    meta = _get_metadata()
    results = []
    for fname, info in meta.items():
        if query.lower() in fname.lower() or any(query.lower() in str(v).lower() for v in info.values()):
            results.append((fname, info))
    return results

def delete_file(encrypted_filename: str):
    full_path = VAULT_DIR / encrypted_filename
    if full_path.exists():
        os.remove(full_path)
    metadata = _get_metadata()
    if encrypted_filename in metadata:
        del metadata[encrypted_filename]
        _save_metadata(metadata)

def list_files():
    return list(_get_metadata().keys())

def rename_file(old_encrypted_name: str, new_name: str):
    metadata = _get_metadata()
    if old_encrypted_name not in metadata:
        raise FileNotFoundError("File not found in vault.")
    new_encrypted_name = new_name + ".enc"
    old_path = VAULT_DIR / old_encrypted_name
    new_path = VAULT_DIR / new_encrypted_name
    if new_path.exists():
        raise FileExistsError("A file with the new name already exists.")
    os.rename(old_path, new_path)
    metadata[new_encrypted_name] = metadata.pop(old_encrypted_name)
    metadata[new_encrypted_name]["original_name"] = new_name
    _save_metadata(metadata)

def export_file(encrypted_filename: str, export_path: str):
    src = VAULT_DIR / encrypted_filename
    if not src.exists():
        raise FileNotFoundError("File not found in vault.")
    with open(src, "rb") as fsrc, open(export_path, "wb") as fdst:
        fdst.write(fsrc.read())

def import_file(import_path: str, original_name: str = None):
    if not os.path.isfile(import_path):
        raise FileNotFoundError("Import file not found.")
    name = os.path.basename(import_path)
    if not name.endswith(".enc"):
        raise ValueError("Only .enc files can be imported.")
    dest = VAULT_DIR / name
    if dest.exists():
        raise FileExistsError("A file with this name already exists in the vault.")
    with open(import_path, "rb") as fsrc, open(dest, "wb") as fdst:
        fdst.write(fsrc.read())
    metadata = _get_metadata()
    metadata[name] = {
        "original_name": original_name or name[:-4],
        "checksum": None,
        "size": os.path.getsize(dest),
        "iv": None,
        "imported": True,
        "date": datetime.datetime.now().isoformat()
    }
    _save_metadata(metadata)
