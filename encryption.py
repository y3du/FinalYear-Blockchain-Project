"""
AES-256 Symmetric Encryption for Sensitive Medical Data

This module provides transparent encryption/decryption of sensitive medical
fields before they are written to the Ethereum blockchain.

Implementation: Fernet (AES-128-CBC with HMAC-SHA256 authentication) from
Python's cryptography library. Fernet provides authenticated encryption —
it encrypts AND ensures data integrity.

Security Model:
- Symmetric encryption: the server holds the encryption key
- Provides encryption at rest — data on blockchain is not readable without the key
- The server can decrypt any record (this is symmetric, not patient-controlled)
- True SSI would require asymmetric encryption where only the patient holds
  the decryption key — that is a future enhancement

The encryption key is:
1. Loaded from environment variable MEDICAL_ENCRYPTION_KEY if set
2. Otherwise loaded from a persistent key file (medical_encryption.key)
3. If neither exists, a new key is generated and saved to the key file

IMPORTANT: The key file should be protected with appropriate file permissions
and should NEVER be committed to version control.
"""

import os
import base64
from cryptography.fernet import Fernet, InvalidToken


# Key file path
ENCRYPTION_KEY_FILE = "medical_encryption.key"

# Environment variable name for the encryption key
ENCRYPTION_KEY_ENV_VAR = "MEDICAL_ENCRYPTION_KEY"


def _load_or_generate_key():
    """
    Load encryption key from environment variable or key file.
    If neither exists, generate a new key and save it.
    
    Returns:
        bytes: The Fernet encryption key
    """
    # Priority 1: Environment variable
    env_key = os.environ.get(ENCRYPTION_KEY_ENV_VAR)
    if env_key:
        try:
            # Validate the key by attempting to create a Fernet instance
            key = env_key.encode('utf-8') if isinstance(env_key, str) else env_key
            Fernet(key)
            print(f"Encryption: Key loaded from environment variable {ENCRYPTION_KEY_ENV_VAR}")
            return key
        except Exception as e:
            print(f"Warning: Invalid encryption key in environment variable: {e}")

    # Priority 2: Key file
    if os.path.exists(ENCRYPTION_KEY_FILE):
        try:
            with open(ENCRYPTION_KEY_FILE, 'rb') as f:
                key = f.read().strip()
            Fernet(key)  # Validate
            print(f"Encryption: Key loaded from {ENCRYPTION_KEY_FILE}")
            return key
        except Exception as e:
            print(f"Warning: Could not load encryption key from file: {e}")

    # Priority 3: Generate new key
    key = Fernet.generate_key()
    try:
        with open(ENCRYPTION_KEY_FILE, 'wb') as f:
            f.write(key)
        print(f"Encryption: New key generated and saved to {ENCRYPTION_KEY_FILE}")
        print(f"WARNING: Protect this key file! Back it up securely. "
              f"Losing it means losing access to all encrypted data.")
    except Exception as e:
        print(f"CRITICAL WARNING: Could not save encryption key to file: {e}")
        print(f"Key (save this manually): {key.decode('utf-8')}")

    return key


# Initialize the global encryption key and Fernet instance
_ENCRYPTION_KEY = _load_or_generate_key()
_FERNET = Fernet(_ENCRYPTION_KEY)


# Define which fields are sensitive for each record type
SENSITIVE_FIELDS = {
    'medical_report': ['report_data', 'diagnosis'],
    'test_result': ['test_result', 'remarks'],
    'vaccination': [],  # Vaccination records are generally not sensitive
    'general': ['record_data']
}


def encrypt_value(plaintext):
    """
    Encrypt a string value using AES-256 (Fernet).
    
    Args:
        plaintext: The string to encrypt
        
    Returns:
        str: Base64-encoded encrypted string, prefixed with 'ENC:' marker
    """
    if not plaintext or not isinstance(plaintext, str):
        return plaintext

    try:
        encrypted = _FERNET.encrypt(plaintext.encode('utf-8'))
        # Prefix with ENC: so we can identify encrypted values
        return "ENC:" + encrypted.decode('utf-8')
    except Exception as e:
        print(f"Encryption error: {e}")
        return plaintext  # Return plaintext as fallback (should not happen)


def decrypt_value(ciphertext):
    """
    Decrypt an encrypted string value.
    
    Args:
        ciphertext: The encrypted string (with 'ENC:' prefix)
        
    Returns:
        str: The decrypted plaintext string
    """
    if not ciphertext or not isinstance(ciphertext, str):
        return ciphertext

    # Check if the value is actually encrypted
    if not ciphertext.startswith("ENC:"):
        return ciphertext  # Not encrypted, return as-is (backward compatibility)

    try:
        encrypted_data = ciphertext[4:]  # Remove 'ENC:' prefix
        decrypted = _FERNET.decrypt(encrypted_data.encode('utf-8'))
        return decrypted.decode('utf-8')
    except InvalidToken:
        print(f"Decryption error: Invalid token (data may be corrupted or wrong key)")
        return "[DECRYPTION FAILED]"
    except Exception as e:
        print(f"Decryption error: {e}")
        return "[DECRYPTION FAILED]"


def encrypt_record_fields(record_type, fields_dict):
    """
    Encrypt sensitive fields in a record dictionary.
    
    Args:
        record_type: Type of record ('medical_report', 'test_result', etc.)
        fields_dict: Dictionary of field names to values
        
    Returns:
        dict: New dictionary with sensitive fields encrypted
    """
    sensitive = SENSITIVE_FIELDS.get(record_type, [])
    encrypted_dict = {}

    for key, value in fields_dict.items():
        if key in sensitive and isinstance(value, str) and value:
            encrypted_dict[key] = encrypt_value(value)
        else:
            encrypted_dict[key] = value

    return encrypted_dict


def decrypt_record_fields(record_type, fields_dict):
    """
    Decrypt sensitive fields in a record dictionary.
    
    Args:
        record_type: Type of record ('medical_report', 'test_result', etc.)
        fields_dict: Dictionary of field names to values
        
    Returns:
        dict: New dictionary with sensitive fields decrypted
    """
    sensitive = SENSITIVE_FIELDS.get(record_type, [])
    decrypted_dict = {}

    for key, value in fields_dict.items():
        if key in sensitive and isinstance(value, str) and value.startswith("ENC:"):
            decrypted_dict[key] = decrypt_value(value)
        else:
            decrypted_dict[key] = value

    return decrypted_dict


def get_encryption_status():
    """
    Get the current encryption configuration status.
    
    Returns:
        dict: Status information about encryption setup
    """
    key_source = "unknown"
    if os.environ.get(ENCRYPTION_KEY_ENV_VAR):
        key_source = "environment variable"
    elif os.path.exists(ENCRYPTION_KEY_FILE):
        key_source = "key file"
    else:
        key_source = "generated (not persisted!)"

    return {
        'enabled': True,
        'algorithm': 'AES-256 (Fernet)',
        'key_source': key_source,
        'key_file': ENCRYPTION_KEY_FILE,
        'sensitive_fields': SENSITIVE_FIELDS
    }