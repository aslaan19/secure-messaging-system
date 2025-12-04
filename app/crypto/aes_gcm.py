"""
AES-GCM Encryption Module
Provides authenticated encryption using AES-256-GCM
"""

import os
import base64
import time
from typing import Tuple, Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


class AESGCMCipher:
    """
    AES-GCM cipher for authenticated encryption.
    
    AES-GCM provides:
    - Confidentiality (encryption)
    - Integrity (authentication tag)
    - Authentication (verifies data hasn't been tampered)
    """
    
    KEY_SIZE = 32  # 256 bits
    NONCE_SIZE = 12  # 96 bits (recommended for GCM)
    TAG_SIZE = 16  # 128 bits (included automatically)
    
    def __init__(self, key: Optional[bytes] = None):
        """
        Initialize cipher with optional key.
        If no key provided, generates a new one.
        """
        if key is None:
            self.key = self.generate_key()
        else:
            if len(key) != self.KEY_SIZE:
                raise ValueError(f"Key must be {self.KEY_SIZE} bytes")
            self.key = key
        self._cipher = AESGCM(self.key)
    
    @classmethod
    def generate_key(cls) -> bytes:
        """Generate a cryptographically secure random key."""
        return os.urandom(cls.KEY_SIZE)
    
    def _generate_nonce(self) -> bytes:
        """Generate a unique nonce for each encryption."""
        return os.urandom(self.NONCE_SIZE)
    
    def encrypt(self, plaintext: str, associated_data: Optional[bytes] = None) -> dict:
        """
        Encrypt plaintext using AES-GCM.
        
        Args:
            plaintext: Message to encrypt
            associated_data: Additional data to authenticate (not encrypted)
        
        Returns:
            dict with nonce, ciphertext, and timestamp (all base64 encoded)
        """
        nonce = self._generate_nonce()
        timestamp = int(time.time())
        
        # Include timestamp in associated data for replay protection
        aad = associated_data or b""
        aad_with_timestamp = aad + str(timestamp).encode()
        
        plaintext_bytes = plaintext.encode('utf-8')
        ciphertext = self._cipher.encrypt(nonce, plaintext_bytes, aad_with_timestamp)
        
        return {
            'nonce': base64.b64encode(nonce).decode('utf-8'),
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'timestamp': timestamp,
            'aad': base64.b64encode(aad).decode('utf-8') if aad else None
        }
    
    def decrypt(self, encrypted_data: dict, associated_data: Optional[bytes] = None) -> str:
        """
        Decrypt ciphertext using AES-GCM.
        
        Args:
            encrypted_data: dict containing nonce, ciphertext, timestamp
            associated_data: Additional authenticated data (must match encryption)
        
        Returns:
            Decrypted plaintext
            
        Raises:
            InvalidTag: If authentication fails (tampering detected)
            ValueError: If data format is invalid
        """
        try:
            nonce = base64.b64decode(encrypted_data['nonce'])
            ciphertext = base64.b64decode(encrypted_data['ciphertext'])
            timestamp = encrypted_data['timestamp']
            
            # Reconstruct associated data
            aad = associated_data or b""
            aad_with_timestamp = aad + str(timestamp).encode()
            
            plaintext_bytes = self._cipher.decrypt(nonce, ciphertext, aad_with_timestamp)
            return plaintext_bytes.decode('utf-8')
            
        except InvalidTag:
            raise ValueError("Decryption failed: Message has been tampered with or wrong key")
        except Exception as e:
            raise ValueError(f"Decryption failed: {str(e)}")
    
    def get_key_base64(self) -> str:
        """Return the key as base64 string for storage/transmission."""
        return base64.b64encode(self.key).decode('utf-8')
    
    @classmethod
    def from_base64_key(cls, key_b64: str) -> 'AESGCMCipher':
        """Create cipher instance from base64-encoded key."""
        key = base64.b64decode(key_b64)
        return cls(key)


# Utility functions for simple usage
def encrypt_message(message: str, key: Optional[bytes] = None) -> Tuple[dict, bytes]:
    """
    Simple encryption function.
    Returns encrypted data and the key used.
    """
    cipher = AESGCMCipher(key)
    encrypted = cipher.encrypt(message)
    return encrypted, cipher.key


def decrypt_message(encrypted_data: dict, key: bytes) -> str:
    """Simple decryption function."""
    cipher = AESGCMCipher(key)
    return cipher.decrypt(encrypted_data)


if __name__ == "__main__":
    # Demo usage
    print("=== AES-GCM Encryption Demo ===\n")
    
    # Create cipher
    cipher = AESGCMCipher()
    print(f"Generated Key (base64): {cipher.get_key_base64()}\n")
    
    # Encrypt message
    message = "Hello, this is a secret message!"
    print(f"Original Message: {message}")
    
    encrypted = cipher.encrypt(message)
    print(f"\nEncrypted Data:")
    print(f"  Nonce: {encrypted['nonce']}")
    print(f"  Ciphertext: {encrypted['ciphertext']}")
    print(f"  Timestamp: {encrypted['timestamp']}")
    
    # Decrypt message
    decrypted = cipher.decrypt(encrypted)
    print(f"\nDecrypted Message: {decrypted}")
    
    # Demonstrate tampering detection
    print("\n=== Tampering Detection Demo ===")
    tampered = encrypted.copy()
    # Modify one character in ciphertext
    ct_bytes = base64.b64decode(tampered['ciphertext'])
    ct_bytes = bytes([ct_bytes[0] ^ 1]) + ct_bytes[1:]  # Flip one bit
    tampered['ciphertext'] = base64.b64encode(ct_bytes).decode()
    
    try:
        cipher.decrypt(tampered)
    except ValueError as e:
        print(f"Tampering detected: {e}")