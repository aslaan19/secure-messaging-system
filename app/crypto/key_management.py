"""
Key Management Module
Handles key generation, storage, and distribution
"""

import os
import json
import base64
from pathlib import Path
from typing import Dict, Optional, Tuple
from datetime import datetime

from .aes_gcm import AESGCMCipher
from .rsa_signature import RSASigner


class KeyStore:
    """
    Manages cryptographic keys for the messaging system.
    """
    
    def __init__(self, storage_path: str = "keys"):
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(exist_ok=True)
        self._keys_file = self.storage_path / "keystore.json"
        self._load_keystore()
    
    def _load_keystore(self):
        """Load existing keys from storage."""
        if self._keys_file.exists():
            with open(self._keys_file, 'r') as f:
                self._keystore = json.load(f)
        else:
            self._keystore = {
                'users': {},
                'shared_keys': {},
                'metadata': {
                    'created': datetime.utcnow().isoformat(),
                    'version': '1.0'
                }
            }
            self._save_keystore()
    
    def _save_keystore(self):
        """Save keystore to file."""
        with open(self._keys_file, 'w') as f:
            json.dump(self._keystore, f, indent=2)
    
    def register_user(self, user_id: str) -> Dict[str, str]:
        """Register a new user and generate their key pairs."""
        if user_id in self._keystore['users']:
            raise ValueError(f"User {user_id} already exists")
        
        # Generate RSA key pair for signing
        rsa_signer = RSASigner()
        
        # Generate AES key for encryption
        aes_cipher = AESGCMCipher()
        
        # Store keys
        self._keystore['users'][user_id] = {
            'rsa_private_key': rsa_signer.get_private_key_pem(),
            'rsa_public_key': rsa_signer.get_public_key_pem(),
            'aes_key': aes_cipher.get_key_base64(),
            'created': datetime.utcnow().isoformat()
        }
        self._save_keystore()
        
        return {
            'user_id': user_id,
            'public_key': rsa_signer.get_public_key_pem(),
            'aes_key': aes_cipher.get_key_base64()
        }
    
    def get_user_keys(self, user_id: str) -> Optional[Dict]:
        """Get all keys for a user."""
        return self._keystore['users'].get(user_id)
    
    def get_public_key(self, user_id: str) -> Optional[str]:
        """Get user's public key for signature verification."""
        user = self._keystore['users'].get(user_id)
        return user['rsa_public_key'] if user else None
    
    def get_rsa_signer(self, user_id: str) -> Optional[RSASigner]:
        """Get RSA signer instance for a user."""
        user = self._keystore['users'].get(user_id)
        if not user:
            return None
        return RSASigner.from_private_key_pem(user['rsa_private_key'])
    
    def get_rsa_verifier(self, user_id: str) -> Optional[RSASigner]:
        """Get RSA verifier instance (public key only) for a user."""
        public_key = self.get_public_key(user_id)
        if not public_key:
            return None
        return RSASigner.from_public_key_pem(public_key)
    
    def get_aes_cipher(self, user_id: str) -> Optional[AESGCMCipher]:
        """Get AES cipher instance for a user."""
        user = self._keystore['users'].get(user_id)
        if not user:
            return None
        return AESGCMCipher.from_base64_key(user['aes_key'])
    
    def create_shared_key(self, user1_id: str, user2_id: str) -> str:
        """Create a shared AES key for two users."""
        shared_key = AESGCMCipher.generate_key()
        shared_key_b64 = base64.b64encode(shared_key).decode('utf-8')
        
        key_id = f"{user1_id}_{user2_id}_{int(datetime.utcnow().timestamp())}"
        
        self._keystore['shared_keys'][key_id] = {
            'key': shared_key_b64,
            'users': [user1_id, user2_id],
            'created': datetime.utcnow().isoformat()
        }
        self._save_keystore()
        
        return key_id
    
    def get_shared_cipher(self, key_id: str) -> Optional[AESGCMCipher]:
        """Get AES cipher for a shared key."""
        shared = self._keystore['shared_keys'].get(key_id)
        if not shared:
            return None
        return AESGCMCipher.from_base64_key(shared['key'])
    
    def list_users(self) -> list:
        """List all registered users."""
        return list(self._keystore['users'].keys())
    
    def delete_user(self, user_id: str) -> bool:
        """Delete a user and their keys."""
        if user_id in self._keystore['users']:
            del self._keystore['users'][user_id]
            self._save_keystore()
            return True
        return False


# Global key store instance
_key_store: Optional[KeyStore] = None


def get_key_store(storage_path: str = "keys") -> KeyStore:
    """Get or create the global key store instance."""
    global _key_store
    if _key_store is None:
        _key_store = KeyStore(storage_path)
    return _key_store