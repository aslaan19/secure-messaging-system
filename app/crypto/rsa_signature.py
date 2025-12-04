"""
RSA Digital Signature Module
Provides message signing and verification using RSA-2048
"""

import base64
from typing import Tuple, Optional
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature


class RSASigner:
    """
    RSA-2048 Digital Signature implementation.
    
    Provides:
    - Key pair generation
    - Message signing (proves authenticity)
    - Signature verification (verifies sender identity)
    """
    
    KEY_SIZE = 2048
    PUBLIC_EXPONENT = 65537
    
    def __init__(self, private_key=None, public_key=None):
        """
        Initialize with existing keys or generate new pair.
        """
        if private_key:
            self.private_key = private_key
            self.public_key = private_key.public_key()
        elif public_key:
            self.private_key = None
            self.public_key = public_key
        else:
            self.private_key, self.public_key = self.generate_key_pair()
    
    @classmethod
    def generate_key_pair(cls) -> Tuple:
        """Generate a new RSA key pair."""
        private_key = rsa.generate_private_key(
            public_exponent=cls.PUBLIC_EXPONENT,
            key_size=cls.KEY_SIZE,
            backend=default_backend()
        )
        public_key = private_key.public_key()
        return private_key, public_key
    
    def sign(self, message: str) -> str:
        """
        Sign a message using the private key.
        
        Args:
            message: Message to sign
            
        Returns:
            Base64-encoded signature
            
        Raises:
            ValueError: If no private key available
        """
        if not self.private_key:
            raise ValueError("Private key required for signing")
        
        message_bytes = message.encode('utf-8')
        
        signature = self.private_key.sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        return base64.b64encode(signature).decode('utf-8')
    
    def verify(self, message: str, signature_b64: str) -> bool:
        """
        Verify a message signature using the public key.
        
        Args:
            message: Original message
            signature_b64: Base64-encoded signature
            
        Returns:
            True if signature is valid, False otherwise
        """
        try:
            message_bytes = message.encode('utf-8')
            signature = base64.b64decode(signature_b64)
            
            self.public_key.verify(
                signature,
                message_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
            
        except InvalidSignature:
            return False
        except Exception:
            return False
    
    def get_private_key_pem(self, password: Optional[bytes] = None) -> str:
        """Export private key as PEM string."""
        if not self.private_key:
            raise ValueError("No private key available")
        
        encryption = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        
        pem = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption
        )
        return pem.decode('utf-8')
    
    def get_public_key_pem(self) -> str:
        """Export public key as PEM string."""
        pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem.decode('utf-8')
    
    @classmethod
    def from_private_key_pem(cls, pem_data: str, password: Optional[bytes] = None) -> 'RSASigner':
        """Load signer from private key PEM."""
        private_key = serialization.load_pem_private_key(
            pem_data.encode('utf-8'),
            password=password,
            backend=default_backend()
        )
        return cls(private_key=private_key)
    
    @classmethod
    def from_public_key_pem(cls, pem_data: str) -> 'RSASigner':
        """Load verifier from public key PEM (can only verify, not sign)."""
        public_key = serialization.load_pem_public_key(
            pem_data.encode('utf-8'),
            backend=default_backend()
        )
        return cls(public_key=public_key)


class SignedMessage:
    """
    Container for a message with its signature.
    """
    
    def __init__(self, message: str, signature: str, sender_id: str):
        self.message = message
        self.signature = signature
        self.sender_id = sender_id
    
    def to_dict(self) -> dict:
        return {
            'message': self.message,
            'signature': self.signature,
            'sender_id': self.sender_id
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> 'SignedMessage':
        return cls(
            message=data['message'],
            signature=data['signature'],
            sender_id=data['sender_id']
        )


if __name__ == "__main__":
    # Demo usage
    print("=== RSA Digital Signature Demo ===\n")
    
    # Generate key pair for Alice
    alice = RSASigner()
    print("Alice's Public Key:")
    print(alice.get_public_key_pem()[:100] + "...")
    
    # Alice signs a message
    message = "Hello Bob, this message is from Alice!"
    print(f"\nOriginal Message: {message}")
    
    signature = alice.sign(message)
    print(f"\nSignature (base64): {signature[:50]}...")
    
    # Bob verifies the signature using Alice's public key
    bob_verifier = RSASigner.from_public_key_pem(alice.get_public_key_pem())
    is_valid = bob_verifier.verify(message, signature)
    print(f"\nSignature Valid: {is_valid}")
    
    # Demonstrate signature forgery detection
    print("\n=== Forgery Detection Demo ===")
    
    # Attacker tries to modify the message
    fake_message = "Hello Bob, send me $1000!"
    is_valid_fake = bob_verifier.verify(fake_message, signature)
    print(f"Modified message with original signature valid: {is_valid_fake}")
    
    # Attacker tries to create their own signature
    attacker = RSASigner()
    fake_signature = attacker.sign(fake_message)
    is_valid_attacker = bob_verifier.verify(fake_message, fake_signature)
    print(f"Attacker's signature valid with Alice's public key: {is_valid_attacker}")