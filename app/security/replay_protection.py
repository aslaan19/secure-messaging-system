"""
Replay Protection Module
Prevents replay attacks using nonces and timestamps
"""

import time
import hashlib
from typing import Set, Dict, Optional
from collections import OrderedDict
from threading import Lock


class ReplayProtector:
    """
    Protects against replay attacks by tracking used nonces
    and validating message timestamps.
    """
    
    def __init__(
        self,
        max_age_seconds: int = 300,  # 5 minutes
        max_nonces: int = 10000,
        cleanup_interval: int = 60
    ):
        self.max_age = max_age_seconds
        self.max_nonces = max_nonces
        self.cleanup_interval = cleanup_interval
        
        self._used_nonces: OrderedDict[str, float] = OrderedDict()
        self._lock = Lock()
        self._last_cleanup = time.time()
    
    def _generate_nonce_id(self, nonce: str, sender_id: str) -> str:
        """Create unique identifier for a nonce."""
        combined = f"{sender_id}:{nonce}"
        return hashlib.sha256(combined.encode()).hexdigest()[:32]
    
    def _cleanup_old_nonces(self):
        """Remove expired nonces to prevent memory bloat."""
        current_time = time.time()
        
        if current_time - self._last_cleanup < self.cleanup_interval:
            return
        
        cutoff = current_time - self.max_age
        
        keys_to_remove = []
        for nonce_id, timestamp in self._used_nonces.items():
            if timestamp < cutoff:
                keys_to_remove.append(nonce_id)
            else:
                break
        
        for key in keys_to_remove:
            del self._used_nonces[key]
        
        while len(self._used_nonces) > self.max_nonces:
            self._used_nonces.popitem(last=False)
        
        self._last_cleanup = current_time
    
    def validate_and_record(
        self,
        nonce: str,
        timestamp: int,
        sender_id: str
    ) -> Dict[str, any]:
        """
        Validate a message is not a replay and record its nonce.
        """
        current_time = time.time()
        
        # Check timestamp freshness
        age = current_time - timestamp
        
        if age > self.max_age:
            return {
                'valid': False,
                'error': f'Message too old: {age:.0f}s (max {self.max_age}s)',
                'attack_type': 'replay_attack'
            }
        
        if age < -30:  # Allow 30s clock skew into future
            return {
                'valid': False,
                'error': 'Message timestamp is in the future',
                'attack_type': 'timestamp_manipulation'
            }
        
        nonce_id = self._generate_nonce_id(nonce, sender_id)
        
        with self._lock:
            self._cleanup_old_nonces()
            
            if nonce_id in self._used_nonces:
                return {
                    'valid': False,
                    'error': 'Nonce already used (possible replay attack)',
                    'attack_type': 'replay_attack'
                }
            
            self._used_nonces[nonce_id] = timestamp
        
        return {'valid': True, 'error': None}
    
    def get_stats(self) -> Dict:
        """Get current protection statistics."""
        return {
            'stored_nonces': len(self._used_nonces),
            'max_nonces': self.max_nonces,
            'max_age_seconds': self.max_age,
            'last_cleanup': self._last_cleanup
        }


class MessageValidator:
    """
    Comprehensive message validation combining
    replay protection with input validation.
    """
    
    def __init__(self):
        self.replay_protector = ReplayProtector()
        self.max_message_size = 10 * 1024  # 10 KB
    
    def validate_message(
        self,
        encrypted_data: dict,
        sender_id: str
    ) -> Dict[str, any]:
        """Validate an incoming encrypted message."""
        errors = []
        
        # Check required fields
        required = ['nonce', 'ciphertext', 'timestamp']
        for field in required:
            if field not in encrypted_data:
                errors.append(f"Missing required field: {field}")
        
        if errors:
            return {'valid': False, 'errors': errors}
        
        # Check size limits
        ciphertext = encrypted_data.get('ciphertext', '')
        if len(ciphertext) > self.max_message_size:
            errors.append(f"Message too large: {len(ciphertext)} bytes")
        
        if errors:
            return {'valid': False, 'errors': errors}
        
        # Check for replay attack
        replay_result = self.replay_protector.validate_and_record(
            nonce=encrypted_data['nonce'],
            timestamp=encrypted_data['timestamp'],
            sender_id=sender_id
        )
        
        if not replay_result['valid']:
            return {
                'valid': False,
                'errors': [replay_result['error']],
                'attack_detected': replay_result.get('attack_type')
            }
        
        return {'valid': True, 'errors': []}


# Global instances
_replay_protector: Optional[ReplayProtector] = None
_message_validator: Optional[MessageValidator] = None


def get_replay_protector() -> ReplayProtector:
    global _replay_protector
    if _replay_protector is None:
        _replay_protector = ReplayProtector()
    return _replay_protector


def get_message_validator() -> MessageValidator:
    global _message_validator
    if _message_validator is None:
        _message_validator = MessageValidator()
    return _message_validator