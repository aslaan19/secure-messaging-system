"""
Pydantic Models for API Request/Response
"""

from typing import Optional, List
from pydantic import BaseModel, Field
from datetime import datetime


# === User Models ===
class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)


class UserResponse(BaseModel):
    id: int
    username: str
    public_key: str
    created_at: datetime
    
    class Config:
        from_attributes = True


class UserListResponse(BaseModel):
    users: List[UserResponse]


# === Encryption Models ===
class EncryptRequest(BaseModel):
    plaintext: str = Field(..., min_length=1, max_length=10000)
    sender_id: str
    recipient_id: Optional[str] = None


class EncryptResponse(BaseModel):
    ciphertext: str
    nonce: str
    timestamp: int
    aad: Optional[str] = None


class DecryptRequest(BaseModel):
    ciphertext: str
    nonce: str
    timestamp: int
    user_id: str
    aad: Optional[str] = None


class DecryptResponse(BaseModel):
    plaintext: str
    verified: bool


# === Signature Models ===
class SignRequest(BaseModel):
    message: str = Field(..., min_length=1)
    sender_id: str


class SignResponse(BaseModel):
    message: str
    signature: str
    sender_id: str


class VerifyRequest(BaseModel):
    message: str
    signature: str
    sender_id: str


class VerifyResponse(BaseModel):
    valid: bool
    message: str
    sender_id: str


# === Message Models ===
class SendMessageRequest(BaseModel):
    plaintext: str = Field(..., min_length=1, max_length=10000)
    sender_username: str
    recipient_username: str


class MessageResponse(BaseModel):
    id: int
    sender: str
    recipient: str
    ciphertext: str
    nonce: str
    signature: str
    timestamp: int
    created_at: datetime
    is_read: bool
    
    class Config:
        from_attributes = True


class DecryptedMessageResponse(BaseModel):
    id: int
    sender: str
    plaintext: str
    signature_valid: bool
    timestamp: int
    created_at: datetime


class InboxResponse(BaseModel):
    messages: List[MessageResponse]
    total: int


# === Security Event Models ===
class SecurityEvent(BaseModel):
    event_type: str
    source_ip: Optional[str]
    details: Optional[str]
    timestamp: datetime
    
    class Config:
        from_attributes = True


class SecurityLogResponse(BaseModel):
    events: List[SecurityEvent]
    total: int


# === Status Models ===
class HealthResponse(BaseModel):
    status: str
    version: str
    timestamp: datetime


class ErrorResponse(BaseModel):
    error: str
    detail: Optional[str] = None
    attack_detected: Optional[str] = None