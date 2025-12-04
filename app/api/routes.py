"""
API Routes for Secure Messaging System
"""

from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..database.db import get_db, init_db, UserCRUD, MessageCRUD, SecurityLogCRUD
from ..crypto.key_management import get_key_store
from ..crypto.aes_gcm import AESGCMCipher
from ..crypto.rsa_signature import RSASigner
from ..security.replay_protection import get_message_validator
from ..security.rate_limiter import get_rate_limiter

from .models import (
    UserCreate, UserResponse, UserListResponse,
    EncryptRequest, EncryptResponse,
    DecryptRequest, DecryptResponse,
    SignRequest, SignResponse,
    VerifyRequest, VerifyResponse,
    SendMessageRequest, MessageResponse, DecryptedMessageResponse, InboxResponse,
    SecurityLogResponse, HealthResponse, ErrorResponse
)

router = APIRouter()


async def check_rate_limit(request: Request):
    """Rate limit dependency."""
    limiter = get_rate_limiter()
    client_ip = request.client.host if request.client else "unknown"
    
    allowed, error, metadata = limiter.check_rate_limit(client_ip)
    if not allowed:
        raise HTTPException(status_code=429, detail={"error": error, "metadata": metadata})
    return metadata


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """Check API health status."""
    return HealthResponse(status="healthy", version="1.0.0", timestamp=datetime.utcnow())


@router.post("/users", response_model=UserResponse)
async def create_user(
    user_data: UserCreate,
    db: Session = Depends(get_db),
    _: dict = Depends(check_rate_limit)
):
    """Register a new user and generate their keys."""
    existing = UserCRUD.get_user_by_username(db, user_data.username)
    if existing:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    key_store = get_key_store()
    try:
        keys = key_store.register_user(user_data.username)
    except ValueError:
        keys = {'public_key': key_store.get_public_key(user_data.username)}
    
    user = UserCRUD.create_user(db, user_data.username, keys['public_key'])
    
    return UserResponse(id=user.id, username=user.username, public_key=user.public_key, created_at=user.created_at)


@router.get("/users", response_model=UserListResponse)
async def list_users(db: Session = Depends(get_db), _: dict = Depends(check_rate_limit)):
    """List all registered users."""
    users = UserCRUD.get_all_users(db)
    return UserListResponse(users=[UserResponse(id=u.id, username=u.username, public_key=u.public_key, created_at=u.created_at) for u in users])


@router.get("/users/{username}", response_model=UserResponse)
async def get_user(username: str, db: Session = Depends(get_db), _: dict = Depends(check_rate_limit)):
    """Get user by username."""
    user = UserCRUD.get_user_by_username(db, username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return UserResponse(id=user.id, username=user.username, public_key=user.public_key, created_at=user.created_at)


@router.post("/encrypt", response_model=EncryptResponse)
async def encrypt_message(request: EncryptRequest, _: dict = Depends(check_rate_limit)):
    """Encrypt a message using AES-GCM."""
    key_store = get_key_store()
    cipher = key_store.get_aes_cipher(request.sender_id)
    
    if not cipher:
        raise HTTPException(status_code=404, detail="Sender not found or no key available")
    
    encrypted = cipher.encrypt(request.plaintext)
    
    return EncryptResponse(
        ciphertext=encrypted['ciphertext'],
        nonce=encrypted['nonce'],
        timestamp=encrypted['timestamp'],
        aad=encrypted.get('aad')
    )


@router.post("/decrypt", response_model=DecryptResponse)
async def decrypt_message(
    request: DecryptRequest,
    http_request: Request,
    db: Session = Depends(get_db),
    _: dict = Depends(check_rate_limit)
):
    """Decrypt a message using AES-GCM with replay protection."""
    validator = get_message_validator()
    validation = validator.validate_message(
        {'nonce': request.nonce, 'ciphertext': request.ciphertext, 'timestamp': request.timestamp},
        request.user_id
    )
    
    if not validation['valid']:
        client_ip = http_request.client.host if http_request.client else "unknown"
        SecurityLogCRUD.log_event(
            db,
            event_type=validation.get('attack_detected', 'validation_failed'),
            source_ip=client_ip,
            details=str(validation['errors'])
        )
        raise HTTPException(
            status_code=400,
            detail=ErrorResponse(
                error="Validation failed",
                detail=validation['errors'][0] if validation['errors'] else "Unknown error",
                attack_detected=validation.get('attack_detected')
            ).model_dump()
        )
    
    key_store = get_key_store()
    cipher = key_store.get_aes_cipher(request.user_id)
    
    if not cipher:
        raise HTTPException(status_code=404, detail="User not found")
    
    try:
        plaintext = cipher.decrypt({
            'ciphertext': request.ciphertext,
            'nonce': request.nonce,
            'timestamp': request.timestamp
        })
        return DecryptResponse(plaintext=plaintext, verified=True)
    except ValueError as e:
        client_ip = http_request.client.host if http_request.client else "unknown"
        SecurityLogCRUD.log_event(db, event_type="tampering_detected", source_ip=client_ip, details=str(e))
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/sign", response_model=SignResponse)
async def sign_message(request: SignRequest, _: dict = Depends(check_rate_limit)):
    """Sign a message using RSA."""
    key_store = get_key_store()
    signer = key_store.get_rsa_signer(request.sender_id)
    
    if not signer:
        raise HTTPException(status_code=404, detail="Sender not found")
    
    signature = signer.sign(request.message)
    
    return SignResponse(message=request.message, signature=signature, sender_id=request.sender_id)


@router.post("/verify", response_model=VerifyResponse)
async def verify_signature(request: VerifyRequest, _: dict = Depends(check_rate_limit)):
    """Verify a message signature."""
    key_store = get_key_store()
    verifier = key_store.get_rsa_verifier(request.sender_id)
    
    if not verifier:
        raise HTTPException(status_code=404, detail="Sender not found")
    
    is_valid = verifier.verify(request.message, request.signature)
    
    return VerifyResponse(valid=is_valid, message=request.message, sender_id=request.sender_id)


@router.post("/messages/send", response_model=MessageResponse)
async def send_secure_message(
    request: SendMessageRequest,
    http_request: Request,
    db: Session = Depends(get_db),
    _: dict = Depends(check_rate_limit)
):
    """Send an encrypted and signed message."""
    key_store = get_key_store()
    
    sender = UserCRUD.get_user_by_username(db, request.sender_username)
    recipient = UserCRUD.get_user_by_username(db, request.recipient_username)
    
    if not sender:
        raise HTTPException(status_code=404, detail="Sender not found")
    if not recipient:
        raise HTTPException(status_code=404, detail="Recipient not found")
    
    cipher = key_store.get_aes_cipher(request.sender_username)
    if not cipher:
        raise HTTPException(status_code=500, detail="Encryption key not found")
    
    encrypted = cipher.encrypt(request.plaintext)
    
    signer = key_store.get_rsa_signer(request.sender_username)
    if not signer:
        raise HTTPException(status_code=500, detail="Signing key not found")
    
    signature = signer.sign(encrypted['ciphertext'])
    
    message = MessageCRUD.create_message(
        db,
        sender_id=sender.id,
        recipient_id=recipient.id,
        ciphertext=encrypted['ciphertext'],
        nonce=encrypted['nonce'],
        signature=signature,
        timestamp=encrypted['timestamp']
    )
    
    return MessageResponse(
        id=message.id,
        sender=sender.username,
        recipient=recipient.username,
        ciphertext=message.ciphertext,
        nonce=message.nonce,
        signature=message.signature,
        timestamp=message.timestamp,
        created_at=message.created_at,
        is_read=message.is_read
    )


@router.get("/messages/inbox/{username}", response_model=InboxResponse)
async def get_inbox(username: str, db: Session = Depends(get_db), _: dict = Depends(check_rate_limit)):
    """Get user's message inbox."""
    user = UserCRUD.get_user_by_username(db, username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    messages = MessageCRUD.get_messages_for_user(db, user.id)
    
    return InboxResponse(
        messages=[MessageResponse(
            id=m.id,
            sender=m.sender.username,
            recipient=m.recipient.username,
            ciphertext=m.ciphertext,
            nonce=m.nonce,
            signature=m.signature,
            timestamp=m.timestamp,
            created_at=m.created_at,
            is_read=m.is_read
        ) for m in messages],
        total=len(messages)
    )


@router.get("/messages/{message_id}/decrypt", response_model=DecryptedMessageResponse)
async def decrypt_inbox_message(
    message_id: int,
    username: str,
    http_request: Request,
    db: Session = Depends(get_db),
    _: dict = Depends(check_rate_limit)
):
    """Decrypt a specific message from inbox."""
    message = MessageCRUD.get_message_by_id(db, message_id)
    if not message:
        raise HTTPException(status_code=404, detail="Message not found")
    
    key_store = get_key_store()
    
    sender_username = message.sender.username
    verifier = key_store.get_rsa_verifier(sender_username)
    signature_valid = verifier.verify(message.ciphertext, message.signature) if verifier else False
    
    if not signature_valid:
        SecurityLogCRUD.log_event(
            db, event_type="invalid_signature",
            source_ip=http_request.client.host if http_request.client else None,
            details=f"Message {message_id} has invalid signature"
        )
    
    cipher = key_store.get_aes_cipher(sender_username)
    if not cipher:
        raise HTTPException(status_code=500, detail="Decryption key not found")
    
    try:
        plaintext = cipher.decrypt({
            'ciphertext': message.ciphertext,
            'nonce': message.nonce,
            'timestamp': message.timestamp
        })
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    
    MessageCRUD.mark_as_read(db, message_id)
    
    return DecryptedMessageResponse(
        id=message.id,
        sender=sender_username,
        plaintext=plaintext,
        signature_valid=signature_valid,
        timestamp=message.timestamp,
        created_at=message.created_at
    )


@router.get("/security/logs", response_model=SecurityLogResponse)
async def get_security_logs(limit: int = 100, db: Session = Depends(get_db), _: dict = Depends(check_rate_limit)):
    """Get recent security events."""
    events = SecurityLogCRUD.get_recent_events(db, limit)
    return SecurityLogResponse(
        events=[{
            'event_type': e.event_type,
            'source_ip': e.source_ip,
            'details': e.details,
            'timestamp': e.timestamp
        } for e in events],
        total=len(events)
    )