"""
Database Module
SQLite database for storing messages and users
"""

from datetime import datetime
from typing import Optional, List
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, Boolean, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship, Session

DATABASE_URL = "sqlite:///./secure_messaging.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class User(Base):
    """User model for storing user information and keys."""
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    public_key = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    is_active = Column(Boolean, default=True)
    
    sent_messages = relationship("Message", back_populates="sender", foreign_keys="Message.sender_id")
    received_messages = relationship("Message", back_populates="recipient", foreign_keys="Message.recipient_id")


class Message(Base):
    """Encrypted message storage."""
    __tablename__ = "messages"
    
    id = Column(Integer, primary_key=True, index=True)
    sender_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    recipient_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    ciphertext = Column(Text, nullable=False)
    nonce = Column(String(32), nullable=False)
    signature = Column(Text, nullable=False)
    
    timestamp = Column(Integer, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    is_read = Column(Boolean, default=False)
    
    sender = relationship("User", back_populates="sent_messages", foreign_keys=[sender_id])
    recipient = relationship("User", back_populates="received_messages", foreign_keys=[recipient_id])


class SecurityLog(Base):
    """Log security events and detected attacks."""
    __tablename__ = "security_logs"
    
    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(50), nullable=False)
    source_ip = Column(String(45))
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    details = Column(Text)
    timestamp = Column(DateTime, default=datetime.utcnow)


def init_db():
    """Create all database tables."""
    Base.metadata.create_all(bind=engine)


def get_db():
    """Dependency for getting database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class UserCRUD:
    """User database operations."""
    
    @staticmethod
    def create_user(db: Session, username: str, public_key: str) -> User:
        user = User(username=username, public_key=public_key)
        db.add(user)
        db.commit()
        db.refresh(user)
        return user
    
    @staticmethod
    def get_user_by_username(db: Session, username: str) -> Optional[User]:
        return db.query(User).filter(User.username == username).first()
    
    @staticmethod
    def get_user_by_id(db: Session, user_id: int) -> Optional[User]:
        return db.query(User).filter(User.id == user_id).first()
    
    @staticmethod
    def get_all_users(db: Session) -> List[User]:
        return db.query(User).filter(User.is_active == True).all()


class MessageCRUD:
    """Message database operations."""
    
    @staticmethod
    def create_message(
        db: Session,
        sender_id: int,
        recipient_id: int,
        ciphertext: str,
        nonce: str,
        signature: str,
        timestamp: int
    ) -> Message:
        message = Message(
            sender_id=sender_id,
            recipient_id=recipient_id,
            ciphertext=ciphertext,
            nonce=nonce,
            signature=signature,
            timestamp=timestamp
        )
        db.add(message)
        db.commit()
        db.refresh(message)
        return message
    
    @staticmethod
    def get_messages_for_user(db: Session, user_id: int) -> List[Message]:
        return db.query(Message).filter(Message.recipient_id == user_id).order_by(Message.created_at.desc()).all()
    
    @staticmethod
    def get_message_by_id(db: Session, message_id: int) -> Optional[Message]:
        return db.query(Message).filter(Message.id == message_id).first()
    
    @staticmethod
    def mark_as_read(db: Session, message_id: int) -> bool:
        message = db.query(Message).filter(Message.id == message_id).first()
        if message:
            message.is_read = True
            db.commit()
            return True
        return False


class SecurityLogCRUD:
    """Security logging operations."""
    
    @staticmethod
    def log_event(
        db: Session,
        event_type: str,
        source_ip: str = None,
        user_id: int = None,
        details: str = None
    ) -> SecurityLog:
        log = SecurityLog(
            event_type=event_type,
            source_ip=source_ip,
            user_id=user_id,
            details=details
        )
        db.add(log)
        db.commit()
        return log
    
    @staticmethod
    def get_recent_events(db: Session, limit: int = 100) -> List[SecurityLog]:
        return db.query(SecurityLog).order_by(SecurityLog.timestamp.desc()).limit(limit).all()