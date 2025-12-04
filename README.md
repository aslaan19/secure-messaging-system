🔐 Secure Web Messaging System
A comprehensive secure messaging system implementing AES-256-GCM encryption and RSA-2048 digital signatures with practical demonstrations of common cryptographic attacks and their mitigations.
Course: ICS344 - Information Security

👥 Team Members
Abdullah Aslan: 2021834101  Khaled Alqahtani: 2020263401


🎯 Overview
This project implements a secure web-based messaging system that demonstrates fundamental cryptographic principles used in modern secure communication systems. The application provides:

End-to-end encryption using AES-256-GCM
Message authentication using RSA-2048 digital signatures
Attack prevention mechanisms for replay, tampering, MITM, and DoS attacks
Interactive web interface for user-friendly operation
Comprehensive API for programmatic access

The system is designed as an educational tool to understand real-world cryptographic implementations similar to those used in applications like Signal, WhatsApp, and TLS/SSL.

✨ Features
Core Security Features

✅ AES-256-GCM Encryption

256-bit symmetric key encryption
Authenticated encryption with associated data (AEAD)
Automatic integrity verification
Random 96-bit nonces for each message


✅ RSA-2048 Digital Signatures

2048-bit asymmetric key pairs
PSS (Probabilistic Signature Scheme) padding
SHA-256 hash function
Non-repudiation guarantee


✅ Replay Attack Protection

Unique nonce tracking per message
Timestamp-based message expiration (5-minute window)
Server-side nonce validation


✅ Rate Limiting (DoS Protection)

60 requests per minute per client
10 requests per second burst limit
Automatic blocking for repeat offenders
IP-based client identification


✅ Input Validation

Maximum message size limits (10 KB)
Field presence validation
Type checking and sanitization


✅ Security Audit Logging

All security events logged
Attack attempt tracking
Timestamp and IP address recording



Application Features

🔐 User registration with automatic key generation
📨 Secure message sending and receiving
🔓 Message decryption with signature verification
🛠️ Manual cryptographic operations interface
📊 Security event monitoring dashboard
🌐 RESTful API with interactive documentation
💾 Persistent message storage (SQLite)
🎨 Modern, responsive web interface


🛡️ Security Architecture
Cryptographic Stack
┌─────────────────────────────────────────┐
│         Application Layer               │
│  (Message Composition & Display)        │
└──────────────┬──────────────────────────┘
               │
┌──────────────▼──────────────────────────┐
│      Digital Signature Layer            │
│  RSA-2048 with PSS Padding & SHA-256    │
│  • Authentication                        │
│  • Non-repudiation                       │
│  • Integrity verification                │
└──────────────┬──────────────────────────┘
               │
┌──────────────▼──────────────────────────┐
│      Encryption Layer                   │
│  AES-256-GCM with Random Nonces         │
│  • Confidentiality                       │
│  • Integrity (Authentication Tag)        │
│  • Replay protection (Timestamp in AAD)  │
└──────────────┬──────────────────────────┘
               │
┌──────────────▼──────────────────────────┐
│      Security Layer                     │
│  • Replay Protection (Nonce Tracking)    │
│  • Rate Limiting (DoS Prevention)        │
│  • Input Validation                      │
│  • Security Logging                      │
└──────────────┬──────────────────────────┘
               │
┌──────────────▼──────────────────────────┐
│      Storage Layer                      │
│  SQLite Database (Messages, Users, Logs) │
└─────────────────────────────────────────┘
Attack Mitigation Summary
Attack TypeMitigation StrategyImplementationReplay AttackNonce tracking + TimestampsEach nonce can only be used once; messages expire after 5 minutesTamperingAES-GCM authentication tagAny modification to ciphertext causes decryption failureMITMRSA digital signaturesOnly sender's private key can create valid signatureDoSRate limiting + Input validationMax 60 req/min; message size limits; automatic blocking

🚀 Installation
Prerequisites

Python 3.10+ (Download)
pip (Python package manager)
Git (optional, for cloning)

Step-by-Step Setup
1. Clone or Download the Project
bash# Option A: Clone with Git
git clone https://github.com/yourusername/secure-messaging-system.git
cd secure-messaging-system

# Option B: Download and extract ZIP
# Then navigate to the folder
cd secure-messaging-system
2. Create Virtual Environment
Windows:
powershellpython -m venv venv
.\venv\Scripts\Activate.ps1
Linux/Mac:
bashpython3 -m venv venv
source venv/bin/activate
3. Install Dependencies
bashpip install -r requirements.txt
Required packages:

fastapi==0.109.0
uvicorn[standard]==0.27.0
cryptography==42.0.0
sqlalchemy==2.0.25
aiosqlite==0.19.0
pydantic==2.5.3
requests==2.31.0
python-multipart==0.0.6
jinja2==3.1.3

4. Initialize Database
bashpython -c "from app.database.db import init_db; init_db()"
5. Run the Server
bashuvicorn app.main:app --reload
```

The server will start at: **http://localhost:8000**

---

## 📖 Usage Guide

### Web Interface

#### 1. Access the Application

Open your browser and navigate to:
```
http://localhost:8000
2. Register Users

Enter a username in the "User Management" section
Click "Register User"
Keys are automatically generated and stored

Example users: alice, bob, charlie
3. Send Encrypted Message

Select Current User (sender)
Select Recipient from dropdown
Type your message in the text area
Click "🔒 Encrypt, Sign & Send"

The system will:

Encrypt the message with AES-GCM
Sign it with sender's RSA private key
Store it in the database

4. View and Decrypt Messages

Select a user from Current User dropdown
Click "🔄 Refresh Inbox"
Click "🔓 Decrypt" on any message

The system will:

Verify the sender's signature
Check for replay attacks
Decrypt the message content

5. Manual Crypto Operations
Use the tabs to perform individual operations:
Encrypt Tab:

Enter plaintext
Get encrypted output (ciphertext + nonce + timestamp)

Decrypt Tab:

Paste ciphertext, nonce, and timestamp
Get decrypted plaintext

Sign Tab:

Enter message
Get digital signature

Verify Tab:

Enter message, signature, and sender
Check if signature is valid

6. View Security Logs

Click "Load Logs" in the Security Logs section
View all security events and attack attempts


API Documentation
Interactive API Docs
FastAPI provides automatic interactive documentation:

Swagger UI: http://localhost:8000/docs
ReDoc: http://localhost:8000/redoc

API Endpoints
MethodEndpointDescriptionGET/api/healthHealth checkPOST/api/usersRegister new userGET/api/usersList all usersGET/api/users/{username}Get user detailsPOST/api/encryptEncrypt plaintextPOST/api/decryptDecrypt ciphertextPOST/api/signSign messagePOST/api/verifyVerify signaturePOST/api/messages/sendSend secure messageGET/api/messages/inbox/{username}Get user's inboxGET/api/messages/{id}/decryptDecrypt specific messageGET/api/security/logsView security logs
Example API Calls
Register User:
bashcurl -X POST "http://localhost:8000/api/users" \
  -H "Content-Type: application/json" \
  -d '{"username": "alice"}'
Encrypt Message:
bashcurl -X POST "http://localhost:8000/api/encrypt" \
  -H "Content-Type: application/json" \
  -d '{
    "plaintext": "Hello World",
    "sender_id": "alice"
  }'
Send Secure Message:
bashcurl -X POST "http://localhost:8000/api/messages/send" \
  -H "Content-Type: application/json" \
  -d '{
    "sender_username": "alice",
    "recipient_username": "bob",
    "plaintext": "Secret message"
  }'

⚔️ Attack Demonstrations
Running Attack Scripts
The project includes four attack demonstration scripts in the attacks/ folder.
Prerequisites:

Server must be running (uvicorn app.main:app --reload)
Open a new terminal for running attacks

1. Replay Attack
bashpython attacks/replay_attack.py
```

**What it demonstrates:**
- Attacker captures a legitimate encrypted message
- Attempts to replay it multiple times
- System detects and blocks the replay using nonce tracking

**Expected output:**
```
[STEP 3] Bob decrypts (legitimate) ✓
[STEP 4] Attacker replays → ✓ PROTECTED: Replay blocked!
2. Tampering Attack
bashpython attacks/tampering_attack.py
```

**What it demonstrates:**
- Attacker modifies encrypted ciphertext
- Attempts to decrypt the tampered message
- AES-GCM authentication tag detects tampering

**Expected output:**
```
[STEP 4] Try to decrypt tampered message
✓ PROTECTED: Tampering detected!
3. Man-in-the-Middle (MITM) Attack
bashpython attacks/mitm_attack.py
```

**What it demonstrates:**
- Eve tries to impersonate Alice
- Creates message with her own signature
- Bob verifies using Alice's public key
- Signature verification fails

**Expected output:**
```
[STEP 3] Bob verifies using Alice's public key
✓ PROTECTED: Signature verification FAILED!
4. Denial of Service (DoS) Attack
bashpython attacks/dos_attack.py
```

**What it demonstrates:**
- Attacker sends burst of rapid requests
- Attempts concurrent request flooding
- Rate limiter blocks excessive requests

**Expected output:**
```
[STEP 2] Burst attack (20 rapid requests)
✓ PROTECTED: Rate limiting is active!
```

### Understanding Attack Results

Each attack script provides:
- **Step-by-step execution** showing attack progression
- **Success/Failure indicators** (✓/⚠️)
- **Technical explanation** of the mitigation
- **Summary** of security principles demonstrated

---

## 📁 Project Structure
```
secure-messaging-system/
│
├── README.md                    # This file
├── requirements.txt             # Python dependencies
├── .gitignore                   # Git ignore rules
│
├── app/                         # Main application directory
│   ├── __init__.py
│   ├── main.py                  # FastAPI application entry point
│   │
│   ├── crypto/                  # Cryptographic modules
│   │   ├── __init__.py
│   │   ├── aes_gcm.py          # AES-GCM encryption/decryption
│   │   ├── rsa_signature.py    # RSA signature generation/verification
│   │   └── key_management.py   # Key storage and retrieval
│   │
│   ├── api/                     # API layer
│   │   ├── __init__.py
│   │   ├── routes.py           # FastAPI route handlers
│   │   └── models.py           # Pydantic request/response models
│   │
│   ├── security/                # Security modules
│   │   ├── __init__.py
│   │   ├── replay_protection.py    # Nonce tracking and timestamp validation
│   │   └── rate_limiter.py         # DoS protection
│   │
│   ├── database/                # Database layer
│   │   ├── __init__.py
│   │   └── db.py               # SQLAlchemy models and CRUD operations
│   │
│   ├── static/                  # Static assets
│   │   ├── css/
│   │   │   └── style.css       # Application styles
│   │   └── js/
│   │       └── app.js          # Frontend JavaScript
│   │
│   └── templates/               # HTML templates
│       └── index.html          # Main web interface
│
├── attacks/                     # Attack demonstration scripts
│   ├── replay_attack.py        # Replay attack demo
│   ├── tampering_attack.py     # Ciphertext tampering demo
│   ├── mitm_attack.py          # Man-in-the-middle demo
│   └── dos_attack.py           # Denial of service demo
│
├── tests/                       # Unit tests
│   ├── __init__.py
│   └── test_crypto.py          # Cryptography module tests
│
├── docs/                        # Documentation
│   ├── design.md               # System design document
│   ├── threat_model.md         # Security threat analysis
│   └── attack_results.md       # Attack demonstration results
│
├── keys/                        # Key storage (gitignored)
│   └── keystore.json           # User keys (auto-generated)
│
└── secure_messaging.db          # SQLite database (auto-generated)
Key Files Explained
FilePurposeapp/main.pyFastAPI app initialization and startupapp/crypto/aes_gcm.pyAES-256-GCM implementationapp/crypto/rsa_signature.pyRSA-2048 signature implementationapp/crypto/key_management.pyKey generation and storageapp/api/routes.pyAll API endpoint handlersapp/api/models.pyRequest/response data modelsapp/security/replay_protection.pyReplay attack preventionapp/security/rate_limiter.pyDoS attack preventionapp/database/db.pyDatabase models and operationsapp/templates/index.htmlWeb interface HTMLapp/static/js/app.jsFrontend JavaScript logicattacks/*.pyAttack demonstration scripts

🧪 Testing
Running Unit Tests
bash# Install pytest if not already installed
pip install pytest pytest-asyncio

# Run all tests
pytest tests/ -v

# Run specific test file
pytest tests/test_crypto.py -v

# Run with coverage
pytest tests/ --cov=app --cov-report=html
Test Coverage
The project includes unit tests for:

✅ AES-GCM encryption/decryption
✅ Key generation and management
✅ RSA signature creation and verification
✅ Tampering detection
✅ Unicode and edge case handling

Manual Testing Checklist

 User registration works
 Message encryption produces different ciphertext each time
 Message decryption retrieves original plaintext
 Signature verification passes for legitimate messages
 Tampered messages are rejected
 Replayed messages are blocked
 Rate limiting triggers on rapid requests
 Security logs record events correctly


🔧 Technologies Used
Backend

FastAPI (0.109.0) - Modern web framework
Uvicorn (0.27.0) - ASGI server
SQLAlchemy (2.0.25) - ORM for database
Pydantic (2.5.3) - Data validation
aiosqlite (0.19.0) - Async SQLite driver

Cryptography

cryptography (42.0.0) - Python cryptography library

AES-GCM implementation
RSA key generation and operations
PKCS#8 key serialization



Frontend

HTML5 - Structure
CSS3 - Styling with glassmorphism effects
Vanilla JavaScript - Frontend logic (no frameworks)
Jinja2 (3.1.3) - Template engine

Development & Testing

pytest (7.4.4) - Testing framework
requests (2.31.0) - HTTP client for attack scripts
python-dotenv (1.0.0) - Environment configuration


🔒 Security Analysis
Cryptographic Strength
AES-256-GCM
Key Space: 2^256 ≈ 1.16 × 10^77 possible keys
Time to brute force:

At 1 billion keys/second: 3.67 × 10^59 years
Conclusion: Computationally infeasible

Security Properties:

IND-CPA (Indistinguishability under chosen-plaintext attack)
IND-CCA2 (Indistinguishability under chosen-ciphertext attack)
Authentication: 128-bit tag provides ~2^128 security

RSA-2048
Security Level: ~112 bits (equivalent security)
Time to factor:

Current estimates: ~10^20 operations
With quantum computers: ~10^9 operations (Shor's algorithm)
Recommendation: Migrate to post-quantum cryptography for long-term security

Attack Resistance:

Factorization attacks: Infeasible with current technology
Timing attacks: Mitigated by constant-time operations in cryptography library
Side-channel attacks: Beyond scope of this implementation

Known Limitations

Key Exchange:

Current: Keys are pre-generated and stored
Production: Needs secure key exchange protocol (e.g., Diffie-Hellman, ECDHE)


Key Storage:

Current: Keys stored in plaintext JSON file
Production: Use HSM, KMS, or encrypted storage


Forward Secrecy:

Not implemented
Production: Use ephemeral keys for each session


Post-Quantum Security:

RSA vulnerable to quantum computers
Future: Implement NIST post-quantum algorithms (Kyber, Dilithium)


Rate Limiting:

Current: In-memory tracking (resets on restart)
Production: Use Redis or database-backed rate limiting


Metadata Protection:

Message sizes and timing not obfuscated
Production: Add padding and traffic analysis resistance



Threat Model
Assumptions:

✅ Attacker has network access (can intercept messages)
✅ Attacker can replay, modify, or drop messages
✅ Attacker does NOT have access to private keys
✅ Attacker does NOT have physical access to server

Security Goals:

✅ Confidentiality: Messages cannot be read without key
✅ Integrity: Tampering is detected
✅ Authentication: Sender identity is verified
✅ Non-repudiation: Sender cannot deny sending
✅ Availability: System resists DoS attacks
