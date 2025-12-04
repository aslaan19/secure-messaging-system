"""
Ciphertext Tampering Attack Demonstration
"""

import requests
import base64

BASE_URL = "http://localhost:8000/api"


def setup_users():
    for user in ["alice", "bob"]:
        try:
            requests.post(f"{BASE_URL}/users", json={"username": user})
        except:
            pass


def demonstrate_tampering():
    print("=" * 60)
    print("CIPHERTEXT TAMPERING ATTACK DEMONSTRATION")
    print("=" * 60)
    
    setup_users()
    
    # Step 1: Encrypt a message
    print("\n[STEP 1] Alice encrypts a message")
    print("-" * 40)
    
    encrypt_response = requests.post(f"{BASE_URL}/encrypt", json={
        "plaintext": "Transfer $100 to Bob",
        "sender_id": "alice"
    })
    
    encrypted = encrypt_response.json()
    print(f"Original ciphertext: {encrypted['ciphertext'][:40]}...")
    
    # Step 2: Verify legitimate decryption
    print("\n[STEP 2] Legitimate decryption works")
    print("-" * 40)
    
    decrypt_response = requests.post(f"{BASE_URL}/decrypt", json={
        "ciphertext": encrypted['ciphertext'],
        "nonce": encrypted['nonce'],
        "timestamp": encrypted['timestamp'],
        "user_id": "alice"
    })
    
    if decrypt_response.status_code == 200:
        print(f"✓ Decrypted: {decrypt_response.json()['plaintext']}")
    
    # Step 3: Tamper with ciphertext
    print("\n[STEP 3] Attacker modifies the ciphertext")
    print("-" * 40)
    
    ct_bytes = base64.b64decode(encrypted['ciphertext'])
    tampered_bytes = bytearray(ct_bytes)
    tampered_bytes[0] ^= 0xFF  # Flip bits
    tampered_ct = base64.b64encode(bytes(tampered_bytes)).decode()
    
    print(f"Tampered ciphertext: {tampered_ct[:40]}...")
    
    # Step 4: Try to decrypt tampered message
    print("\n[STEP 4] Try to decrypt tampered message")
    print("-" * 40)
    
    tampered_response = requests.post(f"{BASE_URL}/decrypt", json={
        "ciphertext": tampered_ct,
        "nonce": encrypted['nonce'],
        "timestamp": encrypted['timestamp'],
        "user_id": "alice"
    })
    
    if tampered_response.status_code == 200:
        print(f"⚠️  VULNERABILITY: Tampered message decrypted!")
    else:
        print(f"✓ PROTECTED: Tampering detected!")
        print(f"   AES-GCM authentication tag verification failed")
    
    # Summary
    print("\n" + "=" * 60)
    print("SUMMARY: Tampering is prevented by:")
    print("  AES-GCM includes a 128-bit authentication tag")
    print("  Any modification invalidates the tag")
    print("=" * 60)


if __name__ == "__main__":
    demonstrate_tampering()