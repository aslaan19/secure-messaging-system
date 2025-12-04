"""
Man-in-the-Middle (MITM) Attack Demonstration
"""

import requests

BASE_URL = "http://localhost:8000/api"


def setup_users():
    for user in ["alice", "bob", "eve"]:
        try:
            requests.post(f"{BASE_URL}/users", json={"username": user})
        except:
            pass


def demonstrate_mitm():
    print("=" * 60)
    print("MAN-IN-THE-MIDDLE (MITM) ATTACK DEMONSTRATION")
    print("=" * 60)
    
    setup_users()
    
    print("""
    SCENARIO:
    - Alice sends "Meet at 3pm" to Bob
    - Eve (attacker) tries to change it to "Meet at 5pm"
    """)
    
    # Step 1: Alice sends a signed message
    print("\n[STEP 1] Alice sends a signed message")
    print("-" * 40)
    
    message_response = requests.post(f"{BASE_URL}/messages/send", json={
        "sender_username": "alice",
        "recipient_username": "bob",
        "plaintext": "Meet at 3pm"
    })
    
    original = message_response.json()
    print(f"Message sent with signature: {original['signature'][:40]}...")
    
    # Step 2: Eve tries to forge a message
    print("\n[STEP 2] Eve creates her own fake message")
    print("-" * 40)
    
    eve_encrypt = requests.post(f"{BASE_URL}/encrypt", json={
        "plaintext": "Meet at 5pm",
        "sender_id": "eve"
    })
    
    eve_message = eve_encrypt.json()
    
    # Eve signs with her own key
    eve_sign = requests.post(f"{BASE_URL}/sign", json={
        "message": eve_message['ciphertext'],
        "sender_id": "eve"
    })
    
    eve_signature = eve_sign.json()['signature']
    print(f"Eve's signature: {eve_signature[:40]}...")
    
    # Step 3: Verify Eve's signature against Alice's public key
    print("\n[STEP 3] Bob verifies using Alice's public key")
    print("-" * 40)
    
    verify_response = requests.post(f"{BASE_URL}/verify", json={
        "message": eve_message['ciphertext'],
        "signature": eve_signature,
        "sender_id": "alice"  # Eve claims it's from Alice
    })
    
    result = verify_response.json()
    
    if result['valid']:
        print("⚠️  VULNERABILITY: Eve's fake message accepted!")
    else:
        print("✓ PROTECTED: Signature verification FAILED!")
        print("  Eve cannot forge Alice's signature")
    
    # Summary
    print("\n" + "=" * 60)
    print("SUMMARY: MITM is prevented by:")
    print("  1. RSA digital signatures (proves authenticity)")
    print("  2. Public key verification (only real sender can sign)")
    print("  3. Eve cannot forge Alice's signature without private key")
    print("=" * 60)


if __name__ == "__main__":
    demonstrate_mitm()