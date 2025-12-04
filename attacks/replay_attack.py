"""
Replay Attack Demonstration
"""

import requests
import time
import json

BASE_URL = "http://localhost:8000/api"


def setup_users():
    """Create test users if they don't exist."""
    for user in ["alice", "bob"]:
        try:
            requests.post(f"{BASE_URL}/users", json={"username": user})
        except:
            pass


def demonstrate_replay_attack():
    print("=" * 60)
    print("REPLAY ATTACK DEMONSTRATION")
    print("=" * 60)
    
    setup_users()
    
    # Step 1: Alice sends a legitimate message
    print("\n[STEP 1] Alice sends a legitimate message to Bob")
    print("-" * 40)
    
    message_response = requests.post(f"{BASE_URL}/messages/send", json={
        "sender_username": "alice",
        "recipient_username": "bob",
        "plaintext": "Transfer $1000 to account 12345"
    })
    
    if message_response.status_code != 200:
        print(f"Failed to send message: {message_response.text}")
        return
    
    original_message = message_response.json()
    print(f"Message sent! ID: {original_message['id']}")
    print(f"Timestamp: {original_message['timestamp']}")
    
    # Step 2: Attacker captures the encrypted message
    print("\n[STEP 2] Attacker captures the message")
    print("-" * 40)
    
    captured_data = {
        "ciphertext": original_message['ciphertext'],
        "nonce": original_message['nonce'],
        "timestamp": original_message['timestamp'],
        "user_id": "alice"
    }
    print(f"Captured nonce: {captured_data['nonce'][:30]}...")
    
    # Step 3: First decryption (legitimate)
    print("\n[STEP 3] Bob decrypts the message (legitimate)")
    print("-" * 40)
    
    decrypt_response = requests.post(f"{BASE_URL}/decrypt", json=captured_data)
    
    if decrypt_response.status_code == 200:
        print(f"✓ Decrypted: {decrypt_response.json()['plaintext']}")
    else:
        print(f"✗ Failed: {decrypt_response.json()}")
    
    # Step 4: Attacker replays the SAME message
    print("\n[STEP 4] Attacker replays the captured message")
    print("-" * 40)
    
    replay_response = requests.post(f"{BASE_URL}/decrypt", json=captured_data)
    
    if replay_response.status_code == 200:
        print(f"⚠️  VULNERABILITY: Replay succeeded!")
    else:
        print(f"✓ PROTECTED: Replay blocked!")
        print(f"   Error: {replay_response.json()}")
    
    # Summary
    print("\n" + "=" * 60)
    print("SUMMARY: Replay attacks are prevented by:")
    print("  1. Nonce tracking (each nonce can only be used once)")
    print("  2. Timestamp validation (messages expire after 5 minutes)")
    print("=" * 60)


if __name__ == "__main__":
    demonstrate_replay_attack()