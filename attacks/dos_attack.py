"""
Denial of Service (DoS) Attack Demonstration
"""

import requests
import time
from concurrent.futures import ThreadPoolExecutor

BASE_URL = "http://localhost:8000/api"


def single_request():
    """Make a single request."""
    try:
        response = requests.get(f"{BASE_URL}/health", timeout=5)
        return response.status_code
    except:
        return 0


def demonstrate_rate_limiting():
    print("=" * 60)
    print("RATE LIMITING DEMONSTRATION")
    print("=" * 60)
    
    # Step 1: Normal usage
    print("\n[STEP 1] Normal API usage")
    print("-" * 40)
    
    for i in range(3):
        response = requests.get(f"{BASE_URL}/health")
        print(f"Request {i+1}: Status {response.status_code}")
        time.sleep(0.5)
    
    # Step 2: Burst attack
    print("\n[STEP 2] Burst attack (20 rapid requests)")
    print("-" * 40)
    
    results = {'success': 0, 'blocked': 0}
    
    for i in range(20):
        response = requests.get(f"{BASE_URL}/health")
        if response.status_code == 200:
            results['success'] += 1
        elif response.status_code == 429:
            results['blocked'] += 1
    
    print(f"Successful: {results['success']}")
    print(f"Rate limited (429): {results['blocked']}")
    
    if results['blocked'] > 0:
        print("✓ PROTECTED: Rate limiting is active!")
    else:
        print("⚠️  No rate limiting detected")
    
    # Step 3: Concurrent attack
    print("\n[STEP 3] Concurrent attack (30 simultaneous requests)")
    print("-" * 40)
    
    time.sleep(5)  # Wait for rate limit reset
    
    with ThreadPoolExecutor(max_workers=30) as executor:
        status_codes = list(executor.map(lambda _: single_request(), range(30)))
    
    success = status_codes.count(200)
    blocked = status_codes.count(429)
    
    print(f"Successful: {success}")
    print(f"Rate limited: {blocked}")
    
    # Summary
    print("\n" + "=" * 60)
    print("SUMMARY: DoS is mitigated by:")
    print("  1. Rate limiting (60 requests/minute)")
    print("  2. Burst protection (10 requests/second)")
    print("  3. Automatic blocking for repeat offenders")
    print("=" * 60)


if __name__ == "__main__":
    print("\n⚠️  This tests rate limiting on localhost only!\n")
    demonstrate_rate_limiting()