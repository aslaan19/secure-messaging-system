"""
Rate Limiting Module
Protects against DoS attacks by limiting request rates
"""

import time
from typing import Dict, Optional, Tuple
from collections import defaultdict
from threading import Lock
from dataclasses import dataclass, field


@dataclass
class RateLimitConfig:
    """Configuration for rate limiting."""
    requests_per_minute: int = 60
    requests_per_hour: int = 1000
    burst_limit: int = 10
    block_duration: int = 300


@dataclass
class ClientState:
    """Track state for a single client."""
    minute_requests: list = field(default_factory=list)
    hour_requests: list = field(default_factory=list)
    second_requests: list = field(default_factory=list)
    blocked_until: float = 0
    violation_count: int = 0


class RateLimiter:
    """Token bucket + sliding window rate limiter."""
    
    def __init__(self, config: Optional[RateLimitConfig] = None):
        self.config = config or RateLimitConfig()
        self._clients: Dict[str, ClientState] = defaultdict(ClientState)
        self._lock = Lock()
    
    def _cleanup_old_requests(self, state: ClientState, current_time: float):
        """Remove old request timestamps."""
        cutoff_second = current_time - 1
        state.second_requests = [t for t in state.second_requests if t > cutoff_second]
        
        cutoff_minute = current_time - 60
        state.minute_requests = [t for t in state.minute_requests if t > cutoff_minute]
        
        cutoff_hour = current_time - 3600
        state.hour_requests = [t for t in state.hour_requests if t > cutoff_hour]
    
    def check_rate_limit(self, client_id: str) -> Tuple[bool, Optional[str], Dict]:
        """Check if a client is within rate limits."""
        current_time = time.time()
        
        with self._lock:
            state = self._clients[client_id]
            
            # Check if client is blocked
            if state.blocked_until > current_time:
                remaining = int(state.blocked_until - current_time)
                return (
                    False,
                    f"Rate limited. Try again in {remaining} seconds.",
                    {'blocked': True, 'retry_after': remaining, 'violation_count': state.violation_count}
                )
            
            self._cleanup_old_requests(state, current_time)
            
            # Check burst limit
            if len(state.second_requests) >= self.config.burst_limit:
                state.violation_count += 1
                if state.violation_count >= 3:
                    state.blocked_until = current_time + self.config.block_duration
                return (
                    False,
                    "Burst limit exceeded. Slow down.",
                    {'limit': 'burst', 'current': len(state.second_requests), 'max': self.config.burst_limit}
                )
            
            # Check per-minute limit
            if len(state.minute_requests) >= self.config.requests_per_minute:
                state.violation_count += 1
                return (
                    False,
                    "Rate limit exceeded (per minute).",
                    {'limit': 'minute', 'current': len(state.minute_requests), 'max': self.config.requests_per_minute, 'retry_after': 60}
                )
            
            # Check per-hour limit
            if len(state.hour_requests) >= self.config.requests_per_hour:
                state.violation_count += 1
                return (
                    False,
                    "Rate limit exceeded (per hour).",
                    {'limit': 'hour', 'current': len(state.hour_requests), 'max': self.config.requests_per_hour, 'retry_after': 3600}
                )
            
            # Record this request
            state.second_requests.append(current_time)
            state.minute_requests.append(current_time)
            state.hour_requests.append(current_time)
            
            return (
                True,
                None,
                {'remaining_minute': self.config.requests_per_minute - len(state.minute_requests), 'remaining_hour': self.config.requests_per_hour - len(state.hour_requests)}
            )
    
    def get_client_stats(self, client_id: str) -> Dict:
        """Get rate limit statistics for a client."""
        current_time = time.time()
        
        with self._lock:
            state = self._clients.get(client_id)
            if not state:
                return {'status': 'no_history'}
            
            self._cleanup_old_requests(state, current_time)
            
            return {
                'requests_last_second': len(state.second_requests),
                'requests_last_minute': len(state.minute_requests),
                'requests_last_hour': len(state.hour_requests),
                'blocked': state.blocked_until > current_time,
                'violation_count': state.violation_count
            }
    
    def reset_client(self, client_id: str):
        """Reset rate limit state for a client."""
        with self._lock:
            if client_id in self._clients:
                del self._clients[client_id]


# Global rate limiter instance
_rate_limiter: Optional[RateLimiter] = None


def get_rate_limiter() -> RateLimiter:
    global _rate_limiter
    if _rate_limiter is None:
        _rate_limiter = RateLimiter()
    return _rate_limiter