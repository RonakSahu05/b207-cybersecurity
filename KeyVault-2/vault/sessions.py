"""One process owns all unlocked keys. Nothing here goes into SQLite."""

import secrets
from collections import deque
from dataclasses import dataclass
from threading import Lock
from time import monotonic

IDLE = 600
LIFETIME = 8 * 3600


@dataclass
class Session:
    owner: str
    key: bytes
    expires: float
    deadline: float


class Sessions:
    def __init__(self):
        self.lock = Lock()
        self.active = {}
        self.attempts = deque()

    def allow_attempt(self):
        # Deliberately process-wide: the app listens on loopback only.
        with self.lock:
            now = monotonic()
            while self.attempts and self.attempts[0] <= now - 60:
                self.attempts.popleft()
            if len(self.attempts) >= 12:
                return False
            self.attempts.append(now)
            return True

    def start(self, owner, key):
        with self.lock:
            token = secrets.token_urlsafe(32)
            now = monotonic()
            self.active[token] = Session(owner, key, now + IDLE, now + LIFETIME)
            return token

    def lookup(self, token, *, renew=False):
        with self.lock:
            now = monotonic()
            session = self.active.get(token)
            if session and session.expires > now:
                if renew:
                    session.expires = min(now + IDLE, session.deadline)
                return session
            self.active.pop(token, None)

    def revoke(self, token):
        with self.lock:
            self.active.pop(token, None)

    def sweep(self):
        with self.lock:
            now = monotonic()
            for token, session in list(self.active.items()):
                if session.expires <= now:
                    del self.active[token]
