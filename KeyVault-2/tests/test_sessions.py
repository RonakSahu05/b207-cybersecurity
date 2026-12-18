import unittest
from unittest.mock import patch

from vault.sessions import IDLE, LIFETIME, Sessions


class SessionTests(unittest.TestCase):
    @patch("vault.sessions.monotonic")
    def test_absolute_deadline(self, clock):
        store = Sessions()
        clock.return_value = 0
        token = store.start("one", b"key")
        for now in range(0, LIFETIME, IDLE // 2):
            clock.return_value = now
            self.assertTrue(store.lookup(token, renew=True))
        clock.return_value = LIFETIME
        self.assertIsNone(store.lookup(token))

    @patch("vault.sessions.monotonic")
    def test_cleanup_only_drops_expired_keys(self, clock):
        store = Sessions()
        clock.return_value = 0
        old = store.start("one", b"key")
        clock.return_value = 100
        fresh = store.start("two", b"another")
        clock.return_value = IDLE
        store.sweep()
        self.assertNotIn(old, store.active)
        self.assertIn(fresh, store.active)

    @patch("vault.sessions.monotonic")
    def test_attempt_window_resets(self, clock):
        store = Sessions()
        clock.return_value = 0
        for _ in range(12):
            self.assertTrue(store.allow_attempt())
        self.assertFalse(store.allow_attempt())
        clock.return_value = 60
        self.assertTrue(store.allow_attempt())
