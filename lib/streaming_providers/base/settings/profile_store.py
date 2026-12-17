"""Persists the active profile per provider, separate from credentials."""

import threading
from typing import Optional

from ..errors import OperationFailedError
from ..utils.environment import get_vfs_instance
from ..utils.logger import logger

_FILE = "active_profiles.json"
_lock = threading.Lock()


class ProfileStore:
    def __init__(self, vfs=None):
        self._vfs = vfs

    @property
    def vfs(self):
        if self._vfs is None:
            self._vfs = get_vfs_instance()
        return self._vfs

    def _read(self) -> dict:
        if not self.vfs.exists(_FILE):
            return {}
        data = self.vfs.read_json(_FILE)
        if not isinstance(data, dict):
            logger.warning(f"{_FILE} is unreadable, ignoring it")
            return {}
        return data

    def get(self, key: str, account: str) -> Optional[str]:
        """Active profile of this account; None if stored for another account."""
        with _lock:
            entry = self._read().get(key) or {}
        return entry.get("profile_id") if entry.get("account") == account else None

    def set(self, key: str, account: str, profile_id: Optional[str]) -> None:
        with _lock:
            data = self._read()
            if profile_id:
                data[key] = {"account": account, "profile_id": profile_id}
            else:
                data.pop(key, None)
            if not self.vfs.write_json(_FILE, data):
                raise OperationFailedError(f"Could not save {_FILE}")
