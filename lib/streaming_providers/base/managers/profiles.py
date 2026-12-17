"""
ProfileManager ABC.

get_profiles / get_active_profile_id / select_profile are required.
create / update / delete raise UnsupportedOperationError unless overridden.
The active profile is global per provider: all clients share it.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional

from ..errors import UnsupportedOperationError
from ..models.profile import Profile


class ProfileManager(ABC):
    # Deliberately not a ManagerBase: legacy providers have no AuthProtocol object.

    @abstractmethod
    def get_profiles(self) -> List[Profile]:
        """All profiles of the logged-in account."""

    @abstractmethod
    def get_active_profile_id(self) -> Optional[str]:
        """ID of the profile used for upstream calls, None if none yet."""

    @abstractmethod
    def select_profile(self, profile_id: str) -> None:
        """
        Make profile_id active and drop profile-scoped caches.

        Raises ItemNotFoundError / OperationFailedError; on failure the
        previously active profile must stay active.
        """

    def create_profile(self, name: str, profile_type: str = "adult",
                       birthdate: Optional[str] = None,
                       avatar_id: Optional[str] = None,
                       gender: Optional[str] = None) -> Profile:
        raise UnsupportedOperationError("Creating profiles is not supported")

    def update_profile(self, profile_id: str, **changes) -> Profile:
        raise UnsupportedOperationError("Updating profiles is not supported")

    def delete_profile(self, profile_id: str) -> None:
        raise UnsupportedOperationError("Deleting profiles is not supported")
