"""Profile-related operations separated from the core registry."""

from typing import List, Optional

from .errors import ItemNotFoundError, UnsupportedOperationError
from .models.profile import Profile


class ProfileOperations:
    def __init__(self, registry):
        self.registry = registry

    def _provider(self, provider_name: str):
        provider = self.registry.get_provider(provider_name)
        if not provider:
            raise ItemNotFoundError(f"Provider '{provider_name}' not found or disabled")
        return provider

    def _manager(self, provider_name: str):
        provider = self._provider(provider_name)
        if not provider.implements_profiles:
            raise UnsupportedOperationError(f"Provider '{provider_name}' has no profiles")
        return provider.profiles

    def get_profiles(self, provider_name: str) -> dict:
        provider = self._provider(provider_name)
        if not provider.implements_profiles:
            return {"implements_profiles": False, "profiles": [], "active_profile_id": None}
        profiles: List[Profile] = provider.profiles.get_profiles()
        return {
            "implements_profiles": True,
            "profiles": [p.to_dict() for p in profiles],
            "active_profile_id": provider.profiles.get_active_profile_id(),
        }

    def get_active_profile_id(self, provider_name: str) -> Optional[str]:
        return self._manager(provider_name).get_active_profile_id()

    def select_profile(self, provider_name: str, profile_id: str) -> None:
        self._manager(provider_name).select_profile(profile_id)

    def create_profile(self, provider_name: str, **data) -> Profile:
        return self._manager(provider_name).create_profile(**data)

    def update_profile(self, provider_name: str, profile_id: str, **changes) -> Profile:
        return self._manager(provider_name).update_profile(profile_id, **changes)

    def delete_profile(self, provider_name: str, profile_id: str) -> None:
        self._manager(provider_name).delete_profile(profile_id)
