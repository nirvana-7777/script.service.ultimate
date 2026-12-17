"""Provider profiles mixin."""

from typing import Optional


class ProviderProfilesMixin:
    profiles = None  # set to a ProfileManager by providers with profiles

    @property
    def implements_profiles(self) -> bool:
        return self.profiles is not None
