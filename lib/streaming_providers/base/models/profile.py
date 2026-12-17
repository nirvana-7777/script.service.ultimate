"""Profile of a provider account (one household member)."""

from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional


@dataclass
class Profile:
    profile_id: str
    name: str
    profile_type: str = "adult"
    birthdate: Optional[str] = None
    avatar_id: Optional[str] = None
    gender: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
