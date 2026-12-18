# streaming_providers/base/models/images.py
"""
Provider-neutral image set.

Providers usually deliver several artworks per item (episode still, program
key art, poster, banner, logo ...).  ``Content.logo_url`` can only carry one of
them, so everything else used to be dropped.  ``ImageSet`` keeps the roles
apart; the roles deliberately mirror Kodi's art slots so addons can map them
1:1 without parsing aspect ratios.

``logo_url`` stays the single "best thumbnail" for existing consumers.
"""

from dataclasses import dataclass, fields
from typing import Dict, Optional


@dataclass
class ImageSet:
    thumb: Optional[str] = None      # ~16:9 list/grid thumbnail (what logo_url carries)
    fanart: Optional[str] = None     # alternative wide (~16:9) artwork, e.g. the episode still
                                     # when ``thumb`` is the program art (or vice versa)
    poster: Optional[str] = None     # portrait (~2:3 / 3:4)
    banner: Optional[str] = None     # very wide (~3:1)
    square: Optional[str] = None     # 1:1
    clearlogo: Optional[str] = None  # program / network logo

    @property
    def is_empty(self) -> bool:
        return not any(getattr(self, f.name) for f in fields(self))

    def to_dict(self) -> Dict[str, str]:
        """Only the roles that are set."""
        return {f.name: getattr(self, f.name) for f in fields(self) if getattr(self, f.name)}

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, str]]) -> Optional["ImageSet"]:
        if not data:
            return None
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})
