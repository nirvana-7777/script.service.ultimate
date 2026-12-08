"""Provider timeshift (pause / rewind / restart inside live TV) mixin."""


class ProviderTimeshiftMixin:
    """Capability flag for providers whose origin keeps a seekable live window.

    Not the same as catchup: catchup addresses a finished (or running) programme
    by start/end time, timeshift is the live stream itself with a longer
    seekable window. A provider opts in by returning a non-zero
    ``timeshift_window`` and by honouring the ``timeshift=True`` keyword in its
    live ``get_manifest`` (returning the manifest variant with that window).
    Plain live playback never passes the keyword.
    """

    @property
    def timeshift_window(self) -> int:
        """Seconds of live TV the origin keeps seekable when asked (0 = no timeshift)."""
        return 0

    @property
    def supports_timeshift(self) -> bool:
        return self.timeshift_window > 0
