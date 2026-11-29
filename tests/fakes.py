from surfacemap.resolve import NXDomain


class FakeDns:
    """In-memory DNS. ``zone`` maps (name, rdtype) -> list; names in ``nx`` raise NXDomain."""

    def __init__(self, zone=None, nx=(), errors=()):
        self.zone = zone or {}
        self.nx = set(nx)
        self.errors = dict(errors)
        self.calls = []

    def query(self, name, rdtype):
        self.calls.append((name, rdtype))
        if name in self.errors:
            raise self.errors[name]
        if name in self.nx:
            raise NXDomain(name)
        known = {n for n, _ in self.zone}
        if name not in known:
            raise NXDomain(name)
        return list(self.zone.get((name, rdtype), []))
