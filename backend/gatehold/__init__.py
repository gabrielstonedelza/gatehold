"""Gatehold: monitoring, detection and policy for AI agent tool activity."""


def __getattr__(name: str) -> str:
    # Looked up when needed: ``gatehold-hook`` runs before every edit, and must start quickly.
    if name == "__version__":
        from importlib.metadata import version

        return version("gatehold")
    raise AttributeError(name)
