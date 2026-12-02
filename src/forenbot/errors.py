class ForenbotError(Exception):
    """An operator-facing error safe to display without credentials."""


class Checkpoint(ForenbotError):
    """Investigation must persist and wait for operator intervention."""


class ToolError(ForenbotError):
    """Recoverable tool input or analysis error returned to the model."""
