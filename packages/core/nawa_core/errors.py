class NawaError(Exception):
    """Base error."""


class ScopeError(NawaError):
    """A scope is missing, invalid, unsigned or expired."""


class PolicyDenied(NawaError):
    """The policy refused a call. Carries the rule id for the audit row."""

    def __init__(self, rule: str, reason: str):
        super().__init__(f"{rule}: {reason}")
        self.rule = rule
        self.reason = reason


class ApprovalRequired(NawaError):
    def __init__(self, rule: str, reason: str):
        super().__init__(f"{rule}: {reason}")
        self.rule = rule
        self.reason = reason


class ReportRefused(NawaError):
    """The report renderer refused to emit an unsupported claim."""
