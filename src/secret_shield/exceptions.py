class BlockedAccessError(Exception):
    """
    Raised when AI Secret Shield intercepts a sensitive filesystem or environment operation.
    """
    def __init__(
        self, 
        rule_fired: str, 
        severity: str, 
        context: dict, 
        suggestion: str
    ):
        self.rule_fired = rule_fired
        self.severity = severity
        self.context = context
        self.suggestion = suggestion
        
        super().__init__(
            f"[AI Secret Shield - {severity}] Blocked access to '{context.get('path', 'unknown')}' "
            f"due to rule '{rule_fired}'. Suggestion: {suggestion}"
        )
