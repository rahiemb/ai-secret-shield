from typing import Optional
from .models import AnalysisResult
from .matcher import SensitiveMatcher
from .parsers.python import analyze_python
from .parsers.bash import analyze_bash
from .parsers.javascript import analyze_javascript
from .exceptions import BlockedAccessError

class Analyzer:
    def __init__(self, matcher: Optional[SensitiveMatcher] = None):
        self.matcher = matcher or SensitiveMatcher()
        
    def analyze_code(self, source: str, lang: str = "python") -> AnalysisResult:
        """
        Analyze source code for dangerous patterns statically.
        
        Args:
            source: Source code string to analyze
            lang: Language or context (e.g. "python", "bash", "javascript", "js")
        
        Returns:
            AnalysisResult containing findings and safety status.
        """
        lang = lang.lower()
        result = AnalysisResult()
        
        findings = []
        if lang == "python" or lang == "py":
            findings = analyze_python(source, self.matcher)
        elif lang in ("bash", "sh", "shell"):
            findings = analyze_bash(source, self.matcher)
        elif lang in ("javascript", "js", "node"):
            findings = analyze_javascript(source, self.matcher)
        else:
            # Fallback to pure regex matching treating source as plain text
            findings = analyze_bash(source, self.matcher)
            
        for finding in findings:
            result.add_finding(finding)
            
        return result

    def verify_or_block(self, source: str, lang: str = "python"):
        """
        Analyze code and raise BlockedAccessError if any BLOCK level findings exist.
        """
        result = self.analyze_code(source, lang)
        if not result.is_safe:
            # Get the first blocking finding to build the error
            block_finding = next((f for f in result.findings if f.severity == "BLOCK"), None)
            if block_finding:
                raise BlockedAccessError(
                    rule_fired=block_finding.rule,
                    severity=block_finding.severity,
                    context={
                        "path": block_finding.rule,
                        "operation": f"static_analysis ({lang})",
                        "line": block_finding.line_number
                    },
                    suggestion="Static analysis blocked the execution. Refactor code to avoid targeting local sensitive files."
                )
