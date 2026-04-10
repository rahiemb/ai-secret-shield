from dataclasses import dataclass, field
from typing import List, Optional

@dataclass
class Finding:
    severity: str  # "BLOCK", "WARN", "INFO"
    rule: str
    description: str
    line_number: Optional[int] = None
    
@dataclass
class AnalysisResult:
    is_safe: bool = True
    findings: List[Finding] = field(default_factory=list)
    
    def add_finding(self, finding: Finding):
        self.findings.append(finding)
        if finding.severity == "BLOCK":
            self.is_safe = False
