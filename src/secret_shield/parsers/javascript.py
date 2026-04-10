import re
from typing import List
from ..models import Finding
from ..matcher import SensitiveMatcher

def analyze_javascript(source: str, matcher: SensitiveMatcher) -> List[Finding]:
    findings = []
    
    lines = source.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if "process.env" in line:
            findings.append(Finding(
                severity="INFO",
                rule="process_env_access",
                description="Accessing process.env to read environment variables natively.",
                line_number=lineno
            ))
            
        # Extract string literals
        strings = re.finditer(r'"([^"]*)"|\'([^\']*)\'|`([^`]*)`', line)
        for match in strings:
            word = next((g for g in match.groups() if g is not None), "")
            if not word:
                continue
                
            is_sensitive, pattern = matcher.is_sensitive(word)
            if is_sensitive:
                findings.append(Finding(
                    severity="BLOCK",
                    rule=pattern,
                    description=f"JS string literal targeting sensitive pattern '{pattern}'",
                    line_number=lineno
                ))
                
    return findings
