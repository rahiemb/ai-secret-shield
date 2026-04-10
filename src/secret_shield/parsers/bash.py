import re
from typing import List
from ..models import Finding
from ..matcher import SensitiveMatcher

def analyze_bash(source: str, matcher: SensitiveMatcher) -> List[Finding]:
    findings = []
    
    lines = source.splitlines()
    for lineno, line in enumerate(lines, start=1):
        # Extremely basic heuristic: extract words and quoted strings
        tokens = re.finditer(r'"([^"]*)"|\'([^\']*)\'|([^\s]+)', line)
        
        for match in tokens:
            # Get the first non-None group (matches quotes or plain words)
            word = next((g for g in match.groups() if g is not None), "")
            if not word:
                continue
                
            is_sensitive, pattern = matcher.is_sensitive(word)
            if is_sensitive:
                findings.append(Finding(
                    severity="BLOCK",
                    rule=pattern,
                    description=f"Bash command targeting sensitive pattern '{pattern}'",
                    line_number=lineno
                ))
    return findings
