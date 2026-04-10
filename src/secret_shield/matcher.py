import fnmatch
from pathlib import Path
from typing import Optional, Tuple

class SensitiveMatcher:
    DEFAULT_DENY_PATTERNS = [
        ".env",
        ".env.*",
        "id_rsa",
        "id_ed25519",
        "*.pem",
        "*.pub",
        "~/.aws/credentials",
        "~/.aws/config",
        "~/.gcp/*",
        "~/.azure/*",
        "*-service-account.json",
        "~/.config/*",
        "~/.npmrc",
        ".netrc",
        "~/.kube/config",
        ".git/config",
        "*.sqlite",
        "*.db",
        "settings_local.py"
    ]

    def __init__(self, patterns: Optional[list[str]] = None):
        if patterns is None:
            patterns = self.DEFAULT_DENY_PATTERNS
        
        # Expand user directories ('~') for reliable matching
        self.patterns = [str(Path(p).expanduser()) if p.startswith('~') else p for p in patterns]

    def is_sensitive(self, path: str | Path) -> Tuple[bool, Optional[str]]:
        """
        Check if a given path matches any sensitive patterns.
        Returns a tuple of (is_sensitive, matched_pattern).
        """
        path_str = str(path)
        # Note: In a real system, we'd also resolve() to catch symlink bypasses,
        # but expanding user is the minimum required for basic matching.
        try:
            expanded_path = str(Path(path_str).expanduser())
        except Exception:
            expanded_path = path_str
            
        filename = Path(path_str).name
        
        for pattern in self.patterns:
            # Check the full path
            if fnmatch.fnmatch(expanded_path, pattern):
                return True, pattern
            
            # If pattern is a pure filename pattern (no slashes), check just the filename
            if '/' not in pattern and '\\' not in pattern:
                if fnmatch.fnmatch(filename, pattern):
                    return True, pattern
                    
            # Check if it matches as a suffix (e.g. pattern = '.git/config' and path = '/foo/.git/config')
            if fnmatch.fnmatch(expanded_path, f"*/{pattern}") or fnmatch.fnmatch(expanded_path, f"*\\{pattern}"):
                return True, pattern

        return False, None
