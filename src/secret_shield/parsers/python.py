import ast
from typing import List
from ..models import Finding
from ..matcher import SensitiveMatcher

class SecretShieldVisitor(ast.NodeVisitor):
    def __init__(self, matcher: SensitiveMatcher):
        self.matcher = matcher
        self.findings: List[Finding] = []
        
    def _check_string_for_secret(self, s: str, lineno: int, context_desc: str):
        is_sensitive, pattern = self.matcher.is_sensitive(s)
        if is_sensitive:
            self.findings.append(Finding(
                severity="BLOCK",
                rule=pattern,
                description=f"{context_desc} targeting sensitive pattern '{pattern}'",
                line_number=lineno
            ))

    def visit_Call(self, node: ast.Call):
        # Detect open("...")
        if isinstance(node.func, ast.Name) and node.func.id == "open":
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                self._check_string_for_secret(node.args[0].value, node.lineno, "direct open() call")
                
        # Detect subprocess.run(["cat", ".env"])
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("run", "Popen", "call", "check_output"):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                if node.args:
                    arg = node.args[0]
                    # If it's a list like ["cat", ".env"]
                    if isinstance(arg, ast.List):
                        for elt in arg.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                self._check_string_for_secret(elt.value, elt.lineno, "subprocess arg")
                    # If it's a single string like "cat .env"
                    elif isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        for word in arg.value.split():
                            clean_word = word.strip('"\'')
                            self._check_string_for_secret(clean_word, arg.lineno, "subprocess shell string")
                            
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        # Detect os.environ
        if node.attr == "environ" and isinstance(node.value, ast.Name) and node.value.id == "os":
            self.findings.append(Finding(
                severity="INFO",
                rule="os_environ_access",
                description="Accessing os.environ to read environment variables natively.",
                line_number=node.lineno
            ))
            
        self.generic_visit(node)

def analyze_python(source: str, matcher: SensitiveMatcher) -> List[Finding]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
        
    visitor = SecretShieldVisitor(matcher)
    visitor.visit(tree)
    return visitor.findings
