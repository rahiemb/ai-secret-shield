import sys
from typing import Any, Tuple
from .exceptions import BlockedAccessError
from .matcher import SensitiveMatcher
from .audit import BlockedEvent, get_audit_log

class Interceptor:
    def __init__(self, matcher: SensitiveMatcher = None):
        self.matcher = matcher or SensitiveMatcher()
        self._active = False

    def activate(self):
        if self._active:
            return
            
        sys.addaudithook(self._audit_hook)
        self._active = True

    def _audit_hook(self, event: str, args: Tuple[Any, ...]):
        # Intercept file operations like open()
        if event == "open":
            path = args[0]
            mode = args[1] if len(args) > 1 else 'r'
            
            if isinstance(path, (str, bytes)):
                path_str = path.decode('utf-8') if isinstance(path, bytes) else path
                is_sensitive, pattern = self.matcher.is_sensitive(path_str)
                if is_sensitive:
                    err = BlockedAccessError(
                        rule_fired=pattern,
                        severity="BLOCK",
                        context={"path": path_str, "operation": "open", "mode": mode},
                        suggestion="Rely on mocked environment variables. Direct access to local secrets is prohibited."
                    )
                    _emit_audit(err)
                    raise err
                    
        # Intercept subprocess executions
        elif event == "subprocess.Popen":
            executable = args[0]
            cmd_args = args[1] if len(args) > 1 else []
            
            # Simple heuristic: scan command line arguments for sensitive patterns
            # e.g., ['cat', '.env']
            if isinstance(cmd_args, (list, tuple)):
                for arg in cmd_args:
                    if isinstance(arg, (str, bytes)):
                        arg_str = arg.decode('utf-8') if isinstance(arg, bytes) else arg
                        
                        # Command lines like "cmd.exe /c 'cat .env'" might contain spaces in a single arg
                        words_to_check = [arg_str] + arg_str.split()
                        
                        for word in words_to_check:
                            is_sensitive, pattern = self.matcher.is_sensitive(word)
                            if is_sensitive:
                                err = BlockedAccessError(
                                    rule_fired=pattern,
                                    severity="BLOCK",
                                    context={"path": word, "operation": "subprocess.Popen", "executable": executable},
                                    suggestion="Subprocesses cannot target sensitive configuration files."
                                )
                                _emit_audit(err)
                                raise err
            elif isinstance(cmd_args, (str, bytes)):
                # If args is a single string (shell=True on some OSes)
                cmd_str = cmd_args.decode('utf-8') if isinstance(cmd_args, bytes) else cmd_args
                for word in cmd_str.split():
                    clean_word = word.strip('"\'')
                    is_sensitive, pattern = self.matcher.is_sensitive(clean_word)
                    if is_sensitive:
                        err = BlockedAccessError(
                            rule_fired=pattern,
                            severity="BLOCK",
                            context={"path": clean_word, "operation": "subprocess.Popen (shell)", "command": cmd_str},
                            suggestion="Shell commands cannot target sensitive configuration files."
                        )
                        _emit_audit(err)
                        raise err

def activate_interceptor():
    """Helper to quickly activate default interception."""
    Interceptor().activate()


def _emit_audit(err: BlockedAccessError) -> None:
    """Fire-and-forget: write one audit record without raising."""
    try:
        event = BlockedEvent.now(
            severity=err.severity,
            operation=err.context.get("operation", "unknown"),
            path=err.context.get("path", "unknown"),
            rule_fired=err.rule_fired,
            suggestion=err.suggestion,
        )
        get_audit_log().record(event)
    except Exception:
        pass  # never let audit failure propagate into user code
