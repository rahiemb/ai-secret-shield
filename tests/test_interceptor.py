import pytest
import os
import subprocess
from pathlib import Path
from secret_shield.exceptions import BlockedAccessError
from secret_shield.interceptor import Interceptor

@pytest.fixture(autouse=True)
def activate_interceptor():
    interceptor = Interceptor()
    interceptor.activate()
    yield

def test_interceptor_open():
    with pytest.raises(BlockedAccessError) as exc_info:
        with open(".env", "r"):
            pass
            
    assert exc_info.value.rule_fired == ".env"
    
def test_interceptor_open_absolute():
    with pytest.raises(BlockedAccessError):
        with open(os.path.abspath(".env"), "r"):
            pass

def test_interceptor_subprocess():
    with pytest.raises(BlockedAccessError) as exc_info:
        subprocess.run(["cat", ".env"])
        
    assert exc_info.value.rule_fired == ".env"
    
def test_interceptor_subprocess_shell():
    with pytest.raises(BlockedAccessError):
        subprocess.run("cat .env", shell=True)

def test_safe_access_allowed():
    safe_file = "safe_test_file.txt"
    with open(safe_file, "w") as f:
        f.write("safe")
        
    # Should NOT raise an exception
    with open(safe_file, "r") as f:
        assert f.read() == "safe"
        
    os.remove(safe_file)

def test_pathlib_is_intercepted():
    # Attempt to use pathlib instead of basic open
    with pytest.raises(BlockedAccessError):
        Path(".env").read_text()
