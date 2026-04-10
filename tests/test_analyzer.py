import pytest
from pathlib import Path
from secret_shield.analyzer import Analyzer
from secret_shield.exceptions import BlockedAccessError

def test_analyze_python():
    analyzer = Analyzer()
    
    # Test safe code
    safe_code = "print('Hello World')\nwith open('config.json') as f:\n    pass"
    result = analyzer.analyze_code(safe_code, lang="python")
    assert result.is_safe
    assert len(result.findings) == 0
    
    # Test BLOCK (open .env)
    block_code = "x = open('.env', 'r')\nsubprocess.run(['cat', 'id_rsa'])\nsubprocess.run('cat ~/.aws/credentials', shell=True)"
    result = analyzer.analyze_code(block_code, lang="python")
    assert not result.is_safe
    assert len(result.findings) == 3
    
    # Test INFO (os.environ)
    info_code = "import os\nkey = os.environ.get('AWS_KEY')"
    result = analyzer.analyze_code(info_code, lang="python")
    assert result.is_safe  # INFO doesn't block
    assert len(result.findings) == 1
    assert result.findings[0].severity == "INFO"

def test_analyze_bash():
    analyzer = Analyzer()
    
    bash_code = "cat ~/.aws/credentials\necho 'hello'"
    result = analyzer.analyze_code(bash_code, lang="bash")
    assert not result.is_safe
    assert len(result.findings) == 1
    assert result.findings[0].rule == str(Path("~/.aws/credentials").expanduser())

def test_analyze_javascript():
    analyzer = Analyzer()
    
    js_code = "const secrets = fs.readFileSync('.env');\nconsole.log(process.env.API_KEY);\n// another read: fs.promises.readFile(\"id_rsa\")"
    result = analyzer.analyze_code(js_code, lang="javascript")
    
    assert not result.is_safe
    assert len(result.findings) == 3
    
    # Check severity counts
    infos = [f for f in result.findings if f.severity == "INFO"]
    blocks = [f for f in result.findings if f.severity == "BLOCK"]
    
    assert len(infos) == 1
    assert len(blocks) == 2

def test_verify_or_block():
    analyzer = Analyzer()
    
    # Should not raise exception
    analyzer.verify_or_block("print('safe')", lang="python")
    
    # Should raise exception
    with pytest.raises(BlockedAccessError) as exc:
        analyzer.verify_or_block("open('.env')", lang="python")
    assert exc.value.severity == "BLOCK"
    assert exc.value.rule_fired == ".env"
