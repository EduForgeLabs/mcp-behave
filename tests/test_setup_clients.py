"""Client adapter fixtures: never read or write a real user's configuration."""
import json
from pathlib import Path

import pytest
import tomlkit

from mcp_behave import setup
from mcp_behave.setup_config import discover_targets


TOML = b'''# Important user comment
model = "gpt-example"
[projects."/tmp/project"]
trust_level = "trusted"
[mcp_servers.filesystem]
command = "node" # preserve command comment
args = ["server.js", "/tmp/data"] # preserve arguments comment
cwd = "/tmp/project"
env_vars = ["API_TOKEN"]
startup_timeout_sec = 30
tool_timeout_sec = 60
enabled_tools = ["read_file"]
[mcp_servers.filesystem.env]
TOKEN = "synthetic-secret"
[mcp_servers.remote]
url = "https://example.invalid/mcp"
[mcp_servers.disabled]
command = "python"
enabled = false
[mcp_servers.existing]
command = "/bin/uvx"
args = ["mcp-behave@0.6.0", "wrap", "--enforce", "--", "node", "server.js"]
'''


@pytest.fixture
def launcher():
    return setup.Launcher('/bin/uvx', ('mcp-behave@0.6.0',))


def make(path, launcher, selected=('filesystem',), assistant=True):
    return setup.make_plan(path, path.read_bytes(), list(selected), assistant, launcher, path.parent / 'state')


def test_codex_preserves_toml_values_comments_and_rollback(tmp_path, launcher):
    path = tmp_path / 'config.toml'
    path.write_bytes(TOML)
    p = make(path, launcher)
    before = tomlkit.parse(TOML.decode()).unwrap()
    after = tomlkit.parse(p.after.decode()).unwrap()
    wrapped = after['mcp_servers']['filesystem']
    assert wrapped['command'] == launcher.command
    assert wrapped['args'] == launcher.args('wrap', '--server', 'filesystem', '--state-dir', str(p.state_dir), '--', 'node', 'server.js', '/tmp/data')
    for key in before['mcp_servers']['filesystem']:
        if key not in ('args', 'command'):
            assert wrapped[key] == before['mcp_servers']['filesystem'][key]
    for name in ('remote', 'disabled', 'existing'):
        assert after['mcp_servers'][name] == before['mcp_servers'][name]
    assert after['projects'] == before['projects']
    assert after['model'] == before['model']
    for comment in (b'# Important user comment', b'# preserve command comment', b'# preserve arguments comment'):
        assert comment in p.after
    assistant = after['mcp_servers'][setup.ASSISTANT]
    assert assistant['args'] == launcher.args('serve', '--state-dir', str(p.state_dir))
    assert assistant['env']['MCP_BEHAVE_ALLOWED_COMMANDS'] == ''
    backup = setup.apply_plan(p)
    assert backup.read_bytes() == TOML
    assert not make(path, launcher).changed
    setup.rollback(path, backup)
    assert path.read_bytes() == TOML


@pytest.mark.parametrize('server', ['remote', 'disabled'])
def test_codex_ineligible(tmp_path, launcher, server):
    path = tmp_path / 'config.toml'
    path.write_bytes(TOML)
    with pytest.raises(setup.SetupError):
        make(path, launcher, [server])
    assert path.read_bytes() == TOML


def test_codex_no_mcp_table_assistant_only(tmp_path, launcher):
    path = tmp_path / 'config.toml'
    path.write_text('# keep this\nmodel = "gpt-example"\n')
    p = make(path, launcher, [])
    assert p.assistant_added
    assert b'# keep this' in p.after
    assert setup.ASSISTANT in tomlkit.parse(p.after.decode())['mcp_servers']
    backup = setup.apply_plan(p)
    setup.rollback(path, backup)
    assert path.read_text() == '# keep this\nmodel = "gpt-example"\n'


@pytest.mark.parametrize('raw', [b'[mcp_servers\n', b'mcp_servers = []', b'[mcp_servers.x]\ncommand="a"\ncommand="b"\n', b'\xff'])
def test_invalid_toml_refused(tmp_path, raw):
    with pytest.raises(setup.SetupError):
        setup._parse(raw, tmp_path / 'config.toml')


def test_codex_inline_table(tmp_path, launcher):
    path = tmp_path / 'config.toml'
    path.write_text('mcp_servers = { filesystem = { command = "node", args = ["server.js"] } }\n')
    p = make(path, launcher)
    data = tomlkit.parse(p.after.decode()).unwrap()
    assert data['mcp_servers']['filesystem']['command'] == launcher.command
    assert setup.ASSISTANT in data['mcp_servers']


@pytest.mark.parametrize('key', ['mcpServers', 'servers', 'context_servers'])
def test_json_adapter_layouts(tmp_path, launcher, key):
    path = tmp_path / 'mcp.json'
    original = {key: {'filesystem': {'command': 'node', 'args': ['server.js'], 'env': {'TOKEN': 'synthetic'}, 'autoApprove': ['read']}, 'remote': {'serverUrl': 'https://example.invalid/mcp'}, 'disabled': {'command': 'node', 'enabled': False}}, 'other': {'keep': True}}
    path.write_text(json.dumps(original))
    p = make(path, launcher)
    data = json.loads(p.after)
    assert data['other'] == original['other']
    assert data[key]['remote'] == original[key]['remote']
    assert data[key]['disabled'] == original[key]['disabled']
    assert data[key]['filesystem']['autoApprove'] == ['read']
    assert data[key]['filesystem']['env'] == {'TOKEN': 'synthetic'}
    assert data[key][setup.ASSISTANT].get('type') == ('stdio' if key == 'servers' else None)


@pytest.mark.parametrize('field', ['url','serverUrl','httpUrl','server_url','http_url','headers','http_headers','env_http_headers','bearer_token_env_var'])
def test_mixed_remote_entry_not_wrapped(field):
    assert setup.skip_reason('remote', {'command': 'python', field: 'not-local'}) == 'not a local stdio server'


def test_discovery(tmp_path, monkeypatch):
    home, project = tmp_path / 'home', tmp_path / 'project'
    monkeypatch.setattr(Path, 'home', lambda: home)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('CODEX_HOME', str(home / 'custom-codex'))
    monkeypatch.setenv('GEMINI_HOME', str(home / 'custom-gemini'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(home / 'xdg'))
    monkeypatch.setenv('COPILOT_HOME', str(home / 'copilot'))
    monkeypatch.setattr(setup.platform, 'system', lambda: 'Darwin')
    by_id = {}
    for t in discover_targets(home=home, workspace=project):
        by_id.setdefault(t.client_id, set()).add(t.path)
    assert home / 'custom-codex/config.toml' in by_id['codex']
    assert project / '.codex/config.toml' in by_id['codex']
    assert home / 'custom-gemini/config/mcp_config.json' in by_id['antigravity']
    assert project / '.agents/mcp_config.json' in by_id['antigravity']
    assert home / '.gemini/settings.json' in by_id['gemini']
    assert project / '.vscode/mcp.json' in by_id['vscode']
    assert home / 'copilot/mcp-config.json' in by_id['vscode']
    assert home / 'xdg/zed/settings.json' in by_id['zed']
    assert set(by_id) == set(setup.CLIENTS) - {'agy'}
    assert {t.client_id for t in discover_targets('agy', home=home, workspace=project)} == {'antigravity'}


def test_main_codex_dry_run_and_apply(tmp_path, launcher, monkeypatch, capsys):
    monkeypatch.setenv('CODEX_HOME', str(tmp_path))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(setup, 'choose_launcher', lambda: launcher)
    monkeypatch.setattr(setup.sys.stdin, 'isatty', lambda: False)
    path = tmp_path / 'config.toml'
    path.write_bytes(TOML)
    args = ['--client','codex','--server','filesystem','--assistant']
    assert setup.main(args + ['--dry-run']) == 0
    assert path.read_bytes() == TOML
    assert 'synthetic-secret' not in capsys.readouterr().out
    assert setup.main(args + ['--yes']) == 0
    assert path.read_bytes() != TOML


def test_main_agy_discovery(tmp_path, launcher, monkeypatch):
    monkeypatch.setenv('GEMINI_HOME', str(tmp_path))
    monkeypatch.setattr(Path, 'home', lambda: tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(setup, 'choose_launcher', lambda: launcher)
    monkeypatch.setattr(setup.sys.stdin, 'isatty', lambda: False)
    path = tmp_path / 'config/mcp_config.json'
    path.parent.mkdir()
    raw = b'{"mcpServers":{"filesystem":{"command":"node"}}}'
    path.write_bytes(raw)
    assert setup.main(['--client','agy','--server','filesystem','--assistant','--dry-run']) == 0
    assert path.read_bytes() == raw
