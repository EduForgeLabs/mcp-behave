import json
import shlex
import stat
from pathlib import Path

import pytest

from mcp_behave import setup
from mcp_behave.install import is_server_wrapped, unwrap_server_definition, extract_wrapper_options


@pytest.fixture
def config(tmp_path):
    path = tmp_path / 'client.json'
    data = {"mcpServers": {
        "local": {"command": "python", "args": ["-m", "fixture"], "env": {"TOKEN": "synthetic-secret"}, "cwd": "/tmp"},
        "remote": {"type": "http", "url": "https://example.invalid/mcp"},
        "disabled": {"command": "node", "disabled": True},
        "existing": {"command": "/bin/uvx", "args": ["mcp-behave@0.6.0", "wrap", "--enforce", "--", "node", "server.js"]},
        "other": {"command": "node", "args": ["other.js"]},
    }, "settings": {"arbitrary": True}}
    path.write_text(json.dumps(data, indent=4) + '\n')
    return path


@pytest.fixture
def launcher():
    return setup.Launcher('/bin/uvx', ('mcp-behave@0.6.0',))


def plan(config, launcher, *, selected=None, assistant=True):
    return setup.make_plan(config, config.read_bytes(), ['local'] if selected is None else selected,
                           assistant, launcher, config.parent / 'state')


def test_plan_preserves_config_and_shared_state(config, launcher):
    before = json.loads(config.read_bytes())
    p = plan(config, launcher)
    after = json.loads(p.after)
    for name in ('remote', 'disabled', 'existing', 'other'):
        assert after['mcpServers'][name] == before['mcpServers'][name]
    assert after['settings'] == before['settings']
    wrapped = after['mcpServers']['local']
    assert wrapped['env'] == before['mcpServers']['local']['env']
    assert wrapped['cwd'] == '/tmp'
    assert wrapped['command'] == '/bin/uvx'
    assert wrapped['args'] == ['mcp-behave@0.6.0', 'wrap', '--server', 'local', '--state-dir', str(p.state_dir), '--', 'python', '-m', 'fixture']
    assistant = after['mcpServers'][setup.ASSISTANT]
    assert assistant['args'] == ['mcp-behave@0.6.0', 'serve', '--state-dir', str(p.state_dir)]
    assert assistant['env']['MCP_BEHAVE_ALLOW_ALL_EXEC'] == '0'
    assert assistant['env']['MCP_BEHAVE_ALLOWED_COMMANDS'] == ''
    assert '--include-runtime-details' not in assistant['args']
    assert config.read_bytes() == p.before
    assert is_server_wrapped(wrapped)
    assert unwrap_server_definition(wrapped) == before['mcpServers']['local']


@pytest.mark.parametrize('name', ['remote', 'disabled', 'missing'])
def test_reject_ineligible(config, launcher, name):
    with pytest.raises(setup.SetupError):
        plan(config, launcher, selected=[name])


def test_existing_wrapper_not_changed(config, launcher):
    p = plan(config, launcher, selected=['existing'], assistant=False)
    assert not p.changed
    assert setup.apply_plan(p) is None


def test_fresh_backup_and_byte_exact_rollback(config, launcher):
    old_backup = config.with_suffix('.json.bak')
    old_backup.write_text('older backup')
    p = plan(config, launcher)
    backup = setup.apply_plan(p)
    assert backup.read_bytes() == p.before
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    assert old_backup.read_text() == 'older backup'
    assert config.read_bytes() == p.after
    setup.rollback(config, backup, dry_run=True)
    assert config.read_bytes() == p.after
    setup.rollback(config, backup)
    assert config.read_bytes() == p.before
    assert backup.exists()


def test_repeat_no_changes(config, launcher):
    setup.apply_plan(plan(config, launcher))
    again = plan(config, launcher)
    assert not again.changed
    assert setup.apply_plan(again) is None
    assert len(list(config.parent.glob('*.mcp-behave-setup-*.bak'))) == 1


def test_rollback_refuses_new_edits(config, launcher):
    backup = setup.apply_plan(plan(config, launcher))
    config.write_bytes(config.read_bytes() + b'\n')
    edited = config.read_bytes()
    with pytest.raises(setup.SetupError, match='no longer matches'):
        setup.rollback(config, backup)
    assert config.read_bytes() == edited


@pytest.mark.parametrize('launcher', [
    setup.Launcher('/bin/uvx', ('mcp-behave@0.7.0',)),
    setup.Launcher('/venv/bin/python', ('-m', 'mcp_behave.cli')),
])
def test_rollback_uses_the_selected_launcher(config, launcher, monkeypatch, capsys):
    monkeypatch.setattr(setup, 'choose_launcher', lambda: launcher)
    assert setup.main(['--config', str(config), '--server', 'local', '--no-assistant', '--yes']) == 0
    out = capsys.readouterr().out
    assert '  mcp-behave setup --config' not in out
    line = next(line.strip() for line in out.splitlines() if line.strip().startswith(launcher.command))
    argv = shlex.split(line)
    assert argv[:len(launcher.prefix) + 2] == [launcher.command, *launcher.prefix, 'setup']
    assert argv[argv.index('--config') + 1] == str(config)
    assert Path(argv[argv.index('--rollback') + 1]).exists()


def test_rollback_quotes_paths_with_spaces_and_quotes(tmp_path, monkeypatch, capsys):
    folder = tmp_path / "a b'c"
    folder.mkdir()
    config = folder / 'client "1".json'
    config.write_text(json.dumps({"mcpServers": {"local": {"command": "python", "args": ["-m", "fixture"]}}}) + '\n')
    launcher = setup.Launcher('/bin/uvx', ('mcp-behave@0.7.0',))
    monkeypatch.setattr(setup, 'choose_launcher', lambda: launcher)

    assert setup.main(['--config', str(config), '--server', 'local', '--no-assistant', '--yes']) == 0
    out = capsys.readouterr().out
    line = next(line.strip() for line in out.splitlines() if line.strip().startswith('/bin/uvx'))
    argv = shlex.split(line)
    assert argv[argv.index('--config') + 1] == str(config)
    assert Path(argv[argv.index('--rollback') + 1]).exists()


def test_preview_staleness(config, launcher):
    p = plan(config, launcher)
    config.write_bytes(p.before + b'\n')
    with pytest.raises(setup.SetupError, match='changed'):
        setup.apply_plan(p)
    assert not list(config.parent.glob('*.bak'))


def test_backup_failure_prevents_write(config, launcher, monkeypatch):
    p = plan(config, launcher)
    def fail(*a, **kw):
        raise OSError('disk error')
    monkeypatch.setattr(setup, '_write_temp', fail)
    with pytest.raises(OSError):
        setup.apply_plan(p)
    assert config.read_bytes() == p.before


def test_replace_failure_preserves_backup(config, launcher, monkeypatch):
    p = plan(config, launcher)
    def fail(*a, **kw):
        raise OSError('disk error')
    monkeypatch.setattr(setup.os, 'replace', fail)
    with pytest.raises(OSError):
        setup.apply_plan(p)
    assert config.read_bytes() == p.before
    backups = list(config.parent.glob('*.bak'))
    assert len(backups) == 1 and backups[0].read_bytes() == p.before


@pytest.mark.parametrize('raw', [b'{"mcpServers":{},"mcpServers":{}}', b'{"mcpServers":{},"servers":{}}', b'{"mcpServers":[],"secret":"x"}', b'{"mcpServers":{},"x":NaN}', b'{"mcpServers":{},"x":1e999}', b'// comment\n{"mcpServers":{}}'])
def test_strict_json(raw):
    with pytest.raises(setup.SetupError):
        setup._parse(raw)


def test_symlink_refused(config):
    link = config.parent / 'link.json'
    link.symlink_to(config)
    with pytest.raises(OSError):
        setup._read(link)


def test_assistant_collision(config, launcher):
    data = json.loads(config.read_bytes())
    data['mcpServers'][setup.ASSISTANT] = {'command': 'existing'}
    config.write_text(json.dumps(data))
    with pytest.raises(setup.SetupError, match='already exists'):
        plan(config, launcher)


def test_dry_run_and_noninteractive(config, launcher, monkeypatch, capsys):
    monkeypatch.setattr(setup, 'choose_launcher', lambda: launcher)
    monkeypatch.setattr(setup.sys.stdin, 'isatty', lambda: False)
    before = config.read_bytes()
    args = ['--config', str(config), '--server', 'local', '--assistant']
    assert setup.main(args + ['--dry-run']) == 0
    out = capsys.readouterr().out
    assert 'synthetic-secret' not in out
    assert 'NOT verified' in out
    assert config.read_bytes() == before
    assert not list(config.parent.glob('*.bak'))
    assert setup.main(args) == 2
    assert config.read_bytes() == before
    assert setup.main(['--config', str(config), '--yes']) == 2
    assert setup.main(args + ['--yes']) == 0
    assert config.read_bytes() != before


def test_interactive_cancel(config, launcher, monkeypatch):
    monkeypatch.setattr(setup, 'choose_launcher', lambda: launcher)
    monkeypatch.setattr(setup.sys.stdin, 'isatty', lambda: True)
    answers = iter(['1', 'y', 'n'])
    monkeypatch.setattr('builtins.input', lambda _: next(answers))
    before = config.read_bytes()
    assert setup.main(['--config', str(config)]) == 0
    assert config.read_bytes() == before
    assert not list(config.parent.glob('*.bak'))


@pytest.mark.parametrize('prefix,cmd', [(['mcp-behave@0.6.0'], '/bin/uvx'), (['-m', 'mcp_behave.cli'], '/venv/bin/python'), ([], '/bin/mcp-behave')])
def test_wrapper_detection_and_options(prefix, cmd):
    entry = {'command': cmd, 'args': prefix + ['wrap', '--server', 'foo', '--sandbox', 'seatbelt', '--', 'python', '--enforce']}
    assert is_server_wrapped(entry)
    assert not extract_wrapper_options(entry)['enforce']
    assert extract_wrapper_options(entry)['sandbox'] == 'seatbelt'
    assert unwrap_server_definition(entry)['args'] == ['--enforce']


def test_uvx_legacy_no_delimiter():
    entry = {'command': 'uvx', 'args': ['mcp-behave@0.6.0', 'wrap', '--server', 'x', 'python', '-m', 'x']}
    assert unwrap_server_definition(entry) == {'command': 'python', 'args': ['-m', 'x']}


def test_malformed_args_do_not_crash():
    assert not is_server_wrapped({'command': 'uvx', 'args': [None, 'wrap', 'x']})
