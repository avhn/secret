#!/usr/bin/env python3
"""Offline setup examples, Go-source argv and quoting checks. Run with python3 -I.

Requires Python 3.11+ (tomllib), not Go, client binaries or a dependency cache.
No client, installer, provider, network, real HOME or store is used. Windows
configuration escaping is checked as data, not claimed as native host evidence.
"""

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.9.0"
DOCUMENT = ROOT / "docs/setup.md"
UNIX_COMMAND = "/ABSOLUTE/INSTALL DIR/secret"
UNIX_STORE = "file:/ABSOLUTE/STORE DIR/STORE.secret"
WINDOWS_COMMAND = "C:\\ABSOLUTE\\INSTALL DIR\\secret.exe"
WINDOWS_STORE = "file:C:\\ABSOLUTE\\STORE DIR\\STORE.secret"
AUTHENTICATION_ERROR = "secret: GitHub CLI is not authenticated; run gh auth login or set GH_TOKEN, then retry"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def blocks(document):
    return re.findall(r"^```(\w+)\n(.*?)^```$", document, re.MULTILINE | re.DOTALL)


def example_classes(document):
    heading = "## Configured value-consuming launchers\n"
    before, launcher = document.split(heading)
    launcher, after = launcher.split("## Update, rollback and remove", 1)
    return before + "## Update, rollback and remove" + after, launcher


def registration(language, body):
    if language == "json":
        value = json.loads(body, object_pairs_hook=unique_object)
        for root in ("mcpServers", "servers", "mcp"):
            if root in value:
                return root, value[root]["secret"]
        raise ValueError("unknown client configuration")
    value = tomllib.loads(body)
    return "mcp_servers", value["mcp_servers"]["secret"]


def merge_json_registration(existing, body):
    # Exercise the documented server-only merge through parsing and serialization,
    # rather than assigning an already extracted entry in each assertion.
    merged = json.loads(json.dumps(existing), object_pairs_hook=unique_object)
    update = json.loads(body, object_pairs_hook=unique_object)
    if len(update) != 1 or next(iter(update)) not in ("mcpServers", "servers", "mcp"):
        raise ValueError("unknown client configuration")
    for root, servers in update.items():
        merged.setdefault(root, {}).update(servers)
    return json.loads(json.dumps(merged), object_pairs_hook=unique_object)


def server_argv(entry):
    command = entry["command"]
    if isinstance(command, list):
        return command
    return [command, *entry["args"]]


def powershell_words(line):
    # The documented subset has unquoted words and single-quoted literal paths.
    # Single quotes escape by doubling; no expansion or shell execution is used.
    token = re.compile(r"'(?:[^']|'')*'|[^\s']+")
    result, end = [], 0
    for match in token.finditer(line):
        if line[end:match.start()].strip():
            raise ValueError("unsupported PowerShell quoting")
        word = match[0]
        result.append(word[1:-1].replace("''", "'") if word.startswith("'") else word)
        end = match.end()
    if line[end:].strip():
        raise ValueError("unterminated PowerShell quoting")
    return result


def client_argv(language, body):
    words = shlex.split(body) if language == "sh" else powershell_words(body.strip())
    if words[:3] not in (["claude", "mcp", "add"], ["codex", "mcp", "add"]):
        raise ValueError("unknown registration command")
    separator = words.index("--")
    expected = (["claude", "mcp", "add", "--transport", "stdio", "--scope", "user", "secret"]
                if words[0] == "claude" else ["codex", "mcp", "add", "secret"])
    if words[:separator] != expected:
        raise ValueError("unexpected client arguments or scope")
    return words[separator + 1:]


class SetupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = DOCUMENT.read_text(encoding="utf-8")
        cls.names_only_document, _ = example_classes(cls.document)
        cls.examples = blocks(cls.names_only_document)
        cls.temporary = tempfile.TemporaryDirectory(prefix="secret-setup-test-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.base = Path(cls.temporary.name)
        home, scratch = cls.base / "home", cls.base / "tmp"
        home.mkdir(mode=0o700)
        scratch.mkdir(mode=0o700)
        cls.env = os.environ.copy()
        cls.env.update(HOME=str(home), USERPROFILE=str(home), TMPDIR=str(scratch),
                       TMP=str(scratch), TEMP=str(scratch),
                       SECRETS_DIR=str(home / ".secrets"),
                       SECRETS_ENV=str(home / ".secrets.env"))

    def assert_argv(self, argv):
        self.assertIn(argv[0], (UNIX_COMMAND, WINDOWS_COMMAND))
        expected = UNIX_STORE if argv[0] == UNIX_COMMAND else WINDOWS_STORE
        self.assertEqual(argv[1:], ["mcp", "--store", expected])

    def test_mcp_argv_contract_matches_go_source(self):
        # The command table drives dispatch, help and the option parsers.
        table = (ROOT / "internal/cli/usage.go").read_text().split("var commandPages = ", 1)[1].split("\n}\n", 1)[0]
        pages = re.split(r'\n\t\tname: "', table)[1:]
        subcommands = {page.split('"', 1)[0] for page in pages}
        self.assertIn("version", subcommands)
        self.assertIn("mcp", subcommands)
        features = (ROOT / "internal/cli/features.go").read_text()
        mcp = features.split("func (c command) mcp(args []string) int {", 1)[1].split("\n}", 1)[0]
        self.assertIn('featureOptions("mcp", args)', mcp)
        page = next(page for page in pages if page.startswith('mcp"'))
        options = re.findall(r'\{"(--[a-z-]+)[^"]*", "(\*?)"', page)
        self.assertEqual(options, [("--store", "*")])
        flags = {name for name, _ in options}
        self.assertIn('if len(options["--store"]) == 0', mcp)
        self.assertIn("if len(rest) != 0", mcp)
        for language, body in self.examples:
            if language in ("json", "toml"):
                argv = server_argv(registration(language, body)[1])
            elif "mcp add" in body:
                argv = client_argv(language, body)
            else:
                continue
            self.assertIn(argv[1], subcommands)
            self.assertEqual(argv[1], "mcp")
            self.assertIn(argv[2], flags)
            self.assert_argv(argv)

    def assert_prompt(self, text):
        """The prompt that people paste must keep every limit on the agent."""
        for limit in ("Ask me which store references to use.",
                      "Do not search for stores or read them",
                      "do not handle values",
                      "do not run commands that ask for confirmation",
                      "do not work around a guard."):
            self.assertIn(limit, text)

    def test_all_json_toml_and_cli_examples_have_exact_real_argv(self):
        configs, commands = 0, 0
        for language, body in self.examples:
            with self.subTest(language=language, example=configs + commands):
                if language in ("json", "toml"):
                    _, entry = registration(language, body)
                    self.assert_argv(server_argv(entry))
                    self.assertNotIn("env", entry)
                    self.assertNotIn("environment", entry)
                    configs += 1
                elif language == "text":
                    self.assertIn("Follow https://github.com/avhn/secret/blob/v" + VERSION + "/docs/setup.md", body)
                    self.assert_prompt(body)
                elif "mcp add" in body:
                    self.assert_argv(client_argv(language, body))
                    commands += 1
                else:
                    self.assertIn(language, ("sh", "powershell"))
                    self.assertIn("https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.", body)
                    expected = ('curl -fsSL https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.sh | sh'
                                if language == 'sh' else
                                'irm https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.ps1 | iex')
                    self.assertEqual(body.strip(), expected)
        self.assertEqual((configs, commands), (7, 3))

    def test_quoting_and_merge_preserve_exact_arguments(self):
        variants = [
            ('/synthetic install/with "double" and \'single\'/secret',
             'file:/synthetic stores/with "double" and \'single\'.secret'),
            ('C:\\synthetic install\\with "double" and \'single\'\\secret.exe',
             'file:C:\\synthetic stores\\with "double" and \'single\'.secret'),
        ]
        for language, body in self.examples:
            if language not in ("json", "toml"):
                continue
            root, entry = registration(language, body)
            for command, reference in variants:
                replaced = body.replace(json.dumps(UNIX_COMMAND)[1:-1], json.dumps(command)[1:-1])
                replaced = replaced.replace(json.dumps(UNIX_STORE)[1:-1], json.dumps(reference)[1:-1])
                replaced = replaced.replace(json.dumps(WINDOWS_COMMAND)[1:-1], json.dumps(command)[1:-1])
                replaced = replaced.replace(json.dumps(WINDOWS_STORE)[1:-1], json.dumps(reference)[1:-1])
                _, merged_entry = registration(language, replaced)
                self.assertEqual(server_argv(merged_entry), [command, "mcp", "--store", reference])
                existing = {root: {"unrelated": {"enabled": False}}, "unrelatedSetting": True}
                if language == "json":
                    merged = merge_json_registration(existing, replaced)
                else:
                    existing[root]["secret"] = merged_entry
                    merged = existing
                self.assertEqual(server_argv(merged[root]["secret"]), [command, "mcp", "--store", reference])
                self.assertEqual(merged[root]["unrelated"], {"enabled": False})
                self.assertTrue(merged["unrelatedSetting"])
        for language, body in self.examples:
            if "mcp add" not in body:
                continue
            for command, reference in variants:
                if language == "sh":
                    rewritten = body.replace(shlex.quote(UNIX_COMMAND), shlex.quote(command))
                    # The docs use double quotes; replace the complete literal tokens.
                    rewritten = rewritten.replace('"' + UNIX_COMMAND + '"', shlex.quote(command))
                    rewritten = rewritten.replace('"' + UNIX_STORE + '"', shlex.quote(reference))
                else:
                    quote = lambda value: "'" + value.replace("'", "''") + "'"
                    rewritten = body.replace(quote(WINDOWS_COMMAND), quote(command)).replace(quote(WINDOWS_STORE), quote(reference))
                self.assertEqual(client_argv(language, rewritten), [command, "mcp", "--store", reference])
                if language == "sh" and os.name != "nt":
                    # Execute the exact registration shell text with a synthetic client
                    # recorder, never a real client or provider. argv survives the shell.
                    recorder = self.base / "recorder"
                    recorder.mkdir(exist_ok=True)
                    client = shlex.split(rewritten)[0]
                    script = recorder / client
                    script.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
                    script.chmod(0o700)
                    env = dict(self.env, PATH=str(recorder) + os.pathsep + self.env["PATH"])
                    result = subprocess.run(["sh", "-c", rewritten], env=env, cwd=self.base,
                                            capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    words = result.stdout.splitlines()
                    self.assertEqual(words[words.index("--") + 1:], [command, "mcp", "--store", reference])

    def test_bootstrap_examples_match_readme(self):
        def installers(document):
            return {language: body for language, body in blocks(document)
                    if "https://raw.githubusercontent.com/avhn/secret/v0.9.0/install." in body}
        canonical = installers(self.document)
        self.assertEqual(set(canonical), {"sh", "powershell"})
        self.assertEqual(installers((ROOT / "README.md").read_text()), canonical)

    def test_readme_onboarding_order_prompt_and_launcher(self):
        document = (ROOT / "README.md").read_text(encoding="utf-8")
        # The product is named Secret in prose; the executable and IDs stay lowercase.
        self.assertIn("<br>Secret</h1>", document)
        self.assertIn("Install or update the Secret CLI", document)
        self.assertEqual(self.document.splitlines()[0], "# Set up Secret MCP")
        headings = re.findall(r"^## (.+)$", document, re.MULTILINE)
        self.assertEqual(headings, ["Install", "Use it", "Connect your agent",
                         "Where values can live", "Commands", "Limits", "Docs",
                         "License"])
        prompt = self.document.split("## Paste to your agent\n\n", 1)[1].split("\n\n", 1)[0]
        self.assert_prompt(prompt)
        self.assertNotIn(prompt, document)
        launcher = next(body for language, body in blocks(document)
                        if language == "sh" and ' exec -f ' in body)
        self.assertEqual(shlex.split(launcher), [UNIX_COMMAND, "exec", "-f",
                         "/ABSOLUTE/STORE DIR/.secrets.env", "--key", "OPENPROJECT_API_TOKEN",
                         "--", "uvx", "openproject-ce-mcp@0.4.1"])
        registration_line = next(body for language, body in blocks(document)
                                 if language == "sh" and body.startswith("claude mcp add"))
        self.assert_argv(client_argv("sh", registration_line))

    def test_latest_install_trust_and_dependencies_are_documented(self):
        readme = (ROOT / 'README.md').read_text()
        self.assertIn('No GitHub account or gh is needed', readme)
        for path in (DOCUMENT, ROOT / 'docs/install.md', ROOT / 'docs/windows.md'):
            text = ' '.join(path.read_text().split())
            self.assertIn('latest', text)
            self.assertIn('SECRET_VERSION', text)
            self.assertIn('INSTALL_DIR', text)
            self.assertIn('compromised', text)
            self.assertIn('gh ' + 'attestation verify FILE --repo avhn/secret', text)
            self.assertNotIn(AUTHENTICATION_ERROR, text)
        self.assertIn('cannot guarantee a complete download', self.document)
        self.assertIn('function wrapper mitigates truncation', self.document)

    def test_version_installer_urls_and_safe_placeholders(self):
        # Migration prose retains published staging names and version boundaries,
        # but executable snippets use only the current coordinated release pin.
        version_pattern = r"(?<![\d.])v?(\d+\.\d+\.\d+)(?![\d.])"
        self.assertEqual(set(re.findall(version_pattern, self.names_only_document)), {VERSION, "0.3.4", "0.4.0"})
        snippet_versions = set(re.findall(version_pattern, "\n".join(body for _, body in self.examples)))
        self.assertEqual(snippet_versions, {VERSION})
        self.assertIn("v0.4.0 onward", self.names_only_document)
        self.assertIn("v0.3.4 installer uses `secret-go`", self.names_only_document)
        self.assertIn("re-register each MCP client", self.names_only_document)
        urls = re.findall(r"https://raw\.githubusercontent\.com/[^\s`]+", self.document)
        self.assertEqual(urls, ["https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.sh",
                                "https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.ps1"])
        self.assertIn("curl -fsSL " + urls[0] + " | sh", self.document)
        self.assertIn("irm " + urls[1] + " | iex", self.document)
        self.assertIn("io.github.avhn/secret", self.document)
        self.assertIn("secret-v0.9.0-desktop.mcpb", self.document)
        for installer in ("install.sh", "install.ps1"):
            source = (ROOT / installer).read_text()
            self.assertNotIn("0.9.0", source)
            self.assertIn("releases/latest", source)
            for option in ("SECRET_VERSION", "SECRET_RELEASE_COMMIT", "INSTALL_DIR", "--version", "--commit", "--dir", "--help"):
                self.assertIn(option, source)
        self.assertNotRegex(self.document, r"(?:sk-[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[A-Z0-9]{16}|-----BEGIN .*PRIVATE KEY)")
        for _, body in self.examples:
            self.assertNotRegex(body, r"(?i)(?:token|password|api_key)\s*[=:]")
        self.assertNotIn("\u2013", self.document)
        self.assertNotIn("\u2014", self.document)
        self.assertFalse(any(0x1F000 <= ord(char) <= 0x1FAFF or 0x2600 <= ord(char) <= 0x27BF
                             or ord(char) in (0xFE0F, 0x200D) for char in self.document))

    def test_parsers_reject_ambiguous_examples(self):
        with self.assertRaises(ValueError):
            registration("json", '{"mcpServers": {}, "mcpServers": {}}')
        with self.assertRaises(tomllib.TOMLDecodeError):
            registration("toml", "[mcp_servers.secret]\ncommand='a'\ncommand='b'\n")
        with self.assertRaises(ValueError):
            powershell_words("claude 'unterminated")
        with self.assertRaises(ValueError):
            client_argv("sh", "claude mcp add --scope project secret -- /synthetic/secret mcp --store file:/synthetic/STORE")


class ConfiguredLauncherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.document = example_classes(DOCUMENT.read_text(encoding="utf-8"))
        cls.examples = blocks(cls.document)

    def test_exact_configured_launcher_argv_and_scope(self):
        self.assertEqual(len(self.examples), 2)
        for (language, body), command, reference in zip(
                self.examples, (UNIX_COMMAND, WINDOWS_COMMAND),
                (UNIX_STORE.removeprefix("file:"), WINDOWS_STORE.removeprefix("file:")), strict=True):
            self.assertEqual(language, "json")
            parsed = json.loads(body, object_pairs_hook=unique_object)
            self.assertEqual(set(parsed), {"mcpServers"})
            self.assertEqual(set(parsed["mcpServers"]), {"openproject-launcher"})
            entry = parsed["mcpServers"]["openproject-launcher"]
            self.assertEqual(set(entry), {"command", "args"})
            self.assertEqual(server_argv(entry), [command, "exec", "-f", reference,
                             "--key", "OPENPROJECT_API_TOKEN", "--optional-key", "X",
                             "--", "uvx", "openproject-ce-mcp@0.4.1"])
            self.assertIn(json.dumps(command), body)
            self.assertIn(json.dumps(reference), body)
            self.assertFalse(reference.startswith("file:"))
            self.assertNotRegex(body, r"(?i)(?:token|password|api_key)\s*[=:]")

    def test_launcher_escaping_and_merge_preserve_exact_arguments(self):
        for _, body in self.examples:
            entry = json.loads(body)["mcpServers"]["openproject-launcher"]
            for command, reference in [
                ('/synthetic install/with "double" and \'single\'/secret',
                 '/synthetic stores/with "double" and \'single\'.secret'),
                ('C:\\synthetic install\\with "double" and \'single\'\\secret.exe',
                 'C:\\synthetic stores\\with "double" and \'single\'.secret'),
            ]:
                rewritten = body.replace(json.dumps(entry["command"]), json.dumps(command))
                rewritten = rewritten.replace(json.dumps(entry["args"][2]), json.dumps(reference))
                got = json.loads(rewritten, object_pairs_hook=unique_object)["mcpServers"]["openproject-launcher"]
                self.assertEqual(server_argv(got), [command, "exec", "-f", reference, *entry["args"][3:]])
                existing = {"mcpServers": {"secret": {"command": "unchanged"},
                            "openproject-launcher": {"command": "old", "args": ["old"]}}, "unrelated": True}
                merged = merge_json_registration(existing, rewritten)
                self.assertEqual(server_argv(merged["mcpServers"]["openproject-launcher"]),
                                 [command, "exec", "-f", reference, *entry["args"][3:]])
                self.assertEqual(set(merged["mcpServers"]), {"secret", "openproject-launcher"})
                self.assertEqual(merged["mcpServers"]["secret"], {"command": "unchanged"})
                self.assertTrue(merged["unrelated"])
                self.assertEqual(existing["mcpServers"]["openproject-launcher"], {"command": "old", "args": ["old"]})

    def test_released_and_host_evidence_boundaries(self):
        document = DOCUMENT.read_text(encoding="utf-8")
        self.assertIn("## Configured value-consuming launchers\n", document)
        self.assertIn("Windows long-lived exec shipped in v0.3.4", self.document)
        for marker in ("not the names-only", "printed absolute executable path", "human-approved",
                       "unfiltered", "ignoring EOF", "blocked on output", "terminates the server directly",
                       "real-host evidence", "does not let your agent", "still\n  denies it"):
            self.assertIn(marker, self.document)
        self.assertEqual(set(re.findall(r"(?<![\d.])(\d+\.\d+\.\d+)(?![\d.])", self.document)), {"0.3.4", "0.4.1"})


if __name__ == "__main__":
    unittest.main()
