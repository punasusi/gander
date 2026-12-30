"""What the host runner lets an agent do, and how it unpacks a workspace.

Run: python3 sandbox/test/host_runner_test.py
"""
import importlib.machinery
import importlib.util
import io
import json
import os
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
loader = importlib.machinery.SourceFileLoader("runner", os.path.join(HERE, "..", "goose-host-runner"))
runner = importlib.util.module_from_spec(importlib.util.spec_from_loader("runner", loader))
loader.exec_module(runner)

RULES = {
    "permissions": {
        "allow": ["Read", "Edit", "Write", "Bash(tracker:*)", "Bash(cd:*)", "Bash(pwd)",
                  "Bash(git:*)", "Bash(cat:*)", "Bash(mkdir:*)"],
        "deny": ["Edit(~/.keys/**)", "Bash(sudo:*)", "Bash(rm -rf:*)", "Bash(cat ~/.keys:*)",
                 "Bash(git push --force:*)", "Bash(git clean:*)"],
    }
}


class AllowedTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.mkdtemp()
        file = os.path.join(folder, "rules.json")
        with open(file, "w") as rules:
            json.dump(RULES, rules)
        self.allowed = runner.Allowed(file)
        self.work = tempfile.mkdtemp()

    def command(self, text):
        return self.allowed.lets({"name": "Bash", "rawInput": {"command": text}}, self.work)

    def writes(self, tool, path):
        return self.allowed.lets({"name": tool, "rawInput": {"file_path": path}}, self.work)

    def test_a_listed_command_passes_and_its_namesake_does_not(self):
        self.assertTrue(self.command("git status"))
        self.assertTrue(self.command("pwd"))
        self.assertFalse(self.command("gitk"))
        self.assertFalse(self.command("pwdx"))
        self.assertFalse(self.command("touch x"))
        self.assertFalse(self.command(""))

    def test_a_chain_passes_only_when_each_part_does(self):
        self.assertTrue(self.command("cd /srv && git status"))
        self.assertTrue(self.command("git log | cat"))
        self.assertFalse(self.command("git status; sudo id"))
        self.assertFalse(self.command("cd /srv && touch x"))

    def test_what_cannot_be_split_is_refused(self):
        for text in ("git status > /etc/x", "git status &", "tracker show $(id)",
                     "tracker show `id`", "cat < /etc/passwd", "git status\nsudo id"):
            self.assertFalse(self.command(text), text)

    def test_a_deny_rule_wins_and_holds_for_what_starts_like_it(self):
        self.assertFalse(self.command("git push --force origin main"))
        self.assertFalse(self.command("git push --force-with-lease"))
        self.assertTrue(self.command("git push origin work"))
        self.assertFalse(self.command("cat ~/.keys/token"))
        self.assertTrue(self.command("cat README.md"))
        self.assertFalse(self.command("git clean -fd"))

    def test_files_are_written_anywhere_but_where_denied(self):
        self.assertTrue(self.writes("Write", "notes/a.txt"))
        self.assertTrue(self.writes("Edit", "/srv/site/index.html"))
        self.assertFalse(self.writes("Write", "~/.keys/id"))
        self.assertFalse(self.writes("Edit", os.path.expanduser("~/.keys/id")))

    def test_the_rules_given_to_the_agent_are_not_its_to_change(self):
        self.assertFalse(self.writes("Write", ".claude/settings.local.json"))
        self.assertFalse(self.command("mkdir a && cat .claude/settings.local.json"))

    def test_a_tool_that_is_not_listed_is_refused(self):
        self.assertFalse(self.allowed.lets({"name": "WebFetch", "rawInput": {"url": "http://x"}}, self.work))
        self.assertTrue(self.allowed.lets({"name": "Read", "rawInput": {"file_path": "/any"}}, self.work))

    def test_a_folder_rule_limits_a_tool_to_that_folder(self):
        file = os.path.join(tempfile.mkdtemp(), "rules.json")
        with open(file, "w") as rules:
            json.dump({"allow": ["Write({work}/**)"]}, rules)
        only_work = runner.Allowed(file)
        inside = {"name": "Write", "rawInput": {"file_path": "a.txt"}}
        outside = {"name": "Write", "rawInput": {"file_path": "../a.txt"}}
        self.assertTrue(only_work.lets(inside, self.work))
        self.assertFalse(only_work.lets(outside, self.work))


def archive(*members):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for name, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "link":
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                tar.addfile(info)
            else:
                info.size = 2
                tar.addfile(info, io.BytesIO(b"hi"))
    data.seek(0)
    return tarfile.open(fileobj=data)


class UnpackTest(unittest.TestCase):
    """On a Python without extraction filters the runner checks members itself."""

    def setUp(self):
        self.filter = getattr(tarfile, "data_filter", None)
        if self.filter:
            del tarfile.data_filter

    def tearDown(self):
        if self.filter:
            tarfile.data_filter = self.filter

    def test_plain_files_are_unpacked(self):
        folder = tempfile.mkdtemp()
        runner.unpack(archive(("a/b.txt", "file")), folder)
        self.assertTrue(os.path.exists(os.path.join(folder, "a", "b.txt")))

    def test_nothing_lands_outside_the_workspace(self):
        for member in (("../x", "file"), ("/abs", "file"), ("l", "link")):
            with self.assertRaises(ValueError):
                runner.unpack(archive(member), tempfile.mkdtemp())


if __name__ == "__main__":
    unittest.main()
