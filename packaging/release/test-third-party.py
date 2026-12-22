#!/usr/bin/env python3
"""Test third-party.py, the script that writes the license list.

Usage: test-third-party.py

Each test makes small components in a temporary folder. No test starts
cargo or go, and no test reads the network. The license texts of the
fixtures are the files of the tree.

Exit codes:
  0  no test failed
  1  one test or more failed
"""

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TREE = HERE.parent.parent
SPEC = importlib.util.spec_from_file_location("third_party", HERE / "third-party.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)

MIT = (HERE / "licenses/MIT.txt").read_text()
APACHE = (TREE / "LICENSE-APACHE").read_text()
TARGETS = ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]


class ThirdPartyTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="third-party-test.")
        self.addCleanup(folder.cleanup)
        self.work = Path(folder.name)

    def component(self, name, license, files, targets=TARGETS):
        root = self.work / name
        root.mkdir()
        for path, text in files.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text)
        url = f"https://example.org/{name}"
        return tool.Component("rust", name, "1.0.0", root, license, url, targets)

    def fill(self, components, records=None):
        """Fill the components as the script does. Return the failures."""
        records = records or {}
        jobs = [(c, *tool.crate_files(c.root), records.get(c.key)) for c in components]
        return tool.fill_all(jobs, records, TREE)

    def test_a_component_with_no_license_text_fails_with_its_name(self):
        good = self.component("good", "MIT", {"LICENSE": MIT})
        bare = self.component("bare", "MIT", {"src/lib.rs": "// MIT\n"})
        self.assertEqual(self.fill([good, bare]), ["bare 1.0.0: no license text for MIT"])

    def test_a_component_with_no_license_name_and_no_text_fails(self):
        bare = self.component("bare", None, {"README.md": "text\n"})
        self.assertEqual(self.fill([bare]), ["bare 1.0.0: no license text"])

    def test_a_pointer_to_a_license_is_no_license_text(self):
        bare = self.component("bare", "MIT", {"LICENSE": "../LICENSE"})
        self.assertEqual(self.fill([bare]), ["bare 1.0.0: no license text for MIT"])

    def test_each_license_of_an_and_needs_its_text(self):
        half = self.component("half", "MIT AND Apache-2.0", {"LICENSE-MIT": MIT})
        failures = self.fill([half])
        self.assertEqual(failures, ["half 1.0.0: no license text for MIT AND Apache-2.0"])

    def test_a_recorded_text_stands_for_a_missing_one(self):
        bare = self.component("bare", "MIT", {"src/lib.rs": ""})
        record = {"bare 1.0.0": {"texts": ["licenses/MIT.txt"], "reason": "A reason."}}
        self.assertEqual(self.fill([bare], record), [])
        self.assertIn("- bare 1.0.0: A reason.", tool.render([bare], TARGETS))

    def test_a_record_without_its_component_fails(self):
        good = self.component("good", "MIT", {"LICENSE": MIT})
        failures = self.fill([good], {"good 0.9.0": {"texts": ["licenses/MIT.txt"]}})
        self.assertEqual(failures, ["good 0.9.0: the record matches no component"])

    def test_two_components_with_one_text_share_it(self):
        one = self.component("one", "MIT", {"LICENSE": MIT})
        # The same words with other line breaks are the same text.
        two = self.component("two", "MIT", {"LICENSE-MIT": MIT.replace("\n", "\r\n   ")})
        self.assertEqual(self.fill([one, two]), [])
        text = tool.render([two, one], TARGETS)
        self.assertEqual(text.count("Permission is hereby granted"), 1)
        self.assertIn("- one 1.0.0 (LICENSE)\n- two 1.0.0 (LICENSE-MIT)\n", text)
        self.assertIn("- one 1.0.0: MIT; texts 1; https://example.org/one", text)
        self.assertIn("- two 1.0.0: MIT; texts 1; https://example.org/two", text)

    def test_two_copyright_lines_give_two_texts(self):
        one = self.component("one", "MIT", {"LICENSE": "Copyright (c) 2020 One\n\n" + MIT})
        two = self.component("two", "MIT", {"LICENSE": "Copyright (c) 2021 Two\n\n" + MIT})
        self.assertEqual(self.fill([one, two]), [])
        text = tool.render([one, two], TARGETS)
        self.assertEqual(text.count("Permission is hereby granted"), 2)
        self.assertIn("Copyright (c) 2020 One", text)
        self.assertIn("Copyright (c) 2021 Two", text)

    def test_a_choice_uses_one_license_and_keeps_the_notice(self):
        files = {"LICENSE-MIT": MIT, "LICENSE-APACHE": APACHE, "NOTICE": "The notice of dual."}
        dual = self.component("dual", "MIT OR Apache-2.0", files)
        self.assertEqual(self.fill([dual]), [])
        text = tool.render([dual], TARGETS)
        self.assertIn("- dual 1.0.0: MIT [MIT OR Apache-2.0]; texts 1, 2; ", text)
        self.assertNotIn("TERMS AND CONDITIONS FOR USE", text)
        self.assertIn("The notice of dual.", text)

    def test_a_choice_takes_the_license_that_has_a_text(self):
        dual = self.component("dual", "MIT/Apache-2.0", {"LICENSE": APACHE})
        self.assertEqual(self.fill([dual]), [])
        self.assertEqual(dual.used, "Apache-2.0")

    def test_a_record_selects_one_license_of_the_offer(self):
        files = {"LICENSE-MIT": MIT, "LICENSE-APACHE": APACHE}
        dual = self.component("dual", "MIT OR Apache-2.0", files)
        self.assertEqual(self.fill([dual], {"dual 1.0.0": {"license": "Apache-2.0"}}), [])
        text = tool.render([dual], TARGETS)
        self.assertIn("- dual 1.0.0: Apache-2.0 [MIT OR Apache-2.0]; texts 1; ", text)
        self.assertNotIn("Permission is hereby granted", text)

    def test_a_license_file_of_a_part_needs_a_record(self):
        files = {"LICENSE": MIT, "c/COPYING": "Copyright 2020 Part\n" + MIT}
        crate = self.component("crate", "MIT", files)
        self.assertEqual(self.fill([crate]), ["crate 1.0.0: no record names the license file c/COPYING"])
        self.assertEqual(self.fill([crate], {"crate 1.0.0": {"parts": {"c/COPYING": "the C code"}}}), [])
        text = tool.render([crate], TARGETS)
        self.assertIn("- crate 1.0.0 (the C code)", text)
        self.assertIn("Copyright 2020 Part", text)

    def test_a_protocol_file_gives_its_copyright_element(self):
        protocol = "<protocol>\n<copyright>\n  Copyright 2020 A &lt;a@example.org&gt;\n</copyright>\n"
        crate = self.component("crate", "MIT", {"LICENSE": MIT, "p/a.xml": protocol})
        self.assertEqual(self.fill([crate], {"crate 1.0.0": {"xml_copyright": ["p/*.xml"]}}), [])
        self.assertIn("\nCopyright 2020 A <a@example.org>\n", tool.render([crate], TARGETS))

    def test_lgpl_brings_the_text_of_gpl(self):
        lgpl = (TREE / "vendor/easytier-core/LICENSE").read_text()
        crate = self.component("crate", "LGPL-3.0-or-later", {"LICENSE": lgpl})
        self.assertEqual(self.fill([crate]), [])
        text = tool.render([crate], TARGETS)
        self.assertIn(": LGPL-3.0\n", text)
        self.assertIn(": GPL-3.0\n", text)

    def test_a_go_package_takes_the_files_up_to_its_module(self):
        root = self.work / "module"
        for path in ("LICENSE", "a/b/LICENSE.txt", "a/b/x.go", "other/LICENSE"):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(MIT)
        self.assertEqual(tool.package_files(root, [root / "a/b"]), ["LICENSE", "a/b/LICENSE.txt"])

    def test_a_component_of_one_system_names_it(self):
        mac = self.component("mac", "MIT", {"LICENSE": MIT}, TARGETS[1:])
        self.assertEqual(self.fill([mac]), [])
        self.assertIn("- mac 1.0.0 (macOS only): MIT; ", tool.render([mac], TARGETS))

    def test_the_fence_is_longer_than_a_fence_in_the_text(self):
        self.assertEqual(tool.fence("a\n````\nb"), "`````")

    def test_the_hand_written_part_stays(self):
        old = f"# Title\n\n{tool.BEGIN}\nold list\n"
        self.assertEqual(tool.replace_generated(old, "new\n"), f"# Title\n\n{tool.BEGIN}\n\nnew\n")
        with self.assertRaises(tool.Failure):
            tool.replace_generated("# Title\n", "new\n")

    def test_each_text_file_has_a_record(self):
        records = (HERE / "third-party.json").read_text()
        json.loads(records)
        for path in sorted((HERE / "licenses").rglob("*")):
            name = path.relative_to(HERE).as_posix()
            if path.is_file() and name != "licenses/GPL-3.0.txt":
                self.assertIn(f'"{name}"', records)


if __name__ == "__main__":
    unittest.main(verbosity=2)
