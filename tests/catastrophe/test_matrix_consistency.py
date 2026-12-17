"""Deterministic static parity checks for the CDDRM verification matrix.

This test reads committed matrix files only. It never imports or executes any
referenced test/command and never certifies a status. A VERIFIED seed is
accepted only when its referenced source exists and matching raw receipt
evidence is present on disk.
"""
import copy
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MD_PATH = ROOT / "docs/swarm/cddrm/VERIFICATION_MATRIX.md"
JSON_PATH = ROOT / "tests/catastrophe/verify_matrix.json"
RECEIPTS_REL = Path("tests/catastrophe/receipts")
SEED_STATES = {"PLANNED", "UNVERIFIED", "HARDWARE_GATED", "VERIFIED"}
HARDWARE_STATES = {"HARDWARE_GATED_UNVERIFIED", "UNVERIFIED"}
CLUSTERS = {"G", *(f"C{i}" for i in range(1, 11))}
REF_PATH = re.compile(
    r"^(?:tests/catastrophe/(?:test_\w+\.py|run_global_gates\.sh)"
    r"|crates/wright-kerneld/src/\w+\.rs"
    r"|ui/src/\w+_test\.cpp)$"
)
ROW_ID = re.compile(r"^\|\s*(?:\*\*)?((?:CDDRM|E2E|HW)-[\w-]+)")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AssertionError(f"duplicate key or ID: {key}")
        result[key] = value
    return result


def by_id(items, label):
    result = {}
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise AssertionError(f"{label}: malformed entry")
        key = item["id"]
        if key in result:
            raise AssertionError(f"duplicate key or ID: {key}")
        result[key] = item
    return result


def markdown_rows(text):
    for line_no, line in enumerate(text.splitlines(), 1):
        match = ROW_ID.match(line)
        if match:
            cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]]
            yield match[1], cells, line_no


def rewrite_cell(text, row_id, index, value):
    lines = []
    changed = False
    for line in text.splitlines(keepends=True):
        match = ROW_ID.match(line)
        if match and match[1] == row_id and not changed:
            ending = "\n" if line.endswith("\n") else ""
            body = line[:-1] if ending else line
            cells = re.split(r"(?<!\\)\|", body.rstrip("\r"))[1:-1]
            cells[index] = f" {value} "
            line = "|" + "|".join(cells) + "|" + ending
            changed = True
        lines.append(line)
    if not changed:
        raise AssertionError(f"row not found: {row_id}")
    return "".join(lines)


def drop_cell(text, row_id, index):
    lines = []
    changed = False
    for line in text.splitlines(keepends=True):
        match = ROW_ID.match(line)
        if match and match[1] == row_id and not changed:
            ending = "\n" if line.endswith("\n") else ""
            body = line[:-1] if ending else line
            cells = re.split(r"(?<!\\)\|", body.rstrip("\r"))[1:-1]
            del cells[index]
            line = "|" + "|".join(cells) + "|" + ending
            changed = True
        lines.append(line)
    if not changed:
        raise AssertionError(f"row not found: {row_id}")
    return "".join(lines)


class MatrixConsistency(unittest.TestCase):
    def setUp(self):
        self.md = MD_PATH.read_text("utf-8")
        self.data = json.loads(JSON_PATH.read_text("utf-8"), object_pairs_hook=unique)

    def safe_path(self, relative, label):
        relative = Path(relative)
        self.assertFalse(
            relative.is_absolute() or ".." in relative.parts,
            f"{label}: unsafe path {relative}",
        )
        path = ROOT / relative
        self.assertTrue(
            path.exists() and not path.is_symlink() and path.resolve() == path,
            f"{label}: missing or unsafe path {relative}",
        )
        return path

    def regular_file(self, relative, label):
        path = self.safe_path(relative, label)
        self.assertTrue(path.is_file(), f"{label}: not a regular file {relative}")
        self.assertEqual(path.stat().st_nlink, 1, f"{label}: hardlinked file {relative}")
        return path

    def check_verified(self, sid, refs, command):
        """Fail closed unless references and raw receipt evidence exist."""
        for relative, name in refs:
            self.assertRegex(relative, REF_PATH, f"{sid}: unsupported reference path {relative}")
            source = self.regular_file(relative, sid).read_text("utf-8")
            self.assertRegex(
                source,
                rf"\b{re.escape(name)}\b",
                f"{sid}: missing test reference {name} in {relative}",
            )
        base = RECEIPTS_REL / sid
        self.assertTrue(
            self.safe_path(base, sid).is_dir(),
            f"{sid}: missing or unsafe receipt directory {base}",
        )
        command_text = self.regular_file(base / "command", sid).read_text("utf-8").rstrip("\n")
        self.assertEqual(command_text, command, f"{sid}: receipt command mismatch")
        exit_text = self.regular_file(base / "exit_code", sid).read_text("utf-8").strip()
        self.assertEqual(exit_text, "0", f"{sid}: receipt exit code is not 0")
        stdout = self.regular_file(base / "stdout", sid)
        self.assertGreater(stdout.stat().st_size, 0, f"{sid}: empty receipt stdout")
        self.regular_file(base / "stderr", sid)  # Empty stderr is legitimate.

    def check_matrix(self, data, md):
        self.assertIsInstance(data, dict, "matrix JSON must be an object")
        for key in (
            "schema_version",
            "role",
            "coordination",
            "clusters",
            "seeds",
            "end_to_end_gates",
            "hardware_gated_register",
        ):
            self.assertIn(key, data, f"missing top-level key: {key}")
        self.assertEqual(data["schema_version"], "cddrm.verify_matrix.v1", "schema_version")
        self.assertEqual(
            data["coordination"].get("companion_markdown"),
            "docs/swarm/cddrm/VERIFICATION_MATRIX.md",
            "companion markdown reference",
        )
        self.assertEqual(set(data["clusters"]), CLUSTERS, "cluster set")
        for key in ("seeds", "end_to_end_gates", "hardware_gated_register"):
            self.assertIsInstance(data[key], list, key)
            self.assertFalse(
                any(not isinstance(item, dict) for item in data[key]),
                f"{key}: malformed entry",
            )

        rows = unique((row_id, cells) for row_id, cells, _ in markdown_rows(md))
        seeds = by_id(data["seeds"], "seeds")
        gates = by_id(data["end_to_end_gates"], "end_to_end_gates")
        hardware = by_id(data["hardware_gated_register"], "hardware_gated_register")
        self.assertEqual(
            set(rows),
            set(seeds) | set(gates) | set(hardware),
            "markdown/JSON ID parity",
        )

        # Declared counts must match the actual rows rather than a hardcoded status.
        seed_count_claims = [int(n) for n in re.findall(r"\ball (\d+) seeds\b", md)]
        self.assertTrue(seed_count_claims, "markdown must declare seed count")
        for count in seed_count_claims:
            self.assertEqual(count, len(seeds), "seed count mismatch in markdown")
        role = data.get("role")
        if isinstance(role, str):
            for count in re.findall(r"\ball (\d+) seeds\b", role):
                self.assertEqual(int(count), len(seeds), "seed count mismatch in JSON role")
            role_state = re.search(r"Current matrix status is ([A-Z_]+)", role)
            if role_state:
                self.assertEqual(
                    {seed["verification_class"] for seed in seeds.values()},
                    {role_state.group(1)},
                    "seed status claim mismatch in JSON role",
                )
        for claimed_state in re.findall(r"all \d+ seeds are `([A-Z_]+)`", md):
            self.assertIn(claimed_state, SEED_STATES, "unknown seed status claim")
            self.assertEqual(
                {seed["verification_class"] for seed in seeds.values()},
                {claimed_state},
                "seed status claim mismatch in markdown",
            )
        gate_count_claims = [
            int(n) for n in re.findall(r"\ball (\d+) end-to-end gates\b", md)
        ]
        for count in gate_count_claims:
            self.assertEqual(count, len(gates), "gate count mismatch in markdown")

        self.assertEqual(
            set(gates),
            {f"E2E-{number:02d}" for number in range(1, 18)},
            "E2E gate ID set",
        )
        self.assertEqual(
            set(hardware),
            {f"HW-{number:02d}" for number in range(1, 13)},
            "hardware register ID set",
        )
        self.assertEqual(
            {seed["cluster"] for seed in seeds.values()},
            CLUSTERS,
            "seed cluster coverage",
        )

        for hid, item in hardware.items():
            self.assertIn(item.get("status"), HARDWARE_STATES, hid)
            cells = rows.get(hid)
            self.assertIsNotNone(cells, f"{hid}: missing from markdown")
            self.assertEqual(len(cells), 6, f"{hid}: malformed column count")
            self.assertEqual(cells[1], item["status"], f"{hid}: status mismatch")

        seen_refs = set()
        for sid, seed in seeds.items():
            self.assertRegex(sid, r"^CDDRM-(?:C(?:10|[1-9])|G)-\d{2}$", sid)
            for key in (
                "cluster",
                "test",
                "verification_class",
                "hardware_gated",
                "unverified",
                "unverified_note",
                "e2e_gates",
                "raw_receipt_required",
            ):
                self.assertIn(key, seed, f"{sid}: missing seed key {key}")
            self.assertEqual(seed["cluster"], sid.split("-")[1], f"{sid}: cluster/ID mismatch")
            cells = rows.get(sid)
            self.assertIsNotNone(cells, f"{sid}: missing from markdown")
            self.assertEqual(len(cells), 8, f"{sid}: malformed column count")

            test = seed["test"]
            self.assertIsInstance(test, dict, f"{sid}: test must be an object")
            for key in ("seed", "planned_path", "test_id", "kind", "command"):
                self.assertIn(key, test, f"{sid}: missing test key {key}")
            self.assertEqual(test["seed"], sid, f"{sid}: test.seed mismatch")
            path, name, cmd = test["planned_path"], test["test_id"], test["command"]
            for value, label in (
                (path, "planned_path"),
                (name, "test_id"),
                (cmd, "command"),
                (test["kind"], "kind"),
            ):
                self.assertIsInstance(value, str, f"{sid}: non-string {label}")
                self.assertTrue(value.strip(), f"{sid}: empty {label}")
            self.assertRegex(path, REF_PATH, f"{sid}: unexpected planned_path {path}")

            refs = [(path, name)]
            if path.endswith(".sh"):
                self.assertRegex(cmd, rf"^bash {re.escape(path)} [\w-]+$", sid)
                label = f"`{cmd[5:]}` (test_id `{name}`)"
            else:
                selector = f"{path}::{name}" if path.endswith(".py") else name
                self.assertIn(selector, cmd.split(), f"{sid}: command does not select {selector}")
                if path.endswith(".rs"):
                    refs.extend(re.findall(r"(tests/catastrophe/\w+\.py)::(\w+)", cmd))
                label = " + ".join(f"`{ref_path}::{ref_name}`" for ref_path, ref_name in refs)
            for ref_path, ref_name in refs:
                self.assertRegex(ref_name, r"^[a-zA-Z_]\w*$", sid)
                self.assertNotIn((ref_path, ref_name), seen_refs,
                                 f"{sid}: duplicate test reference {ref_path}::{ref_name}")
                seen_refs.add((ref_path, ref_name))
            expected_cell0 = f"**{sid}** `{test['kind']}`; {label}"
            self.assertEqual(
                cells[0].removesuffix(" (also dock binary)"),
                expected_cell0,
                f"{sid}: test ref/name mismatch in markdown",
            )

            state = seed["verification_class"]
            self.assertIn(state, SEED_STATES, sid)
            flags = cells[-1]
            primary, _, notes = flags.partition(";")
            self.assertEqual(primary.strip().removesuffix("."), state,
                             f"{sid}: status mismatch in markdown")
            self.assertNotRegex(notes, r"\bVERIFIED\b", f"{sid}: VERIFIED in notes")
            if state != "VERIFIED":
                self.assertNotRegex(flags, r"\bVERIFIED\b", f"{sid}: non-VERIFIED seed marked VERIFIED")
            self.assertIsInstance(seed["unverified"], bool, sid)
            self.assertIsInstance(seed["hardware_gated"], bool, sid)
            self.assertEqual(seed["unverified"], bool(seed["unverified_note"]),
                             f"{sid}: unverified flag/note mismatch")
            self.assertIsInstance(seed["raw_receipt_required"], list, sid)
            self.assertTrue(seed["raw_receipt_required"], f"{sid}: empty raw receipt requirement")
            if seed["unverified"] or seed["hardware_gated"]:
                self.assertNotEqual(state, "VERIFIED",
                                    f"{sid}: unverified/hardware-gated seed marked VERIFIED")
            links = re.findall(r"\bE2E-\d+\b", notes)
            e2e_list = seed["e2e_gates"]
            self.assertIsInstance(e2e_list, list, sid)
            self.assertEqual(len(e2e_list), len(set(e2e_list)), f"{sid}: duplicate e2e gate")
            mapped = {gid for gid, gate in gates.items() if sid in gate["seed_ids"]}
            self.assertCountEqual(e2e_list, links or mapped,
                                  f"{sid}: markdown gate refs vs JSON mismatch")
            self.assertTrue(mapped <= set(e2e_list) <= set(gates),
                            f"{sid}: gate mapping mismatch")
            for hw_ref in set(re.findall(r"\bHW-\d+\b", flags + " " + str(seed["unverified_note"] or ""))):
                self.assertIn(hw_ref, hardware, f"{sid}: unknown hardware reference {hw_ref}")
            if state == "VERIFIED":
                self.assertFalse(seed["hardware_gated"], f"{sid}: VERIFIED hardware_gated seed")
                self.assertFalse(seed["unverified"], f"{sid}: VERIFIED unverified seed")
                self.assertFalse(seed["unverified_note"], f"{sid}: VERIFIED seed has unverified_note")
                self.check_verified(sid, refs, cmd)

        common = re.findall(r"every gate is currently `([A-Z_]+)`", md)
        if common:
            self.assertEqual(len(set(common)), 1, "conflicting gate status claims in markdown")
        common_state = common[0] if common else None
        for gid, gate in gates.items():
            for key in ("name", "description", "seed_ids", "status"):
                self.assertIn(key, gate, f"{gid}: missing gate key {key}")
            self.assertIsInstance(gate["name"], str, gid)
            self.assertTrue(gate["name"].strip(), f"{gid}: empty gate name")
            self.assertIn(gate["status"], SEED_STATES, gid)
            cells = rows.get(gid)
            self.assertIsNotNone(cells, f"{gid}: missing from markdown")
            self.assertIn(len(cells), (3, 4), f"{gid}: malformed column count")
            self.assertRegex(cells[0], rf"^\*\*{re.escape(gid)}\*\* \S",
                             f"{gid}: missing markdown gate title")
            ids = gate["seed_ids"]
            self.assertIsInstance(ids, list, gid)
            self.assertTrue(ids and set(ids) <= set(seeds), f"{gid}: invalid seed mapping")
            self.assertEqual(len(ids), len(set(ids)), f"{gid}: duplicate seed IDs")
            md_ids = [value.strip() for value in cells[2].split(",")] if cells[2] else []
            self.assertCountEqual(md_ids, ids, f"{gid}: seed mapping mismatch")
            state = gate["status"]
            if common_state is not None:
                self.assertEqual(state, common_state,
                                 f"{gid}: status disagrees with markdown declaration")
            if len(cells) == 4:
                self.assertEqual(cells[3], state, f"{gid}: status mismatch")
            elif common_state is None:
                self.fail(f"{gid}: markdown has no gate status")
            if state == "VERIFIED":
                self.assertTrue(
                    all(seeds[seed_id]["verification_class"] == "VERIFIED" for seed_id in ids),
                    f"{gid}: VERIFIED gate has unverified seeds",
                )

    def test_repository_matrix(self):
        self.check_matrix(self.data, self.md)

    def test_rejects_duplicate_ids(self):
        for key in ("seeds", "end_to_end_gates", "hardware_gated_register"):
            mutated = copy.deepcopy(self.data)
            mutated[key].append(copy.deepcopy(mutated[key][0]))
            with self.subTest(key=key), self.assertRaisesRegex(AssertionError, "duplicate"):
                self.check_matrix(mutated, self.md)
        with self.assertRaisesRegex(AssertionError, "duplicate"):
            self.check_matrix(self.data, self.md + "\n" + self.md)
        with self.assertRaisesRegex(AssertionError, "duplicate"):
            json.loads('{"dup": 1, "dup": 2}', object_pairs_hook=unique)

    def test_rejects_status_name_and_count_drift(self):
        seed = self.data["seeds"][0]
        gate = self.data["end_to_end_gates"][0]
        hardware = self.data["hardware_gated_register"][0]

        mutated = copy.deepcopy(self.data)
        target = mutated["seeds"][0]
        original = target["verification_class"]
        target["verification_class"] = "PLANNED" if original != "PLANNED" else "UNVERIFIED"
        with self.subTest(kind="seed status"), self.assertRaises(AssertionError):
            self.check_matrix(mutated, self.md)

        mutated = copy.deepcopy(self.data)
        mutated["seeds"][0]["test"]["test_id"] += "_mismatch"
        with self.subTest(kind="test name/ref"), self.assertRaises(AssertionError):
            self.check_matrix(mutated, self.md)

        mutated_md = rewrite_cell(
            self.md,
            seed["id"],
            0,
            f"**{seed['id']}** `wrong_kind`; `wrong::name`",
        )
        with self.subTest(kind="markdown seed label"), self.assertRaises(AssertionError):
            self.check_matrix(self.data, mutated_md)

        mutated = copy.deepcopy(self.data)
        target_gate = mutated["end_to_end_gates"][0]
        original = target_gate["status"]
        target_gate["status"] = "PLANNED" if original != "PLANNED" else "UNVERIFIED"
        with self.subTest(kind="gate status"), self.assertRaises(AssertionError):
            self.check_matrix(mutated, self.md)

        mutated = copy.deepcopy(self.data)
        target_gate = mutated["end_to_end_gates"][0]
        target_gate["seed_ids"].append(target_gate["seed_ids"][0])
        with self.subTest(kind="duplicate gate seed"), self.assertRaises(AssertionError):
            self.check_matrix(mutated, self.md)

        mutated = copy.deepcopy(self.data)
        mutated["hardware_gated_register"][0]["status"] = "VERIFIED"
        with self.subTest(kind="hardware status"), self.assertRaises(AssertionError):
            self.check_matrix(mutated, self.md)

        mutated_md = re.sub(
            r"all (\d+) seeds",
            lambda match: f"all {int(match[1]) + 1} seeds",
            self.md,
            count=1,
        )
        self.assertNotEqual(mutated_md, self.md)
        with self.subTest(kind="markdown seed count"), self.assertRaisesRegex(
            AssertionError, "seed count"
        ):
            self.check_matrix(self.data, mutated_md)

        mutated_md = re.sub(
            r"all (\d+) end-to-end gates",
            lambda match: f"all {int(match[1]) + 1} end-to-end gates",
            self.md,
            count=1,
        )
        self.assertNotEqual(mutated_md, self.md)
        with self.subTest(kind="markdown gate count"), self.assertRaisesRegex(
            AssertionError, "gate count"
        ):
            self.check_matrix(self.data, mutated_md)

        mutated = copy.deepcopy(self.data)
        mutated["role"] = re.sub(
            r"all (\d+) seeds",
            lambda match: f"all {int(match[1]) + 1} seeds",
            mutated["role"],
            count=1,
        )
        self.assertNotEqual(mutated["role"], self.data["role"])
        with self.subTest(kind="JSON role seed count"), self.assertRaisesRegex(
            AssertionError, "seed count"
        ):
            self.check_matrix(mutated, self.md)

        for target_id, index in (
            (seed["id"], 7),
            (gate["id"], 2),
            (hardware["id"], 2),
        ):
            mutated_md = drop_cell(self.md, target_id, index)
            with self.subTest(kind="malformed columns", row=target_id), self.assertRaises(
                AssertionError
            ):
                self.check_matrix(self.data, mutated_md)

    def test_rejects_unearned_verified_claims(self):
        command = "pytest -q tests/catastrophe/test_h7_missing.py::test_missing"
        with self.assertRaisesRegex(AssertionError, "missing or unsafe"):
            self.check_verified(
                "CDDRM-G-H7",
                [("tests/catastrophe/test_h7_missing.py", "test_missing")],
                command,
            )
        with self.assertRaisesRegex(AssertionError, "missing or unsafe"):
            self.check_verified(
                "CDDRM-G-H7",
                [("tests/catastrophe/test_matrix_consistency.py", "test_repository_matrix")],
                "pytest -q tests/catastrophe/test_matrix_consistency.py::test_repository_matrix",
            )

        mutated = copy.deepcopy(self.data)
        target = mutated["seeds"][0]
        target["verification_class"] = "VERIFIED"
        target["hardware_gated"] = False
        target["unverified"] = False
        target["unverified_note"] = None
        rows = unique((row_id, cells) for row_id, cells, _ in markdown_rows(self.md))
        _, sep, notes = rows[target["id"]][-1].partition(";")
        new_flags = "VERIFIED" + (";" + notes if sep else ".")
        mutated_md = rewrite_cell(self.md, target["id"], 7, new_flags)
        with self.subTest(kind="VERIFIED without evidence"), self.assertRaises(AssertionError):
            self.check_matrix(mutated, mutated_md)

        mutated = copy.deepcopy(self.data)
        mutated["hardware_gated_register"][0]["status"] = "HARDWARE_GATED"
        with self.subTest(kind="hardware marked verified"), self.assertRaises(AssertionError):
            self.check_matrix(mutated, self.md)


if __name__ == "__main__":
    unittest.main()
