#!/usr/bin/env python3
"""Unit/integration-lite tests for tools/qat-vm (stdlib unittest; QEMU only for overlay test).

Run:
    python -m unittest discover -s tools/qat-vm -p "test_qat_vm.py" -v
    python tools/qat-vm/test_qat_vm.py -v

The real two-boot VM proof is executed by:
    python tools/qat-vm/qat_vm.py run --demo
and its signed output lives in tools/qat-vm/evidence/.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import qat_vm as q  # noqa: E402


def copy_bundle(src_dir: Path, dst_dir: Path) -> Path:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name in ("receipt.json", "serial_summary.txt", "qat-vm-public.pem"):
        shutil.copyfile(src_dir / name, dst_dir / name)
    return dst_dir / "receipt.json"


class CanonicalReceiptTests(unittest.TestCase):
    def test_canonical_json_is_sorted_compact_utf8(self) -> None:
        obj = {"b": [1, 2, {"z": "ü", "a": True}], "a": None}
        expected = b'{"a":null,"b":[1,2,{"a":true,"z":"\xc3\xbc"}]}'
        self.assertEqual(q.canonical_json_bytes(obj), expected)

    def test_canonical_json_ignores_object_insertion_order(self) -> None:
        one = {"run_id": "x", "nested": {"b": 2, "a": 1}, "list": [{"y": 1, "x": 2}]}
        two = {"list": [{"x": 2, "y": 1}], "nested": {"a": 1, "b": 2}, "run_id": "x"}
        self.assertEqual(q.canonical_json_bytes(one), q.canonical_json_bytes(two))
        self.assertEqual(
            q.canonical_json_bytes(one),
            b'{"list":[{"x":2,"y":1}],"nested":{"a":1,"b":2},"run_id":"x"}',
        )

    def test_bool_and_int_are_distinct_in_canonical_json(self) -> None:
        self.assertNotEqual(q.canonical_json_bytes({"v": True}), q.canonical_json_bytes({"v": 1}))

    def test_canonical_json_rejects_nan(self) -> None:
        with self.assertRaises(ValueError):
            q.canonical_json_bytes({"v": float("nan")})

    def test_companion_summary_name_keeps_standard_and_separates_custom_stems(self) -> None:
        self.assertEqual(q.companion_summary_name("a/b/receipt.json"), "serial_summary.txt")
        self.assertEqual(q.companion_summary_name("a/keep-receipt.json"), "keep-receipt.serial_summary.txt")
        self.assertEqual(q.companion_summary_name("rollback-receipt.json"), "rollback-receipt.serial_summary.txt")


class ProbeParserTests(unittest.TestCase):
    def test_passing_fixture(self) -> None:
        result = q.parse_probe_output(q.render_probe_fixture())
        self.assertTrue(result["passed"])
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["parsed"]["netns_ifaces"], "lo")
        self.assertEqual(result["parsed"]["netns_only_lo"], 1)
        self.assertEqual(result["parsed"]["netns_local_tcp"], 1)
        self.assertEqual(result["parsed"]["netns_external_tcp_1_1_1_1_443"], 0)
        self.assertEqual(result["parsed"]["netns_external_dns_example_com"], 0)
        self.assertTrue(all(result["checks"].values()))

    def test_crlf_ansi_and_prompt_noise_are_stripped(self) -> None:
        noisy = (
            "__QAT_SH__ \x1b[6n noise\r\n"
            + q.render_probe_fixture().replace("\n", "\r\n")
            + "\r\n__QAT_SH__ trailing\x1b[0m\r\n"
        )
        result = q.parse_probe_output(noisy)
        self.assertTrue(result["passed"])
        self.assertNotIn("\r", result["raw_output"])
        self.assertNotIn("\x1b", result["raw_output"])
        self.assertTrue(result["raw_output"].startswith("QAT_NETNS_PROBE_BEGIN\n"))
        self.assertTrue(result["raw_output"].endswith("\nQAT_NETNS_PROBE_END"))

    def test_external_tcp_success_fails(self) -> None:
        result = q.parse_probe_output(
            q.render_probe_fixture(
                netns_external_tcp_1_1_1_1_443=1,
                probe_ok=0,
                probe_error="external_tcp_unexpectedly_succeeded",
            )
        )
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["external_tcp_blocked"])

    def test_external_dns_success_fails(self) -> None:
        result = q.parse_probe_output(
            q.render_probe_fixture(
                netns_external_dns_example_com=1,
                probe_ok=0,
                probe_error="external_dns_unexpectedly_succeeded",
            )
        )
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["external_dns_blocked"])

    def test_extra_interface_fails_even_if_flag_claims_only_lo(self) -> None:
        result = q.parse_probe_output(
            q.render_probe_fixture(netns_ifaces="eth0,lo", netns_only_lo=1)
        )
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["netns_ifaces_lo"])

    def test_loopback_not_up_or_tcp_failed(self) -> None:
        no_up = q.parse_probe_output(q.render_probe_fixture(netns_lo_up=0, probe_ok=0, probe_error="loopback_not_up"))
        no_tcp = q.parse_probe_output(q.render_probe_fixture(netns_local_tcp=0, probe_ok=0, probe_error="loopback_tcp_failed"))
        bad_payload = q.parse_probe_output(q.render_probe_fixture(netns_loopback_payload="WRONG"))
        self.assertFalse(no_up["passed"])
        self.assertFalse(no_tcp["passed"])
        self.assertFalse(bad_payload["passed"])
        self.assertFalse(bad_payload["checks"]["loopback_payload_ok"])

    def test_missing_line_fails(self) -> None:
        text = q.render_probe_fixture()
        text = "\n".join(line for line in text.splitlines() if not line.startswith("netns_external_dns_example_com="))
        result = q.parse_probe_output(text)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["external_dns_blocked"])

    def test_duplicate_key_is_rejected(self) -> None:
        text = q.render_probe_fixture().replace(
            "netns_only_lo=1", "netns_only_lo=1\nnetns_only_lo=0"
        )
        result = q.parse_probe_output(text)
        self.assertFalse(result["passed"])
        self.assertTrue(any("duplicate key" in err for err in result["errors"]))

    def test_malformed_line_is_rejected(self) -> None:
        text = q.render_probe_fixture().replace("probe_version=1", "this line has no equals")
        result = q.parse_probe_output(text)
        self.assertFalse(result["passed"])
        self.assertTrue(any("without '='" in err for err in result["errors"]))

    def test_non_root_failure_block_fails(self) -> None:
        text = "\n".join(
            [
                "QAT_NETNS_PROBE_BEGIN",
                "probe_version=1",
                "probe_ok=0",
                "probe_error=must_run_as_root",
                "QAT_NETNS_PROBE_END",
            ]
        )
        result = q.parse_probe_output(text)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["probe_ok_1"])
        self.assertFalse(result["checks"]["probe_error_none"])

    def test_missing_markers_raise(self) -> None:
        with self.assertRaises(q.QatVmError):
            q.parse_probe_output("just boot noise\nno probe here")


class Sha256Tests(unittest.TestCase):
    def test_file_digest_match_and_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qat-vm-sha-") as td:
            p = Path(td) / "data.bin"
            p.write_bytes(b"qat-vm sha256 test\n")
            good = q.sha256_bytes(p.read_bytes())
            info = q.verify_sha256_file(p, good, "data")
            self.assertTrue(info["verified"])
            self.assertEqual(info["actual_sha256"], good)
            with self.assertRaises(q.QatVmError):
                q.verify_sha256_file(p, "0" * 64, "data")
            with self.assertRaises(q.QatVmError):
                q.verify_sha256_file(Path(td) / "missing.bin", good, "data")

    def test_pinned_alpine_constants_shape(self) -> None:
        self.assertRegex(q.ALPINE_IMAGE["sha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(q.ALPINE_IMAGE["url"].endswith(q.ALPINE_IMAGE["file_name"]))
        self.assertIn("alpine/v3.20", q.ALPINE_IMAGE["url"])
        self.assertGreater(q.ALPINE_IMAGE["size_bytes"], 50_000_000)

    def test_ensure_guest_image_verifies_digest_and_size(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qat-vm-img-") as td:
            fake = Path(td) / "fake.iso"
            payload = b"fake Alpine ISO bytes for digest test\n"
            fake.write_bytes(payload)
            pinned = {
                **q.ALPINE_IMAGE,
                "file_name": "fake.iso",
                "sha256": q.sha256_bytes(payload),
                "size_bytes": len(payload),
            }
            path, info = q.ensure_guest_image(Path(td), image_path=str(fake), pinned=pinned)
            self.assertEqual(path, fake.resolve())
            self.assertTrue(info["sha256_verified"])
            self.assertEqual(info["observed_sha256"], pinned["sha256"])

            bad = {**pinned, "sha256": "0" * 64}
            with self.assertRaises(q.QatVmError):
                q.ensure_guest_image(Path(td), image_path=str(fake), pinned=bad)

            bad_size = {**pinned, "size_bytes": len(payload) + 1}
            with self.assertRaises(q.QatVmError):
                q.ensure_guest_image(Path(td), image_path=str(fake), pinned=bad_size)


class Fat16AndOverlayTests(unittest.TestCase):
    def test_fat16_image_roundtrip_two_files_and_deterministic(self) -> None:
        big = bytes((i % 251 for i in range(5000)))  # spans 3 clusters of 2048 bytes
        files = {
            q.BASELINE_FILENAME: q.BASELINE_CONTENT,
            "SECOND.BIN": big,
        }
        img1 = q.build_fat16_image(files)
        img2 = q.build_fat16_image(files)
        self.assertEqual(img1, img2)
        self.assertEqual(len(img1), 16 * 1024 * 1024)
        self.assertEqual(img1[510:512], b"\x55\xaa")
        self.assertEqual(q.read_fat16_file(img1, q.BASELINE_FILENAME), q.BASELINE_CONTENT)
        self.assertEqual(q.read_fat16_file(img1, "SECOND.BIN"), big)
        # FAT1 and FAT2 are identical copies.
        self.assertEqual(img1[512 : 512 + 32 * 512], img1[512 + 32 * 512 : 512 + 64 * 512])

    def test_fat16_rejects_bad_names(self) -> None:
        with self.assertRaises(q.QatVmError):
            q.build_fat16_image({"TOOLONGNAME.TXT": b"x"})
        with self.assertRaises(q.QatVmError):
            q.build_fat16_image({"NOEXT": b"x"})

    def test_qcow2_overlay_real_qemu_img_path(self) -> None:
        try:
            qemu = q.find_qemu()
            qemu_img = q.find_qemu_img(qemu)
        except q.QatVmError as exc:
            self.skipTest(f"QEMU/qemu-img not installed: {exc}")
        with tempfile.TemporaryDirectory(prefix="qat-vm-overlay-") as td:
            run_dir = Path(td)
            (run_dir / "base.raw").write_bytes(
                q.build_fat16_image({q.BASELINE_FILENAME: q.BASELINE_CONTENT})
            )
            res = q.run_external(
                [qemu_img, "convert", "-f", "raw", "-O", "qcow2", "base.raw", "base.qcow2"],
                cwd=run_dir,
                timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            base_sha = q.sha256_file(run_dir / "base.qcow2")

            ov1 = q.make_qcow2_overlay(qemu_img, run_dir, "base.qcow2", "overlay-boot1.qcow2")
            self.assertTrue(ov1["path"].is_file())
            self.assertTrue(ov1["backing_ok"], ov1["info"])
            self.assertEqual(ov1["info"]["format"], "qcow2")
            self.assertEqual(ov1["info"]["virtual-size"], 16 * 1024 * 1024)
            self.assertEqual(Path(str(ov1["info"]["backing-filename"]).replace("\\", "/")).name, "base.qcow2")
            self.assertEqual(ov1["sha256_before"], q.sha256_file(ov1["path"]))
            chk = q.qemu_img_check(qemu_img, ov1["path"])
            self.assertTrue(chk["ok"], chk)

            ov2 = q.make_qcow2_overlay(qemu_img, run_dir, "base.qcow2", "overlay-boot2.qcow2")
            self.assertTrue(ov2["backing_ok"], ov2["info"])
            self.assertNotEqual(ov1["path"], ov2["path"])
            self.assertEqual(q.sha256_file(run_dir / "base.qcow2"), base_sha)
            self.assertEqual(ov1["sha256_before"], ov2["sha256_before"])

    def test_persistent_overlay_keep_copy_then_rollback_remove(self) -> None:
        try:
            qemu = q.find_qemu()
            qemu_img = q.find_qemu_img(qemu)
        except q.QatVmError as exc:
            self.skipTest(f"QEMU/qemu-img not installed: {exc}")
        with tempfile.TemporaryDirectory(prefix="qat-vm-persistent-") as td:
            run_dir = Path(td) / "run"
            run_dir.mkdir()
            (run_dir / "base.raw").write_bytes(
                q.build_fat16_image({q.BASELINE_FILENAME: q.BASELINE_CONTENT})
            )
            res = q.run_external(
                [qemu_img, "convert", "-f", "raw", "-O", "qcow2", "base.raw", "base.qcow2"],
                cwd=run_dir,
                timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            ov = q.make_qcow2_overlay(qemu_img, run_dir, "base.qcow2", "overlay-boot1.qcow2")
            persistent_dir = Path(td) / "persistent"
            kept = q.keep_persistent_overlay(
                qemu_img, run_dir / "base.qcow2", ov["path"], persistent_dir
            )
            self.assertTrue(kept["kept"])
            self.assertTrue(kept["backing_ok"], kept)
            self.assertTrue(kept["qemu_img_check"]["ok"], kept["qemu_img_check"])
            self.assertEqual(kept["overlay_sha256"], q.sha256_file(persistent_dir / "overlay.qcow2"))
            self.assertEqual(kept["overlay_sha256"], ov["sha256_before"])
            self.assertTrue((persistent_dir / "base.qcow2").is_file())

            removed = q.remove_persistent_overlay(persistent_dir)
            self.assertTrue(removed["existed"])
            self.assertTrue(removed["removed"])
            self.assertEqual(removed["sha256_removed"], kept["overlay_sha256"])
            self.assertFalse((persistent_dir / "overlay.qcow2").exists())
            again = q.remove_persistent_overlay(persistent_dir)
            self.assertFalse(again["existed"])
            self.assertFalse(again["removed"])


class RollbackLogicTests(unittest.TestCase):
    def setUp(self) -> None:
        self.valid = {
            "base_sha_before": "a" * 64,
            "base_sha_boot1": "a" * 64,
            "base_sha_boot2": "a" * 64,
            "baseline_text": q.BASELINE_CONTENT.decode(),
            "boot1_before": q.BASELINE_CONTENT.decode(),
            "boot1_after": q.BASELINE_CONTENT.decode() + q.MUTATION_LINE + "\n",
            "boot2_content": q.BASELINE_CONTENT.decode(),
            "overlay1_sha_before": "b" * 64,
            "overlay1_sha_after": "c" * 64,
            "overlay1_check_ok": True,
            "overlay1_discarded": True,
            "overlay1_unmounted": True,
            "overlay2_check_ok": True,
            "overlay2_discarded": True,
            "overlay2_unmounted": True,
            "boot1_mounted": True,
            "boot2_mounted": True,
            "boot2_fresh_overlay": True,
            "boot2_backing_verified": True,
        }

    def test_accepts_complete_rollback_evidence(self) -> None:
        result = q.evaluate_rollback(**self.valid)
        self.assertTrue(result["verified"], result["checks"])
        self.assertTrue(all(result["checks"].values()))

    def test_rejects_mutation_leaking_into_boot2(self) -> None:
        result = q.evaluate_rollback(**{**self.valid, "boot2_content": self.valid["boot1_after"]})
        self.assertFalse(result["verified"])
        self.assertFalse(result["checks"]["boot2_matches_original"])
        self.assertFalse(result["checks"]["boot2_mutation_absent"])

    def test_rejects_changed_base(self) -> None:
        self.assertFalse(q.evaluate_rollback(**{**self.valid, "base_sha_boot1": "f" * 64})["verified"])
        self.assertFalse(q.evaluate_rollback(**{**self.valid, "base_sha_boot2": "f" * 64})["verified"])

    def test_rejects_kept_overlay_and_unchanged_overlay(self) -> None:
        self.assertFalse(q.evaluate_rollback(**{**self.valid, "overlay1_discarded": False})["verified"])
        self.assertFalse(q.evaluate_rollback(**{**self.valid, "overlay1_sha_after": "b" * 64})["verified"])

    def test_rejects_unclean_unmount_or_bad_check(self) -> None:
        self.assertFalse(q.evaluate_rollback(**{**self.valid, "overlay1_unmounted": False})["verified"])
        self.assertFalse(q.evaluate_rollback(**{**self.valid, "overlay1_check_ok": False})["verified"])
        self.assertFalse(q.evaluate_rollback(**{**self.valid, "boot2_backing_verified": False})["verified"])


class AcceleratorOrderTests(unittest.TestCase):
    def test_auto_tries_whpx_before_tcg(self) -> None:
        cands = q.accelerator_candidates("auto")
        names = [c["variant"] for c in cands]
        self.assertEqual(names[0], "whpx-default")
        self.assertIn("whpx-cpu-max", names)
        self.assertIn("tcg-thread-multi-cpu-max", names)
        first_tcg = next(i for i, c in enumerate(cands) if c["accelerator"] == "tcg")
        last_whpx = max(i for i, c in enumerate(cands) if c["accelerator"] == "whpx")
        self.assertLess(last_whpx, first_tcg)
        self.assertTrue(all("-cpu" in c["qemu_args"] for c in cands if c["accelerator"] == "tcg"))
        self.assertIn("tcg,thread=multi", cands[first_tcg]["qemu_args"])

    def test_explicit_modes_are_honored(self) -> None:
        self.assertTrue(all(c["accelerator"] == "whpx" for c in q.accelerator_candidates("whpx")))
        tcg = q.accelerator_candidates("tcg")
        self.assertTrue(all(c["accelerator"] == "tcg" for c in tcg))
        self.assertEqual(len(tcg), 2)


class ReceiptVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory(prefix="qat-vm-tests-")
        cls.tmp = Path(cls._td.name)
        cls.keys = q.ensure_signing_key(cls.tmp / "keys")
        cls.bundle = cls.tmp / "base-bundle"
        cls.receipt_path = q.write_fixture_bundle(cls.bundle, cls.keys)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def _fresh_bundle(self, name: str) -> Path:
        target = self.tmp / name
        if target.exists():
            shutil.rmtree(target)
        return copy_bundle(self.bundle, target)

    def _write_tampered(self, receipt_path: Path, data: dict) -> None:
        receipt_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def test_fixture_receipt_verifies_with_adjacent_pinned_key(self) -> None:
        res = q.verify_receipt(self.receipt_path)
        self.assertTrue(res["verified"], {k: v for k, v in res["checks"].items() if v["ok"] is not True})
        self.assertEqual(res["key_source"], "adjacent-pinned")
        self.assertEqual(res["key_id"], self.keys["key_id"])
        for required in (
            "signature_valid",
            "signature_payload_sha256",
            "transcript_sha256",
            "probe_output_sha256",
            "probe_parse_matches",
            "probe_gate_passed",
            "rollback_consistency",
            "serial_summary_sha256",
        ):
            self.assertIs(res["checks"][required]["ok"], True, required)
        # Optional raw logs and ISO are not present for the fixture -> skipped, not failed.
        self.assertIsNone(res["checks"]["serial_boot1_raw_sha256"]["ok"])
        self.assertIsNone(res["checks"]["serial_boot2_raw_sha256"]["ok"])

    def test_reformatted_reordered_receipt_still_verifies(self) -> None:
        rp = self._fresh_bundle("reordered")
        data = json.loads(rp.read_text(encoding="utf-8"))
        reordered = {k: data[k] for k in reversed(list(data.keys()))}
        rp.write_text(json.dumps(reordered, indent=4, ensure_ascii=True) + "\r\n", encoding="utf-8")
        res = q.verify_receipt(rp)
        self.assertTrue(res["verified"], {k: v for k, v in res["checks"].items() if v["ok"] is not True})

    def test_tamper_probe_bool_rejected(self) -> None:
        rp = self._fresh_bundle("tamper-probe-bool")
        data = json.loads(rp.read_text(encoding="utf-8"))
        data["guest_probe"]["parsed"]["netns_only_lo"] = 0
        self._write_tampered(rp, data)
        res = q.verify_receipt(rp)
        self.assertFalse(res["verified"])
        self.assertIs(res["checks"]["signature_valid"]["ok"], False)
        self.assertIs(res["checks"]["probe_parse_matches"]["ok"], False)

    def test_tamper_probe_raw_output_rejected(self) -> None:
        rp = self._fresh_bundle("tamper-probe-raw")
        data = json.loads(rp.read_text(encoding="utf-8"))
        data["guest_probe"]["raw_output"] = data["guest_probe"]["raw_output"].replace(
            "netns_external_tcp_1_1_1_1_443=0", "netns_external_tcp_1_1_1_1_443=1"
        )
        self._write_tampered(rp, data)
        res = q.verify_receipt(rp)
        self.assertFalse(res["verified"])
        self.assertIs(res["checks"]["probe_output_sha256"]["ok"], False)
        self.assertIs(res["checks"]["probe_gate_passed"]["ok"], False)

    def test_tamper_transcript_rejected(self) -> None:
        rp = self._fresh_bundle("tamper-transcript")
        data = json.loads(rp.read_text(encoding="utf-8"))
        data["transcript"][0]["output"] = "tampered guest output"
        self._write_tampered(rp, data)
        res = q.verify_receipt(rp)
        self.assertFalse(res["verified"])
        self.assertIs(res["checks"]["signature_valid"]["ok"], False)
        self.assertIs(res["checks"]["transcript_sha256"]["ok"], False)

    def test_tamper_cmdline_rejected(self) -> None:
        rp = self._fresh_bundle("tamper-cmdline")
        data = json.loads(rp.read_text(encoding="utf-8"))
        data["cmdline"].extend(["-nic", "user,hostfwd=tcp::2222-:22"])
        self._write_tampered(rp, data)
        res = q.verify_receipt(rp)
        self.assertFalse(res["verified"])
        self.assertIs(res["checks"]["signature_valid"]["ok"], False)

    def test_tamper_signature_rejected(self) -> None:
        rp = self._fresh_bundle("tamper-signature")
        data = json.loads(rp.read_text(encoding="utf-8"))
        sig = data["signature"]["signature_b64"]
        data["signature"]["signature_b64"] = ("B" if sig[0] != "B" else "C") + sig[1:]
        self._write_tampered(rp, data)
        res = q.verify_receipt(rp)
        self.assertFalse(res["verified"])
        self.assertIs(res["checks"]["signature_valid"]["ok"], False)

    def test_tamper_rollback_rejected(self) -> None:
        rp = self._fresh_bundle("tamper-rollback")
        data = json.loads(rp.read_text(encoding="utf-8"))
        data["snapshot"]["boots"][1]["content"] = (
            q.BASELINE_CONTENT.decode() + q.MUTATION_LINE + "\n"
        )
        self._write_tampered(rp, data)
        res = q.verify_receipt(rp)
        self.assertFalse(res["verified"])
        self.assertIs(res["checks"]["signature_valid"]["ok"], False)
        self.assertIs(res["checks"]["rollback_consistency"]["ok"], False)

    def test_tamper_or_missing_summary_rejected(self) -> None:
        rp = self._fresh_bundle("tamper-summary")
        (rp.parent / "serial_summary.txt").write_bytes(b"tampered summary\n")
        res = q.verify_receipt(rp)
        self.assertFalse(res["verified"])
        self.assertIs(res["checks"]["serial_summary_sha256"]["ok"], False)

        rp2 = self._fresh_bundle("missing-summary")
        (rp2.parent / "serial_summary.txt").unlink()
        res2 = q.verify_receipt(rp2)
        self.assertFalse(res2["verified"])
        self.assertIs(res2["checks"]["serial_summary_sha256"]["ok"], False)

    def test_wrong_pinned_or_explicit_public_key_rejected(self) -> None:
        other = q.ensure_signing_key(self.tmp / "other-keys")
        rp = self._fresh_bundle("wrong-pin")
        (rp.parent / "qat-vm-public.pem").write_text(other["public_key_pem"], encoding="utf-8")
        res = q.verify_receipt(rp)
        self.assertFalse(res["verified"])
        self.assertIs(res["checks"]["signature_pinned_key_matches_embedded"]["ok"], False)
        self.assertIs(res["checks"]["signature_valid"]["ok"], False)

        rp2 = self._fresh_bundle("explicit-key")
        good = q.verify_receipt(rp2, public_key_path=self.bundle / "qat-vm-public.pem")
        self.assertTrue(good["verified"])
        self.assertEqual(good["key_source"], "explicit-public-key")
        bad = q.verify_receipt(rp2, public_key_path=self.tmp / "other-keys" / "qat-vm-public.pem")
        self.assertFalse(bad["verified"])

    def test_embedded_key_verify_is_flagged_self_consistent(self) -> None:
        rp = self._fresh_bundle("embedded-only")
        (rp.parent / "qat-vm-public.pem").unlink()
        res = q.verify_receipt(rp)
        self.assertTrue(res["verified"])
        self.assertEqual(res["key_source"], "embedded-self-consistent")

    def test_optional_raw_serial_and_image_rehash(self) -> None:
        rp = self._fresh_bundle("optional-artifacts")
        data = json.loads(rp.read_text(encoding="utf-8"))
        raw1 = rp.parent / "boot1.raw"
        raw2 = rp.parent / "boot2.raw"
        fake_img = rp.parent / "fake.iso"
        raw1.write_bytes(b"boot 1 raw serial bytes\n")
        raw2.write_bytes(b"second boot raw serial bytes\n")
        fake_img.write_bytes(b"fake image payload for optional --image rehash\n")
        data["serial"]["boot1"] = {"sha256": q.sha256_file(raw1), "bytes": raw1.stat().st_size}
        data["serial"]["boot2"] = {"sha256": q.sha256_file(raw2), "bytes": raw2.stat().st_size}
        data["guest_image"]["pinned_sha256"] = q.sha256_file(fake_img)
        data["guest_image"]["observed_sha256"] = q.sha256_file(fake_img)
        data["guest_image"]["size_bytes"] = fake_img.stat().st_size
        unsigned = {k: v for k, v in data.items() if k != "signature"}
        signed = q.sign_unsigned_receipt(unsigned, self.keys)
        self._write_tampered(rp, signed)

        res = q.verify_receipt(
            rp, serial_log_path=raw1, serial_log_boot2_path=raw2, image_path=fake_img
        )
        self.assertTrue(res["verified"], {k: v for k, v in res["checks"].items() if v["ok"] is not True})
        self.assertIs(res["checks"]["serial_boot1_raw_sha256"]["ok"], True)
        self.assertIs(res["checks"]["serial_boot2_raw_sha256"]["ok"], True)
        self.assertIs(res["checks"]["guest_image_sha256"]["ok"], True)

        fake_img.write_bytes(b"tampered image payload\n")
        res_bad = q.verify_receipt(
            rp, serial_log_path=raw1, serial_log_boot2_path=raw2, image_path=fake_img
        )
        self.assertFalse(res_bad["verified"])
        self.assertIs(res_bad["checks"]["guest_image_sha256"]["ok"], False)

        raw2.write_bytes(b"tampered raw serial\n")
        res_bad2 = q.verify_receipt(rp, serial_log_path=raw1, serial_log_boot2_path=raw2)
        self.assertFalse(res_bad2["verified"])
        self.assertIs(res_bad2["checks"]["serial_boot2_raw_sha256"]["ok"], False)

    def test_builtin_selftest_checks_all_pass(self) -> None:
        results = q._selftest_checks()  # noqa: SLF001 - intentionally exercising built-in self-test
        failed = [(name, detail) for name, ok, detail in results if not ok]
        self.assertEqual(failed, [])
        self.assertGreaterEqual(len(results), 20)


if __name__ == "__main__":
    unittest.main(verbosity=2)
