"""SEF 1.0 validation, canonical hash, import, correlation and board tests."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.import_sef import run_import
from watchpost import sef
from watchpost.aggregate import build
from watchpost.sef import (
    canonical_bytes,
    correlate_record,
    empty_report,
    parse_json,
    record_sha256,
    validate_record,
)

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"

EXAMPLES = {
    'exploitgraph-assess.json': json.loads('{"schema_version":"1.0","record_id":"exploitgraph-assess-8f4c2e19a0b3","project":"exploitgraph","analysis":{"engine":"exploitgraph-assess","engine_version":"0.4.0","timestamp":"2026-12-15T21:00:00Z","config":{"matching":"ecosystem-aware-package-and-osv-version-range","reachability":"package-level"}},"subject":{"type":"sbom","name":"sbom.cdx.json","format":"CycloneDX-1.5","sha256":"94f5e8c103a742b9d0165c8e3f21a47089bcde0123456789abcdef0123456789"},"findings":[{"rule_id":"EG-REACH-001","title":"Vulnerable package is in a service inventory","severity":"high","confidence":0.4,"status":"requires_review","evidence":["ev-0001","ev-0002"]}],"evidence":[{"id":"ev-0001","type":"artifact","location":"examples/sbom.cdx.json","description":"CycloneDX SBOM read offline.","sha256":"94f5e8c103a742b9d0165c8e3f21a47089bcde0123456789abcdef0123456789"},{"id":"ev-0002","type":"package","location":"pkg:pypi/requests@2.31.0","description":"GHSA-9wx4-h78v-vm56: requests 2.31.0; services: api"}],"limitations":["Reachability is package-level, not function-level: no exploit attempt was made."],"reproduction":{"command":"exploit-graph assess --sbom examples/sbom.cdx.json --osv examples/osv.json --services examples/services.json --record assess.sef.json"}}'),
    'firmware-sentinel-lineage.json': json.loads('{"schema_version":"1.0","record_id":"firmware-sentinel-demo-0001","project":"firmware-sentinel","analysis":{"engine":"firmware-sentinel-lineage","engine_version":"0.1.0","timestamp":"2026-11-28T21:15:00Z","environment_hash":"da7783193843bcc52232bbd97647c384ffc951ff21de23a1de2dae40021eed99","config":{"extractors":["binwalk","unblob"],"sbom":"cyclonedx-1.5"}},"subject":{"type":"artifact-pair","name":"Device Model A firmware 1.0 to 1.1","components":[{"role":"before","sha256":"eb77347e29dad13511c78b8d5fd721b2b8d0dfe07e5195f036a61a138ecf3d1b","name":"model-a-1.0.bin","format":"squashfs","size_bytes":33554432},{"role":"after","sha256":"cd1cbfcdbd8cecd19ee89d70f498c8097105f865bc5aea8564c1b4def1ce081d","name":"model-a-1.1.bin","format":"squashfs","size_bytes":34078720}]},"findings":[{"rule_id":"FS-LIN-001","title":"OpenSSL jumped from 1.1.1 to 3.0.13 between releases","severity":"info","confidence":0.95,"status":"confirmed","description":"Package inventory shows libssl 1.1.1w in the before image and 3.0.13 in the after image.","evidence":["ev-0001"],"details":{"package":"libssl","before":"1.1.1w","after":"3.0.13"}},{"rule_id":"FS-TRUST-004","title":"New embedded certificate added and signature chain changed","severity":"high","confidence":0.6,"status":"requires_review","description":"The after image carries one certificate that is absent from the before image. The firmware signature block also changed shape. Vendor confirmation is needed before calling this an intended rotation.","evidence":["ev-0002","ev-0003"],"details":{"certificate_count_before":3,"certificate_count_after":4,"signature_block_changed":true}}],"evidence":[{"id":"ev-0001","type":"package","location":"rootfs/usr/lib/libssl.so.3","description":"CycloneDX component libssl@3.0.13 found in the after image only."},{"id":"ev-0002","type":"certificate","location":"rootfs/etc/ssl/certs/vendor-ota.pem","description":"Certificate with subject CN=vendor-ota, valid 2026-10-01 to 2031-09-29, absent from the before image."},{"id":"ev-0003","type":"binary_offset","location":"0x40","description":"Footer signature header changed from 2 entries to 3 entries; the signing key id is unchanged."}],"limitations":["Extraction ran offline on two images; the device was not booted.","Certificate trust was not chained to a vendor root; that needs the vendor\'s published root list.","The signature block change is observed, not verified: no public key check was possible."],"reproduction":{"command":"firmware-sentinel lineage model-a-1.0.bin model-a-1.1.bin --sbom cyclonedx --json","inputs":["model-a-1.0.bin","model-a-1.1.bin"],"runtime_seconds":96},"details":{"lineage_node":"Device Model A / 1.1","untested":["boot-chain","otp-fuses","runtime-services"]}}'),
    'hardware-trust-device.json': json.loads('{"schema_version":"1.0","record_id":"hardware-trust-demo-0001","project":"hardware-trust","analysis":{"engine":"hardware-trust-audit","engine_version":"0.1.0","timestamp":"2026-11-28T21:25:00Z","environment_hash":"da7783193843bcc52232bbd97647c384ffc951ff21de23a1de2dae40021eed99","config":{"collectors":["efi","secure-boot","tpm2","dmidecode"],"write":false}},"subject":{"type":"device","sha256":"7d1f078e9892ae162b260a8f3ca6f0a2dd5949ca4b4ead56979ce6c87b0ece4d","name":"workstation-01","format":"linux-host"},"findings":[{"rule_id":"HT-BOOT-001","title":"Secure Boot is enabled but the platform key is a vendor default","severity":"medium","confidence":0.8,"status":"requires_review","description":"Secure Boot is on and the boot chain is measured. The enrolled PK is the motherboard vendor key, so an attacker with the vendor\'s signed shim can boot a different loader. Whether that matters depends on the threat model.","evidence":["ev-0001","ev-0002"],"details":{"secure_boot":true,"setup_mode":false,"pk_source":"vendor-default","sbctl_enrolled":false}},{"rule_id":"HT-TPM-002","title":"TPM present, PCR 7 and PCR 14 values recorded for baseline","severity":"info","confidence":0.95,"status":"confirmed","description":"TPM 2.0 is present and readable without a password. PCR values were recorded as the first baseline. No policy binds disk encryption to these PCRs yet.","evidence":["ev-0003"],"details":{"tpm_version":"2.0","pcr_bank":"sha256","pcr_recorded":[0,4,7,14]}}],"evidence":[{"id":"ev-0001","type":"config","location":"/sys/firmware/efi/efivars/SecureBoot-*","description":"SecureBoot variable value 1, SetupMode 0."},{"id":"ev-0002","type":"certificate","location":"efivar PK","description":"Platform key subject CN=AMI Test PK, matching the vendor default key list."},{"id":"ev-0003","type":"log","location":"tpm2_pcrread sha256:0,4,7,14","description":"PCR digest values captured read-only at 2026-11-28T21:24Z."}],"limitations":["Read-only collection. No boot was interrupted and no measurement was replayed.","PCR values are a single baseline; no comparison across boots yet.","SPI flash contents and debug port exposure were not inspected.","A vendor-default PK is not by itself a vulnerability; the impact depends on the threat model."],"reproduction":{"command":"sudo hardware-trust audit --json --record out/host.sef.json","inputs":["/sys/firmware/efi","/dev/tpmrm0"],"runtime_seconds":4},"details":{"bundle_sha256_note":"subject.sha256 is the hash of the collected evidence bundle, not of the machine"}}'),
    'malcap-behavior.json': json.loads('{"schema_version":"1.0","record_id":"malcap-demo-0001","project":"malcap","analysis":{"engine":"malcap-behavior","engine_version":"0.1.0","timestamp":"2026-11-28T21:05:00Z","environment_hash":"da7783193843bcc52232bbd97647c384ffc951ff21de23a1de2dae40021eed99","config":{"telemetry":["process","file","network"],"ruleset":"malcap-core-2026.11"}},"subject":{"type":"binary","sha256":"558c8fabd6b91857c0b2de75ea68b40b2595d57eb0d99d67930267c059361c61","name":"case-0001.bin","format":"ELF","size_bytes":17408},"findings":[{"rule_id":"MC-BEH-014","title":"Process writes a copy of itself outside the run directory","severity":"high","confidence":0.85,"status":"confirmed","description":"The subject opened its own executable, wrote 17408 bytes to a second path, and set the executable bit. The second path is outside the analysis run directory.","evidence":["ev-0001","ev-0002"],"mitre_attack":["T1036.005"],"details":{"process_tree":["case-0001.bin (pid 1204)","cp (pid 1205)"],"written_path":"run/tmp/stage2.bin"}}],"evidence":[{"id":"ev-0001","type":"event","location":"telemetry/process.jsonl:14","description":"execve of case-0001.bin, parent shell, uid 1000."},{"id":"ev-0002","type":"telemetry","location":"telemetry/file.jsonl:57","description":"openat write on run/tmp/stage2.bin, 17408 bytes, mode set to 0755."}],"limitations":["One run only, no repeat to measure variance.","Network namespace was offline; network behavior was not observed.","The artifact is a synthetic fixture built for the benchmark, not a real sample."],"reproduction":{"command":"malcap run --case case-0001 --record runs/case-0001.sef.json","inputs":["datasets/artifacts/case-0001.bin"],"runtime_seconds":6},"details":{"dataset":"malcap-behavior-v0","case_id":"case-0001"}}'),
    'rule-validation.json': json.loads('{"schema_version":"1.0","record_id":"rule-validation-demo-0001","project":"rule-validation","analysis":{"engine":"rule-validation-runner","engine_version":"0.1.0","timestamp":"2026-11-28T21:20:00Z","environment_hash":"da7783193843bcc52232bbd97647c384ffc951ff21de23a1de2dae40021eed99","config":{"rules":["sigma/linux/process_creation/proc_creation_lnx_susp_shell.yml"],"cases":12,"engine_backend":"fixture-evaluator"}},"subject":{"type":"telemetry","sha256":"ed4f8ca6eb5ccf448af898b52db0c5e9e345fc2b6bcefd77ebc4fcfe4ebfbc89","name":"rule-validation-demo-corpus","format":"jsonl","size_bytes":48127},"findings":[{"rule_id":"RV-FP-001","title":"Rule fires on a benign case: cron wrapper starts a shell","severity":"medium","confidence":0.9,"status":"confirmed","description":"The rule matches a benign scheduled maintenance wrapper that runs sh -c. The negative case exists to catch exactly this pattern. The rule needs a parent or user condition.","evidence":["ev-0001","ev-0002"],"details":{"case_id":"case-0009","case_kind":"benign","rule_id":"proc_creation_lnx_susp_shell","expected":"no detection","observed":"detection"}},{"rule_id":"RV-FN-002","title":"Rule misses a positive case: shell spawned with a renamed argv[0]","severity":"medium","confidence":0.8,"status":"confirmed","description":"The positive case renames the shell binary. The rule keys on image name, so it does not match. Coverage gap recorded, not repaired in this run.","evidence":["ev-0003"],"details":{"case_id":"case-0007","case_kind":"synthetic-malicious","rule_id":"proc_creation_lnx_susp_shell","expected":"detection","observed":"no detection"}}],"evidence":[{"id":"ev-0001","type":"rule","location":"sigma/linux/process_creation/proc_creation_lnx_susp_shell.yml","description":"Rule as tested, image-endswith sh/bash/zsh, no parent condition."},{"id":"ev-0002","type":"telemetry","location":"cases/case-0009/events.jsonl:2","description":"Benign case: cron runs maintenance.sh, which spawns /bin/sh -c \'rotate logs\'."},{"id":"ev-0003","type":"telemetry","location":"cases/case-0007/events.jsonl:4","description":"Positive case: exec of /tmp/.cache/kworker with argv[0] kworker, shell behavior unchanged."}],"limitations":["Fixture evaluator only: no Windows event log, no live sensor.","12 cases in total; the false-positive rate from this run has no statistical weight.","Rule coverage is reported for one rule family, not for the whole Sigma corpus."],"reproduction":{"command":"rule-validation run --rules rules/ --cases cases/ --report out/summary.json","inputs":["rules/","cases/"],"runtime_seconds":2},"details":{"totals":{"cases":12,"true_positives":4,"false_negatives":1,"true_negatives":6,"false_positives":1},"precision":0.8,"recall":0.8}}'),
    'skills-gate-conformance.json': json.loads('{"schema_version":"1.0","record_id":"skills-gate-demo-0001","project":"skills-gate","analysis":{"engine":"skills-gate-capability","engine_version":"0.1.0","timestamp":"2026-11-28T21:10:00Z","environment_hash":"da7783193843bcc52232bbd97647c384ffc951ff21de23a1de2dae40021eed99","config":{"isolation":"container","capture":["filesystem","process","network"],"attribution":"direct"}},"subject":{"type":"skill","sha256":"d01e2ebbaa448d6956789d61c296e936e86625ce5c9eee9bf9871f1ae0382db8","name":"example-skill","format":"skill-md"},"findings":[{"rule_id":"SG-CAP-001","title":"Skill reads SSH key material while declaring project-only file access","severity":"critical","confidence":0.9,"status":"confirmed","description":"The manifest declares filesystem scope \'project\' and network false. During the fixture run the skill opened a file under the home SSH directory. The event is attributed to the skill process, not to the harness.","evidence":["ev-0001","ev-0002"],"details":{"declared":{"filesystem":["project"],"network":false},"observed":{"filesystem":["project","ssh"],"network":false},"attribution":"direct"}}],"evidence":[{"id":"ev-0001","type":"config","location":"example-skill/capability.yaml:4","description":"Manifest declares filesystem: [project] and network: false."},{"id":"ev-0002","type":"event","location":"capture/fs-events.jsonl:0042","description":"openat read on $HOME/.ssh/id_ed25519 by the skill process, uid 1000, during the skill\'s only exec window."}],"limitations":["One fixture input only; branches that need a network response were not reached.","The run proves the observed action came from the skill process, not that a harness library performed it.","A clean run of this skill would not prove it is safe, only that the tested paths were not taken."],"reproduction":{"command":"skills-gate capability verify example-skill --fixture fixtures/basic --json","inputs":["example-skill/","fixtures/basic/"],"runtime_seconds":11},"details":{"verdict":"non_conformant","violations":[{"type":"filesystem_scope_violation","resource":"ssh","evidence":"ev-0002"}],"untested":["network","tool-calls"]}}'),
}
# END EXAMPLES

ASSETS_CSV = (
    "id,name,kind,criticality,owner,location,software,indicators,tags,cves,source\n"
    "web-01,Web Server 01,server,4,Platform,HQ Rack A,nginx,203.0.113.7|bad.example,web,,test\n"
    "db-01,Database 01,server,5,Platform,HQ Rack B,postgres,198.51.100.9,db,,test\n"
)


def base_record() -> dict:
    return {
        "schema_version": "1.0",
        "record_id": "test-record-0001",
        "project": "watchpost-test",
        "analysis": {
            "engine": "watchpost-sef-test",
            "engine_version": "0.1.0",
            "timestamp": "2026-12-20T12:00:00Z",
        },
        "subject": {
            "type": "file",
            "sha256": "a" * 64,
            "name": "subject.bin",
        },
        "findings": [
            {
                "rule_id": "TEST-001",
                "title": "Test finding title",
                "severity": "medium",
                "confidence": 0.5,
                "status": "confirmed",
                "evidence": ["ev-0001"],
            }
        ],
        "evidence": [
            {
                "id": "ev-0001",
                "type": "artifact",
                "location": "samples/subject.bin",
                "description": "Observed test artifact.",
            }
        ],
        "limitations": ["The fixture ran offline with no network access."],
        "reproduction": {"command": "python3 -m unittest"},
    }


def mutate(change) -> dict:
    record = base_record()
    change(record)
    return record


def errors_for(change) -> str:
    return "\n".join(validate_record(mutate(change)))


def copy_web(root: Path) -> None:
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    for name in ("shell.html", "app.css", "app.js"):
        shutil.copyfile(REPO / "web" / name, web / name)


def make_root(path: str | Path, *, with_assets: bool = True) -> Path:
    root = Path(path)
    feeds = root / "feeds"
    feeds.mkdir(parents=True, exist_ok=True)
    (feeds / "feeds.txt").write_text(
        "news\tSEC NEWS WIRE\trss\thttps://example.invalid/f.xml\t15\n",
        encoding="utf-8",
    )
    (feeds / "checks.txt").write_text(
        "web\tweb\tHTTP\thttps://example.invalid/\t5\n",
        encoding="utf-8",
    )
    (feeds / "actors.tsv").write_text("", encoding="utf-8")
    if with_assets:
        (feeds / "assets.csv").write_text(ASSETS_CSV, encoding="utf-8")
    copy_web(root)
    return root


def write_json(path: Path, value, **dump_kwargs) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, **dump_kwargs), encoding="utf-8")


def reverse_keys(value):
    if isinstance(value, dict):
        return {key: reverse_keys(value[key]) for key in reversed(list(value))}
    if isinstance(value, list):
        return [reverse_keys(item) for item in value]
    return value


class TestValidation(unittest.TestCase):
    def test_valid_record_optional_fields_and_shipped_examples(self):
        record = base_record()
        self.assertEqual(validate_record(record), [])

        record = base_record()
        record["analysis"]["environment_hash"] = "sha256:" + "b" * 64
        record["analysis"]["config"] = {"mode": "offline"}
        record["subject"] = {
            "type": "artifact-pair",
            "name": "Before and after",
            "components": [
                {
                    "role": "before",
                    "sha256": "1" * 64,
                    "name": "before.bin",
                    "format": "bin",
                    "size_bytes": 0,
                },
                {
                    "role": "after",
                    "sha256": "2" * 64,
                    "name": "after.bin",
                    "format": "bin",
                    "size_bytes": 12,
                },
            ],
        }
        record["findings"][0]["description"] = "Detailed description of the finding."
        record["findings"][0]["mitre_attack"] = ["T1036.005"]
        record["findings"][0]["details"] = {"asset_id": "web-01"}
        record["evidence"][0]["sha256"] = "a" * 64
        record["evidence"][0]["excerpt"] = ""
        record["reproduction"] = {
            "command": "echo ok",
            "inputs": ["one"],
            "expected_output": "ok",
            "runtime_seconds": 0,
            "notes": "none",
        }
        record["details"] = {"asset_id": "web-01"}
        self.assertEqual(validate_record(record), [])

        for name, example in EXAMPLES.items():
            with self.subTest(example=name):
                self.assertEqual(validate_record(example), [])

    def test_top_level_required_unknown_and_clean_rejection(self):
        self.assertIn("limitations", errors_for(lambda r: r.pop("limitations")))
        self.assertIn("unknown field", errors_for(lambda r: r.__setitem__("unexpected", 1)))
        self.assertEqual(
            validate_record({"dataset": "example-v0", "cases": []}),
            ["dataset manifest is not a SEF record"],
        )
        self.assertEqual(
            validate_record({"hello": "world"}),
            ["not a SEF record: missing schema_version"],
        )
        self.assertEqual(validate_record([]), ["top level must be a JSON object"])
        self.assertIn(
            "unsupported major schema_version 2.0",
            errors_for(lambda r: r.__setitem__("schema_version", "2.0")),
        )
        self.assertIn(
            "needs a sef-1.1 schema",
            errors_for(lambda r: r.__setitem__("schema_version", "1.1")),
        )
        self.assertIn(
            "schema_version: must be a string",
            errors_for(lambda r: r.__setitem__("schema_version", 1)),
        )
        self.assertIn(
            "schema_version: must match MAJOR.MINOR",
            errors_for(lambda r: r.__setitem__("schema_version", "v1")),
        )

    def test_analysis_rules(self):
        self.assertIn("engine", errors_for(lambda r: r["analysis"].__setitem__("engine", "x")))
        self.assertIn(
            "engine_version",
            errors_for(lambda r: r["analysis"].__setitem__("engine_version", "1.0")),
        )
        for bad in ("not-a-timestamp", "2026-02-30T21:00:00Z", "2026-11-28T21:05:60Z"):
            errors = errors_for(lambda r, b=bad: r["analysis"].__setitem__("timestamp", b))
            self.assertIn("date-time", errors)
        for good in (
            "2026-11-28T21:05:00+00:00",
            "2026-11-28T21:05:00-07:00",
            "2026-11-28t21:05:00z",
        ):
            record = base_record()
            record["analysis"]["timestamp"] = good
            self.assertEqual(validate_record(record), [], good)
        self.assertIn(
            "environment_hash",
            errors_for(
                lambda r: r["analysis"].__setitem__("environment_hash", "sha256:" + "a" * 63)
            ),
        )
        self.assertIn(
            "environment_hash",
            errors_for(
                lambda r: r["analysis"].__setitem__("environment_hash", "A" * 64)
            ),
        )
        self.assertIn(
            "config",
            errors_for(lambda r: r["analysis"].__setitem__("config", [])),
        )
        self.assertIn(
            "unknown field",
            errors_for(lambda r: r["analysis"].__setitem__("extra", 1)),
        )

    def test_subject_rules(self):
        bad_cases = [
            lambda r: r["subject"].__setitem__("type", "unknown-type"),
            lambda r: r["subject"].__setitem__("sha256", "94f5..."),
            lambda r: r["subject"].__setitem__("sha256", "A" * 64),
            lambda r: r["subject"].__setitem__("name", ""),
            lambda r: r["subject"].__setitem__("name", "x" * 301),
            lambda r: r["subject"].__setitem__("format", ""),
            lambda r: r["subject"].__setitem__("size_bytes", -1),
            lambda r: r["subject"].__setitem__("size_bytes", True),
            lambda r: r["subject"].__setitem__("path", "p" * 501),
            lambda r: r["subject"].__setitem__("extra", 1),
        ]
        for index, change in enumerate(bad_cases):
            with self.subTest(case=index):
                self.assertTrue(errors_for(change))

        pair = {
            "type": "artifact-pair",
            "components": [
                {"role": "before", "sha256": "1" * 64},
                {"role": "after", "sha256": "2" * 64},
            ],
        }
        record = base_record()
        record["subject"] = copy.deepcopy(pair)
        self.assertEqual(validate_record(record), [])
        record["subject"]["components"] = [{"role": "before", "sha256": "1" * 64}]
        self.assertIn("components", "\n".join(validate_record(record)))
        record["subject"] = copy.deepcopy(pair)
        record["subject"]["components"] = [
            {"role": "before", "sha256": "1" * 64}
        ] * 9
        self.assertIn("components", "\n".join(validate_record(record)))
        record["subject"] = copy.deepcopy(pair)
        record["subject"]["components"][0]["role"] = "sideways"
        self.assertIn("role", "\n".join(validate_record(record)))
        record["subject"] = copy.deepcopy(pair)
        record["subject"]["components"][0]["extra"] = 1
        self.assertIn("unknown field", "\n".join(validate_record(record)))
        record["subject"] = copy.deepcopy(pair)
        del record["subject"]["components"][0]["sha256"]
        self.assertIn("sha256", "\n".join(validate_record(record)))
        record["subject"] = copy.deepcopy(pair)
        record["subject"]["sha256"] = "a" * 64
        self.assertIn("unknown field", "\n".join(validate_record(record)))

    def test_findings_rules(self):
        self.assertIn(
            "findings: must have at least 1 items",
            errors_for(lambda r: r.__setitem__("findings", [])),
        )
        self.assertIn(
            "findings: must have at most 256 items",
            errors_for(lambda r: r.__setitem__("findings", [copy.deepcopy(r["findings"][0])] * 257)),
        )
        bad_cases = [
            lambda r: r["findings"][0].__setitem__("rule_id", "bad rule"),
            lambda r: r["findings"][0].__setitem__("title", "ab"),
            lambda r: r["findings"][0].__setitem__("title", "t" * 201),
            lambda r: r["findings"][0].__setitem__("severity", "severe"),
            lambda r: r["findings"][0].__setitem__("confidence", 1.1),
            lambda r: r["findings"][0].__setitem__("confidence", -0.1),
            lambda r: r["findings"][0].__setitem__("confidence", True),
            lambda r: r["findings"][0].__setitem__("confidence", "0.5"),
            lambda r: r["findings"][0].__setitem__("confidence", float("nan")),
            lambda r: r["findings"][0].__setitem__("status", "maybe"),
            lambda r: r["findings"][0].__setitem__("description", "d" * 4001),
            lambda r: r["findings"][0].__setitem__("evidence", "ev-0001"),
            lambda r: r["findings"][0].__setitem__("evidence", ["ev-0001"] * 65),
            lambda r: r["findings"][0].__setitem__("evidence", ["bad-id"]),
            lambda r: r["findings"][0].__setitem__("mitre_attack", ["T123"]),
            lambda r: r["findings"][0].__setitem__("mitre_attack", ["T1036.005"] * 17),
            lambda r: r["findings"][0].__setitem__("details", []),
            lambda r: r["findings"][0].__setitem__("extra", 1),
        ]
        for index, change in enumerate(bad_cases):
            with self.subTest(case=index):
                self.assertTrue(errors_for(change))
        record = base_record()
        record["findings"][0]["confidence"] = 0
        record["findings"][0]["mitre_attack"] = ["T1234", "T1234.567"]
        self.assertEqual(validate_record(record), [])

    def test_evidence_and_limitations_rules(self):
        record = base_record()
        record["evidence"] = [copy.deepcopy(record["evidence"][0])] * 1025
        self.assertIn("must have at most 1024 items", "\n".join(validate_record(record)))

        bad_cases = [
            lambda r: r["evidence"][0].__setitem__("id", "ev-" + "a" * 33),
            lambda r: r["evidence"][0].__setitem__("type", "bogus"),
            lambda r: r["evidence"][0].__setitem__("location", ""),
            lambda r: r["evidence"][0].__setitem__("description", "ab"),
            lambda r: r["evidence"][0].__setitem__("sha256", "A" * 64),
            lambda r: r["evidence"][0].__setitem__("excerpt", "x" * 2001),
            lambda r: r["evidence"][0].__setitem__("extra", 1),
            lambda r: r["evidence"][0].pop("location"),
            lambda r: r["limitations"].__setitem__(0, "1234567"),
            lambda r: r.__setitem__("limitations", []),
            lambda r: r.__setitem__("limitations", ["12345678"] * 65),
            lambda r: r.__setitem__("limitations", [1]),
        ]
        for index, change in enumerate(bad_cases):
            with self.subTest(case=index):
                self.assertTrue(errors_for(change))
        record = base_record()
        record["limitations"] = ["12345678"]
        self.assertEqual(validate_record(record), [])

    def test_reproduction_and_details_rules(self):
        bad_cases = [
            lambda r: r["reproduction"].pop("command"),
            lambda r: r["reproduction"].__setitem__("command", "ab"),
            lambda r: r["reproduction"].__setitem__("command", "c" * 1001),
            lambda r: r["reproduction"].__setitem__("inputs", "one"),
            lambda r: r["reproduction"].__setitem__("inputs", [""]),
            lambda r: r["reproduction"].__setitem__("inputs", ["x"] * 65),
            lambda r: r["reproduction"].__setitem__("expected_output", "x" * 2001),
            lambda r: r["reproduction"].__setitem__("runtime_seconds", -1),
            lambda r: r["reproduction"].__setitem__("runtime_seconds", True),
            lambda r: r["reproduction"].__setitem__("notes", "x" * 2001),
            lambda r: r["reproduction"].__setitem__("extra", 1),
            lambda r: r.__setitem__("details", []),
        ]
        for index, change in enumerate(bad_cases):
            with self.subTest(case=index):
                self.assertTrue(errors_for(change))
        record = base_record()
        record["reproduction"]["runtime_seconds"] = 0.0
        record["details"] = {"anything": {"nested": [1, 2]}}
        self.assertEqual(validate_record(record), [])

    def test_semantic_evidence_rules(self):
        def duplicate(record):
            duplicate = copy.deepcopy(record["evidence"][0])
            duplicate["location"] = "other.bin"
            record["evidence"].append(duplicate)

        self.assertIn("duplicate evidence id: ev-0001", "\n".join(validate_record(mutate(duplicate))))
        self.assertIn(
            "unknown evidence id: ev-missing",
            errors_for(lambda r: r["findings"][0].__setitem__("evidence", ["ev-missing"])),
        )
        for status in ("confirmed", "likely"):
            self.assertIn(
                "cites no evidence",
                errors_for(
                    lambda r, s=status: (
                        r["findings"][0].__setitem__("status", s),
                        r["findings"][0].__setitem__("evidence", []),
                    )
                ),
            )
        for status in ("unverified", "requires_review", "no_finding", "not_applicable"):
            record = mutate(
                lambda r, s=status: (
                    r["findings"][0].__setitem__("status", s),
                    r["findings"][0].__setitem__("evidence", []),
                )
            )
            record["evidence"] = []
            self.assertEqual(validate_record(record), [], status)


class TestCanonicalHash(unittest.TestCase):
    def test_canonical_bytes_sorting_whitespace_and_utf16_keys(self):
        value = {"b": 1, "a": [True, None, "x"]}
        self.assertEqual(canonical_bytes(value), b'{"a":[true,null,"x"],"b":1}')
        utf16 = {"\uffff": 1, "\U00010000": 2}
        expected = '{"\U00010000":2,"\uffff":1}'.encode("utf-8")
        self.assertEqual(canonical_bytes(utf16), expected)
        first = {"b": 1, "a": {"d": 2, "c": 3}}
        second = {"a": {"c": 3, "d": 2}, "b": 1}
        expected_bytes = b'{"a":{"c":3,"d":2},"b":1}'
        self.assertEqual(canonical_bytes(first), expected_bytes)
        self.assertEqual(record_sha256(first), record_sha256(second))
        self.assertEqual(
            record_sha256(first), hashlib.sha256(expected_bytes).hexdigest()
        )

    def test_rfc8785_example_and_number_vectors(self):
        string = json.loads('"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/"')
        value = {
            "numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 1e-27],
            "string": string,
            "literals": [None, True, False],
        }
        expected = (
            '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,'
            '0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
        )
        self.assertEqual(canonical_bytes(value).decode("utf-8"), expected)

        vectors = [
            ("0000000000000000", "0"),
            ("8000000000000000", "0"),
            ("0000000000000001", "5e-324"),
            ("8000000000000001", "-5e-324"),
            ("7fefffffffffffff", "1.7976931348623157e+308"),
            ("ffefffffffffffff", "-1.7976931348623157e+308"),
            ("4340000000000000", "9007199254740992"),
            ("c340000000000000", "-9007199254740992"),
            ("4430000000000000", "295147905179352830000"),
            ("44b52d02c7e14af5", "9.999999999999997e+22"),
            ("44b52d02c7e14af6", "1e+23"),
            ("44b52d02c7e14af7", "1.0000000000000001e+23"),
            ("444b1ae4d6e2ef4e", "999999999999999700000"),
            ("444b1ae4d6e2ef4f", "999999999999999900000"),
            ("444b1ae4d6e2ef50", "1e+21"),
            ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
            ("3eb0c6f7a0b5ed8d", "0.000001"),
            ("41b3de4355555553", "333333333.3333332"),
            ("41b3de4355555554", "333333333.33333325"),
            ("41b3de4355555555", "333333333.3333333"),
            ("41b3de4355555556", "333333333.3333334"),
            ("41b3de4355555557", "333333333.33333343"),
            ("becbf647612f3696", "-0.0000033333333333333333"),
            ("43143ff3c1cb0959", "1424953923781206.2"),
        ]
        for hex_value, expected_number in vectors:
            with self.subTest(hex=hex_value):
                number = struct.unpack(">d", bytes.fromhex(hex_value))[0]
                self.assertEqual(
                    canonical_bytes(number).decode("utf-8"), expected_number
                )

        self.assertEqual(
            canonical_bytes({"s": 'a"b\\c\n\x0f'}),
            b'{"s":"a\\"b\\\\c\\n\\u000f"}',
        )
        self.assertEqual(
            canonical_bytes([333333333.33333329, 1e30, 4.50, 2e-3, 1e-27, 0.0, -0.0, 1.0, 100, 1e-6, 1e-7, 1e21]).decode(),
            "[333333333.3333333,1e+30,4.5,0.002,1e-27,0,0,1,100,0.000001,1e-7,1e+21]",
        )

    def test_shipped_example_hashes(self):
        expected = {
            "exploitgraph-assess.json": "ffa6e2e980963e9012aaeab5867ae634c1d8cac33a5b55f956c0917e1c0e9965",
            "firmware-sentinel-lineage.json": "69c78ce6de2d8a1565c15ed8ba2ce634da9a7edba6ed599f837cc612ef14bdad",
            "hardware-trust-device.json": "50d0152d0fbc0cfcf5882535b05c72d2ebb56d9c09fc77f7b853b464775ca2de",
            "malcap-behavior.json": "1ad4c6441009fabb03044b59561e57d89a8cf1474b198ac376fc597ce74c8332",
            "rule-validation.json": "110b4f816a9316e54557c37d57d2918bd94f0065f11a3aa1ff22513ddadd13cc",
            "skills-gate-conformance.json": "9e67d0189db32d24cd43a02ab44277dcde22e52c75c890ab529058a9932159ac",
        }
        self.assertEqual(set(EXAMPLES), set(expected))
        for name, digest in expected.items():
            with self.subTest(example=name):
                self.assertEqual(record_sha256(EXAMPLES[name]), digest)

    def test_key_order_and_whitespace_stability(self):
        record = base_record()
        stable_hash = "91d24d9e545fbc50ffd9fe96aec56001609a9789ba4c6db0b116956074ebf6c1"
        first_doc = parse_json(json.dumps(record, indent=2))
        second_doc = parse_json(
            json.dumps(reverse_keys(record), indent=4, separators=(", ", " : "))
        )
        self.assertEqual(record_sha256(first_doc), stable_hash)
        self.assertEqual(record_sha256(second_doc), stable_hash)
        changed = copy.deepcopy(record)
        changed["findings"][0]["confidence"] = 0.6
        self.assertNotEqual(record_sha256(changed), stable_hash)

    def test_unsupported_json_edges(self):
        with self.assertRaises(ValueError):
            canonical_bytes({"n": 2**60 + 1})
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                canonical_bytes({"n": value})
        with self.assertRaises(ValueError):
            canonical_bytes({"s": "\ud800"})
        with self.assertRaises(ValueError):
            canonical_bytes({"\ud800": 1})
        with self.assertRaises(TypeError):
            canonical_bytes({1: "a"})
        with self.assertRaises(ValueError):
            parse_json('{"n": NaN}')
        self.assertEqual(canonical_bytes({"n": 2**53}), b'{"n":9007199254740992}')


class TestImportAndCorrelation(unittest.TestCase):
    def test_import_summary_storage_and_idempotency(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            record = base_record()
            record["details"] = {"asset_id": "web-01"}
            record["evidence"][0]["location"] = "artifacts/web-01/config.yaml"
            write_json(root / "data" / "inbox" / "sef" / "a.json", record, indent=2)

            summary = run_import(root)
            actual_sha = record_sha256(record)
            self.assertRegex(actual_sha, r"^[0-9a-f]{64}$")
            self.assertEqual(
                {key: summary[key] for key in (
                    "files", "new_records", "duplicates", "rejected",
                    "rejected_this_run", "records", "findings", "correlations",
                    "unresolved_evidence", "limitations", "statuses",
                )},
                {
                    "files": 1,
                    "new_records": 1,
                    "duplicates": 0,
                    "rejected": 0,
                    "rejected_this_run": 0,
                    "records": 1,
                    "findings": 1,
                    "correlations": 1,
                    "unresolved_evidence": 0,
                    "limitations": 1,
                    "statuses": {"confirmed": 1},
                },
            )
            self.assertEqual(summary["items"][0]["sha256"], actual_sha)
            self.assertEqual(summary["items"][0]["correlations"], [
                {
                    "asset_id": "web-01",
                    "rule": "details_asset_id",
                    "basis": "details.asset_id matches asset web-01",
                    "classification": "CORRELATED",
                }
            ])
            rows = [
                json.loads(line)
                for line in (root / "data" / "sef" / "records.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["sha256"], actual_sha)
            self.assertEqual(rows[0]["source"], "a.json")
            self.assertEqual(rows[0]["record"], record)
            self.assertEqual(rows[0]["correlations"], summary["items"][0]["correlations"])
            self.assertFalse((root / "data" / "sef" / "rejected.jsonl").exists())

            before = (root / "data" / "sef" / "records.jsonl").read_text(encoding="utf-8")
            again = run_import(root)
            self.assertEqual(again["records"], 1)
            self.assertEqual(again["findings"], 1)
            self.assertEqual(again["correlations"], 1)
            self.assertEqual(again["unresolved_evidence"], 0)
            self.assertEqual(again["limitations"], 1)
            self.assertEqual(again["files"], 1)
            self.assertEqual(again["new_records"], 0)
            self.assertEqual(again["duplicates"], 1)
            self.assertEqual(again["rejected"], 0)
            self.assertEqual(again["rejected_this_run"], 0)
            self.assertEqual(
                (root / "data" / "sef" / "records.jsonl").read_text(encoding="utf-8"),
                before,
            )

    def test_dedupe_is_canonical_not_file_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            record = base_record()
            write_json(
                root / "data" / "inbox" / "sef" / "a.json",
                record,
                sort_keys=True,
                separators=(",", ":"),
            )
            write_json(
                root / "data" / "inbox" / "sef" / "b.json",
                reverse_keys(record),
                indent=4,
            )
            summary = run_import(root)
            self.assertEqual(summary["records"], 1)
            self.assertEqual(summary["files"], 2)
            self.assertEqual(summary["new_records"], 1)
            self.assertEqual(summary["duplicates"], 1)
            rows = [
                json.loads(line)
                for line in (root / "data" / "sef" / "records.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["source"], "a.json")

    def test_rejection_quarantine_is_clean_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            inbox = root / "data" / "inbox" / "sef"
            good = base_record()
            write_json(inbox / "good.json", good)
            (inbox / "bad.json").write_text(
                "{not json SECRET-TOKEN", encoding="utf-8"
            )
            write_json(
                inbox / "manifest.json",
                {"dataset": "example-v0", "cases": []},
            )
            invalid = base_record()
            invalid["findings"][0]["severity"] = "severe"
            invalid["token"] = "SECRET-VALUE"
            write_json(inbox / "invalid.json", invalid)

            summary = run_import(root)
            self.assertEqual(summary["files"], 4)
            self.assertEqual(summary["new_records"], 1)
            self.assertEqual(summary["records"], 1)
            self.assertEqual(summary["rejected"], 3)
            self.assertEqual(summary["rejected_this_run"], 3)
            rejected_path = root / "data" / "sef" / "rejected.jsonl"
            rejected_text = rejected_path.read_text(encoding="utf-8")
            self.assertNotIn(str(root), rejected_text)
            self.assertNotIn("SECRET-TOKEN", rejected_text)
            self.assertNotIn("SECRET-VALUE", rejected_text)
            rows = [json.loads(line) for line in rejected_text.splitlines()]
            self.assertEqual([row["file"] for row in rows], [
                "bad.json", "invalid.json", "manifest.json"
            ])
            for row in rows:
                self.assertEqual(set(row), {"file", "reason"})
            reasons = {row["file"]: row["reason"] for row in rows}
            self.assertIn("invalid JSON at line 1", reasons["bad.json"])
            self.assertIn("severity", reasons["invalid.json"])
            self.assertIn("unknown field", reasons["invalid.json"])
            self.assertEqual(
                reasons["manifest.json"], "dataset manifest is not a SEF record"
            )

            again = run_import(root)
            self.assertEqual(again["rejected"], 3)
            self.assertEqual(again["rejected_this_run"], 3)
            self.assertEqual(again["new_records"], 0)
            self.assertEqual(again["duplicates"], 1)
            self.assertEqual(
                rejected_path.read_text(encoding="utf-8"), rejected_text
            )

    def test_correlation_rules_and_boundaries(self):
        inventory = None
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            from watchpost.inventory import load_inventory

            inventory = load_inventory(root)

            def record_with(rid: str, subject_name: str, location: str, **extra) -> dict:
                record = base_record()
                record["record_id"] = rid
                record["subject"]["name"] = subject_name
                record["evidence"][0]["location"] = location
                record.update(extra)
                return record

            r1 = record_with(
                "record-0001", "subject-one.bin", "samples/other.bin",
                details={"asset_id": "web-01"},
            )
            r2 = record_with("record-0002", "db-01", "samples/other.bin")
            r3 = record_with("record-0003", "198.51.100.9", "samples/other.bin")
            r4 = record_with(
                "record-0004", "other.bin", "hosts/web-01/etc/nginx.conf"
            )
            r5 = record_with(
                "record-0005", "other2.bin", "logs/203.0.113.7/http.log"
            )
            r6 = record_with(
                "record-0006", "not-an-asset", "my-web-01/archive.bin"
            )
            r7 = base_record()
            r7["record_id"] = "record-0007"
            r7["subject"]["name"] = "multi.bin"
            r7["evidence"] = [
                {
                    "id": "ev-0001",
                    "type": "artifact",
                    "location": "hosts/web-01/a",
                    "description": "Observed web artifact.",
                },
                {
                    "id": "ev-0002",
                    "type": "artifact",
                    "location": "hosts/db-01/b",
                    "description": "Observed db artifact.",
                },
            ]
            r7["findings"][0]["evidence"] = ["ev-0001", "ev-0002"]

            for index, record in enumerate((r1, r2, r3, r4, r5, r6, r7), 1):
                write_json(
                    root / "data" / "inbox" / "sef" / f"r{index}.json", record
                )

            summary = run_import(root)
            items = {item["record_id"]: item for item in summary["items"]}
            self.assertEqual(items["record-0001"]["correlations"], [
                {
                    "asset_id": "web-01",
                    "rule": "details_asset_id",
                    "basis": "details.asset_id matches asset web-01",
                    "classification": "CORRELATED",
                }
            ])
            self.assertEqual(items["record-0002"]["correlations"][0]["rule"], "subject_asset_id")
            self.assertEqual(items["record-0002"]["correlations"][0]["asset_id"], "db-01")
            self.assertEqual(items["record-0003"]["correlations"][0]["rule"], "subject_indicator")
            self.assertEqual(items["record-0003"]["correlations"][0]["asset_id"], "db-01")
            self.assertEqual(
                items["record-0003"]["correlations"][0]["basis"],
                "subject name matches asset indicator 198.51.100.9",
            )
            self.assertEqual(items["record-0004"]["correlations"][0]["rule"], "evidence_asset_id")
            self.assertEqual(
                items["record-0004"]["correlations"][0]["basis"],
                "evidence ev-0001 location names asset id web-01",
            )
            self.assertEqual(items["record-0004"]["unresolved_evidence"], 0)
            self.assertEqual(items["record-0005"]["correlations"][0]["rule"], "evidence_indicator")
            self.assertEqual(
                items["record-0005"]["correlations"][0]["basis"],
                "evidence ev-0001 location names indicator 203.0.113.7",
            )
            self.assertEqual(items["record-0006"]["correlations"], [])
            self.assertEqual(items["record-0006"]["unresolved_evidence"], 1)
            self.assertEqual(
                [row["asset_id"] for row in items["record-0007"]["correlations"]],
                ["db-01", "web-01"],
            )
            self.assertEqual(
                items["record-0007"]["correlations"][0]["rule"], "evidence_asset_id"
            )
            self.assertEqual(items["record-0007"]["unresolved_evidence"], 0)
            self.assertEqual(summary["correlations"], 7)
            self.assertEqual(summary["unresolved_evidence"], 4)

            corr, unresolved = correlate_record(r6, inventory)
            self.assertEqual((corr, unresolved), ([], 1))

    def test_no_finding_and_unverified_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            clean = base_record()
            clean["record_id"] = "clean-0001"
            clean["subject"]["name"] = "web-01"
            clean["evidence"] = []
            clean["findings"] = [
                {
                    "rule_id": "TEST-CLEAN-001",
                    "title": "No finding in fixture",
                    "severity": "info",
                    "confidence": 0.0,
                    "status": "no_finding",
                    "evidence": [],
                }
            ]
            clean["limitations"] = ["The check ran offline against one fixture only."]
            self.assertEqual(validate_record(clean), [])
            write_json(root / "data" / "inbox" / "sef" / "clean.json", clean)

            lead = base_record()
            lead["record_id"] = "lead-0001"
            lead["subject"]["name"] = "db-01"
            lead["evidence"] = []
            lead["findings"] = [
                {
                    "rule_id": "TEST-LEAD-001",
                    "title": "Lead needs validation",
                    "severity": "low",
                    "confidence": 0.2,
                    "status": "unverified",
                    "evidence": [],
                }
            ]
            lead["limitations"] = ["The lead was not validated against a host."]
            self.assertEqual(validate_record(lead), [])
            write_json(root / "data" / "inbox" / "sef" / "lead.json", lead)

            summary = run_import(root)
            self.assertEqual(summary["records"], 2)
            self.assertEqual(summary["findings"], 2)
            self.assertEqual(summary["statuses"], {"no_finding": 1, "unverified": 1})
            self.assertEqual(summary["correlations"], 2)
            items = {item["record_id"]: item for item in summary["items"]}
            self.assertEqual(items["clean-0001"]["findings"], clean["findings"])
            self.assertEqual(items["clean-0001"]["limitations"], clean["limitations"])
            self.assertEqual(items["clean-0001"]["findings"][0]["severity"], "info")
            self.assertEqual(items["clean-0001"]["findings"][0]["confidence"], 0.0)
            self.assertEqual(items["clean-0001"]["findings"][0]["status"], "no_finding")
            self.assertEqual(items["lead-0001"]["findings"], lead["findings"])
            self.assertEqual(items["lead-0001"]["findings"][0]["status"], "unverified")

    def test_board_payload_wall_boundary_and_empty_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            record = base_record()
            record["record_id"] = "wall-sentinel-0001"
            record["findings"][0]["title"] = "SEF-WALL-TITLE-9f3a"
            record["evidence"][0]["description"] = "SEF-WALL-EVID-4c1e observed."
            record["limitations"] = ["SEF-WALL-LIMIT-6d2b offline fixture only."]
            record["details"] = {"asset_id": "web-01"}
            write_json(root / "data" / "inbox" / "sef" / "wall.json", record)
            run_import(root)

            summary = build(root, now=NOW)
            self.assertEqual(summary["assets"], 2)
            board_text = (root / "data" / "board.json").read_text(encoding="utf-8")
            wall_text = (root / "data" / "wall.json").read_text(encoding="utf-8")
            wall_html = (root / "web" / "wall.html").read_text(encoding="utf-8")
            board = json.loads(board_text)
            wall = json.loads(wall_text)
            sha = record_sha256(record)

            self.assertEqual(board["sef"]["records"], 1)
            self.assertEqual(board["sef"]["findings"], 1)
            self.assertEqual(board["sef"]["correlations"], 1)
            self.assertEqual(board["sef"]["unresolved_evidence"], 1)
            self.assertEqual(board["sef"]["limitations"], 1)
            self.assertEqual(board["sef"]["rejected"], 0)
            self.assertEqual(board["sef"]["statuses"], {"confirmed": 1})
            self.assertEqual(len(board["sef"]["items"]), 1)
            item = board["sef"]["items"][0]
            self.assertEqual(item["record_id"], "wall-sentinel-0001")
            self.assertEqual(item["findings"][0]["status"], "confirmed")
            self.assertEqual(item["findings"][0]["severity"], "medium")
            self.assertEqual(item["findings"][0]["confidence"], 0.5)
            self.assertEqual(item["limitations"], record["limitations"])
            self.assertIn("SEF-WALL-TITLE-9f3a", board_text)
            self.assertIn("SEF-WALL-LIMIT-6d2b", board_text)

            for leaked in (
                "SEF-WALL-TITLE-9f3a",
                "SEF-WALL-EVID-4c1e",
                "SEF-WALL-LIMIT-6d2b",
                "wall-sentinel-0001",
                sha,
            ):
                self.assertNotIn(leaked, wall_text)
                self.assertNotIn(leaked, wall_html)
            self.assertNotIn('"sef"', wall_text)
            self.assertNotIn('"sef":', wall_html)
            self.assertEqual(
                set(wall),
                {
                    "schema", "wall", "generated_at", "node", "build",
                    "items", "feeds", "service_summary", "hist",
                },
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp, with_assets=False)
            build(root, now=NOW)
            board = json.loads(
                (root / "data" / "board.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                board["sef"],
                {
                    "records": 0,
                    "findings": 0,
                    "correlations": 0,
                    "unresolved_evidence": 0,
                    "limitations": 0,
                    "rejected": 0,
                    "statuses": {},
                    "items": [],
                },
            )
            self.assertEqual(board["sef"], empty_report())
            self.assertFalse((root / "data" / "sef").exists())
            wall_text = (root / "data" / "wall.json").read_text(encoding="utf-8")
            self.assertNotIn('"sef"', wall_text)

    def test_empty_import_creates_no_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "feeds").mkdir()
            (root / "feeds" / "feeds.txt").write_text("", encoding="utf-8")
            (root / "feeds" / "checks.txt").write_text("", encoding="utf-8")
            (root / "feeds" / "actors.tsv").write_text("", encoding="utf-8")
            summary = run_import(root)
            self.assertEqual(summary["files"], 0)
            self.assertEqual(summary["records"], 0)
            self.assertFalse((root / "data").exists())

    def test_explicit_file_cli_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            external = Path(tmp) / "private-dir" / "external-sef.json"
            record = base_record()
            write_json(external, record)
            summary = run_import(root, files=[str(external)])
            self.assertEqual(summary["records"], 1)
            self.assertEqual(summary["files"], 1)
            self.assertEqual(summary["items"][0]["correlations"], [])
            self.assertEqual(summary["unresolved_evidence"], 1)
            rows_text = (root / "data" / "sef" / "records.jsonl").read_text(
                encoding="utf-8"
            )
            self.assertEqual(json.loads(rows_text.splitlines()[0])["source"], "external-sef.json")
            self.assertNotIn(str(external.parent), rows_text)

            bad = Path(tmp) / "private-dir" / "bad-sef.json"
            bad.write_text("{invalid", encoding="utf-8")
            summary = run_import(root, files=[str(bad)])
            self.assertEqual(summary["rejected"], 1)
            rejected_text = (root / "data" / "sef" / "rejected.jsonl").read_text(
                encoding="utf-8"
            )
            self.assertIn('"file":"bad-sef.json"', rejected_text)
            self.assertNotIn("private-dir", rejected_text)

            result = subprocess.run(
                [
                    sys.executable,
                    str(REPO / "tools" / "import_sef.py"),
                    "--root",
                    str(root),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["records"], 1)
            self.assertEqual(payload["duplicates"], 0)

            missing = Path(tmp) / "private-dir" / "missing.json"
            result = subprocess.run(
                [
                    sys.executable,
                    str(REPO / "tools" / "import_sef.py"),
                    "--root",
                    str(root),
                    "--file",
                    str(missing),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("import_sef: error: input file not found: missing.json", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertNotIn(str(missing.parent), result.stderr)

            result = subprocess.run(
                [
                    sys.executable,
                    str(REPO / "tools" / "import_sef.py"),
                    "--root",
                    str(root),
                    "--file",
                    str(root),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("import_sef: error: input path is not a file", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_invalid_inventory_is_a_cli_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            (root / "feeds" / "assets.csv").write_text(
                "id,name,kind,criticality,owner,location,software,indicators,tags,cves,source\n"
                "BAD ID,x,server,2,o,l,,, ,,test\n",
                encoding="utf-8",
            )
            missing = root / "data" / "inbox" / "sef"
            missing.mkdir(parents=True)
            result = subprocess.run(
                [
                    sys.executable,
                    str(REPO / "tools" / "import_sef.py"),
                    "--root",
                    str(root),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("import_sef: error: inventory:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
