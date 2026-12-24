"""Actual shell cleanup and receipt fixtures; never start Cargo, browser or SSDB."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]
SECRET = "dummy-secret-must-never-export"


def storage():
    return {"regular_files": 3, "apparent_bytes": 100, "allocated_bytes": 512}


def identity():
    return {"source_revision":"1"*40, "source_tree":"2"*40,
            "chromium_executable_sha256":"3"*64,
            "fixture_executable_sha256":"4"*64, "ssdb_executable_sha256":"5"*64,
            "storage_baseline":storage(), "growth_cap_bytes":64*1024*1024,
            "absolute_cap_bytes":256*1024*1024, "target_cycles":20,
            "independent_closure":"UNQUALIFIED"}


def row(cycle):
    return {"cycle":cycle,"local_worker_exit":True,"storage":storage(),
            "storage_within_budget":True,"independent_closure":False}


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.lab=self.root/"lab"; self.lab.mkdir(mode=0o700)
        self.tools=self.root/"bin"; self.tools.mkdir()
        self.scripts=self.root/"scripts"; self.scripts.mkdir()
        shutil.copyfile(SOURCE/"scripts/verify-native-bridge.sh",self.scripts/"verify-native-bridge.sh")
        collector=SOURCE/"scripts/export-native-console-receipt.py"
        if collector.exists():
            shutil.copyfile(collector,self.scripts/collector.name)
        self.receipt=self.root/"receipt.json"
        self.marker=self.root/"cargo-called"
        self.env={**os.environ,"PATH":str(self.tools)+os.pathsep+os.environ["PATH"],
                  "ARCUM_MAP_LAB":str(self.lab),"ARCUM_SSDB_BIN":"/usr/bin/true",
                  "ARCUM_FILE_BROWSER_CHROMIUM":"/usr/bin/true","ARCUM_CONSOLE_REPEATED":"1",
                  "FIXTURE_CARGO_MARKER":str(self.marker),"FIXTURE_RECEIPT":str(self.receipt)}
        self.script("node","#!/bin/sh\nexit 0\n")
        self.script("cargo",f"""#!/usr/bin/env python3
import os, sys, pathlib, json
pathlib.Path(os.environ['FIXTURE_CARGO_MARKER']).touch()
if 'native_terminal_browser_repeated' not in sys.argv: sys.exit(0)
root=pathlib.Path(os.environ['ARCUM_TERMINAL_HTTP_CONFIG'])
directory=root/'console-acceptance'
directory.mkdir(mode=0o700)
def write(path, content):
    path.write_text(json.dumps(content))
    path.chmod(0o600)
write(directory/'identity.json', {identity()!r})
write(directory/'1.json', {row(1)!r})
write(directory/'2.json', {{**{row(2)!r},'unexpected':'{SECRET}'}})
write(directory/'3.json', {{**{row(3)!r},'independent_closure':True}})
write(root/'sessions.json', {{'secret':'{SECRET}'}})
(directory/'4.json').symlink_to(root/'sessions.json')
write(directory/'5.tmp', {{'secret':'{SECRET}'}})
if os.environ.get('FIXTURE_RACE')=='1':
    pathlib.Path(os.environ['FIXTURE_RECEIPT']).write_text('existing race marker')
sys.exit(97)
""")

    def script(self,name,content):
        p=self.tools/name;p.write_text(content);p.chmod(0o700)

    def run_shell(self,*flags,**extra):
        return subprocess.run(["sh",str(self.scripts/"verify-native-bridge.sh"),*map(str,flags)],
                              env={**self.env,**extra},capture_output=True,text=True,timeout=15)

    def collector(self):
        spec=importlib.util.spec_from_file_location("console_receipt",SOURCE/"scripts/export-native-console-receipt.py")
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def evidence_dir(self):
        directory=self.lab/"browser-console-repeated"/"console-acceptance"
        directory.parent.mkdir(mode=0o700)
        directory.mkdir(mode=0o700)
        return directory

    @staticmethod
    def write_private(path, doc):
        path.write_text(json.dumps(doc))
        path.chmod(0o600)

    def test_invalid_identity_never_exports_unattributed_rows_or_secret(self):
        c=self.collector()
        directory=self.evidence_dir()
        self.write_private(directory/"identity.json",{**identity(),"unknown":SECRET})
        self.write_private(directory/"1.json",row(1))
        report=c.collect(self.lab,97,True)
        self.assertEqual(report["identity_status"],"refused")
        self.assertIsNone(report["identity"])
        self.assertEqual(report["supervisor_observations"],[])
        self.assertNotIn(SECRET,json.dumps(report))

    def test_schema_bounds_and_late_partial_observations(self):
        c=self.collector()
        directory=self.evidence_dir()
        self.write_private(directory/"identity.json",identity())
        self.write_private(directory/"1.json",row(1))
        duplicate=directory/"2.json"
        duplicate.write_text(json.dumps(row(2))[:-1]+', "cycle":2}')
        duplicate.chmod(0o600)
        oversized=directory/"3.json"
        oversized.write_text(SECRET*c.MAX_RECORD);oversized.chmod(0o600)
        self.write_private(directory/"4.json",row(4));(directory/"4.json").chmod(0o644)
        self.write_private(directory/"5.json",{**row(5),"storage":None})
        self.write_private(directory/"6.json",row(7))
        self.write_private(directory/"7.json",{**row(7),"storage":{**storage(),"regular_files":2**64}})
        self.write_private(directory/"8.json",{**row(8),"local_worker_exit":1})
        last={**row(20),"local_worker_exit":False,"storage":None,"storage_within_budget":False}
        self.write_private(directory/"20.json",last)
        self.write_private(directory/"21.json",{"not_a_supported_cycle":SECRET})
        report=c.collect(self.lab,97,True)
        self.assertEqual(report["supervisor_observations"],[row(1),last])
        self.assertEqual(report["refused_cycles"],list(range(2,9)))
        self.assertNotIn(SECRET,json.dumps(report))
        self.assertFalse(report["native_qualified"])

    def test_missing_and_symlinked_evidence_directory_not_followed(self):
        c=self.collector()
        self.assertEqual(c.collect(self.lab,97,True)["identity_status"],"missing")
        self.assertEqual(c.collect(self.lab,0,False)["identity_status"],"not-requested")
        other=self.root/"other";other.mkdir(mode=0o700)
        self.write_private(other/"identity.json",identity())
        repeated=self.lab/"browser-console-repeated";repeated.mkdir(mode=0o700)
        (repeated/"console-acceptance").symlink_to(other)
        report=c.collect(self.lab,97,True)
        self.assertEqual(report["identity_status"],"refused")
        self.assertIsNone(report["identity"])
        self.assertEqual(report["supervisor_observations"],[])

    def test_atomic_publish_failure_never_creates_partial_requested_receipt(self):
        c=self.collector()
        with patch.object(c.os,"link",side_effect=FileExistsError("simulated race")):
            with self.assertRaises(FileExistsError):
                c.export(self.lab,self.receipt,97,True)
        self.assertFalse(self.receipt.exists())
        self.assertFalse(list(self.root.glob(".console-receipt-*")))

    def test_optional_receipt_preserves_late_safe_supervisor_observation_and_exit(self):
        result=self.run_shell("--receipt",self.receipt)
        self.assertEqual(result.returncode,97,result.stderr)
        self.assertTrue(self.marker.exists())
        self.assertEqual(list(self.lab.iterdir()),[])
        self.assertEqual(stat.S_IMODE(self.receipt.stat().st_mode),0o600)
        raw=self.receipt.read_text()
        self.assertNotIn(SECRET,raw)
        doc=json.loads(raw)
        self.assertEqual(doc["wrapper_exit"],97)
        self.assertEqual(doc["identity"],identity())
        self.assertEqual(doc["supervisor_observations"],[row(1)])
        self.assertEqual(doc["refused_cycles"],[2,3,4])
        self.assertEqual(doc["browser_cycle_receipts"],"not-persisted")
        self.assertEqual(doc["native_final_receipt"],"not-persisted")
        self.assertFalse(doc["native_qualified"])

    def test_existing_or_aliased_destination_refused_before_cargo(self):
        self.receipt.write_text("keep")
        first=self.run_shell("--receipt",self.receipt)
        self.assertNotEqual(first.returncode,0)
        self.assertEqual(self.receipt.read_text(),"keep")
        self.assertFalse(self.marker.exists())
        alias=self.root/"alias"
        alias.symlink_to(self.receipt)
        second=self.run_shell("--receipt",alias)
        self.assertNotEqual(second.returncode,0)
        self.assertTrue(alias.is_symlink())
        self.assertFalse(self.marker.exists())
        self.assertEqual(list(self.lab.iterdir()),[])

    def test_export_race_failure_is_explicit_native_exit_preserved(self):
        result=self.run_shell("--receipt",self.receipt,FIXTURE_RACE="1")
        self.assertEqual(result.returncode,97,result.stderr)
        self.assertEqual(self.receipt.read_text(),"existing race marker")
        self.assertIn("receipt export failed",result.stderr.lower())
        self.assertEqual(list(self.lab.iterdir()),[])

    def test_default_failure_cleanup_still_retains_no_lab_or_receipt(self):
        result=self.run_shell()
        self.assertEqual(result.returncode,97,result.stderr)
        self.assertEqual(list(self.lab.iterdir()),[])
        self.assertFalse(self.receipt.exists())


if __name__=="__main__":
    unittest.main()
