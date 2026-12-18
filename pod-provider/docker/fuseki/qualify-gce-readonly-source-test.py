import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("qualify", Path(__file__).with_name("qualify-gce-readonly-source.py"))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)

class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.p = dict(project="paper-disposable", zone="us-central1-a", disk="source",
                      disk_id="18446744073709551610", instance="observer", instance_id="18446744073709551611",
                      device="source-data", kms_key="projects/other/locations/global/keyRings/r/cryptoKeys/k")
        scope = "https://www.googleapis.com/compute/v1/projects/paper-disposable/zones/us-central1-a/"
        self.disk = dict(selfLink=scope+"disks/source", id=self.p["disk_id"], name="source", status="READY",
                         type=scope+"diskTypes/pd-balanced", diskEncryptionKey={"kmsKeyName":self.p["kms_key"]},
                         users=[scope+"instances/observer"])
        self.vm = dict(selfLink=scope+"instances/observer", id=self.p["instance_id"], name="observer", status="RUNNING",
                       disks=[dict(source=self.disk["selfLink"], deviceName="source-data", mode="READ_ONLY",
                                   type="PERSISTENT", boot=False, autoDelete=False)])
        self.mount = {"target":"/mnt/evidence-source","fstype":"ext4","maj:min":"8:32",
                      "options":"ro,nodev,nosuid,noexec,norecovery"}

    def test_exact_inventory(self):
        self.assertTrue(q.validate_inventory(self.disk,self.vm,self.p))
        self.disk["id"] = int(self.p["disk_id"])
        self.assertTrue(q.validate_inventory(self.disk,self.vm,self.p))

    def test_reject_wrong_inventory(self):
        for k,v in (("id","3"),("status","FAILED"),("users",[]),
                    ("users",self.disk["users"]*2),("diskEncryptionKey",{}),
                    ("selfLink",self.disk["selfLink"].replace("paper-disposable","other-project")),
                    ("type",self.disk["type"].replace("pd-balanced","hyperdisk-balanced"))):
            with self.subTest(k=k,v=v):
                disk=copy.deepcopy(self.disk);disk[k]=v
                with self.assertRaises(q.Refused):q.validate_inventory(disk,self.vm,self.p)
        for k,v in (("mode","READ_WRITE"),("boot",True),("autoDelete",True),("deviceName","other"),
                    ("source",self.disk["selfLink"]+"-other")):
            with self.subTest(k=k):
                vm=copy.deepcopy(self.vm);vm["disks"][0][k]=v
                with self.assertRaises(q.Refused):q.validate_inventory(self.disk,vm,self.p)
        vm=copy.deepcopy(self.vm);vm["disks"].append(dict(vm["disks"][0],deviceName="alias"))
        with self.assertRaises(q.Refused):q.validate_inventory(self.disk,vm,self.p)

    def test_exact_mount(self):
        self.assertTrue(q.validate_mount(self.mount,"/mnt/evidence-source","8:32"))

    def test_mount_refusals(self):
        for k,v in (("options","rw,nodev,nosuid,noexec,norecovery"),
                    ("options","ro,nodev,nosuid,noexec"),("options","ro,norecovery"),
                    ("maj:min","8:33"),("fstype","xfs"),("children",[{}]),("target","/mnt/other")):
            with self.subTest(k=k,v=v):
                with self.assertRaises(q.Refused):
                    q.validate_mount(dict(self.mount,**{k:v}),"/mnt/evidence-source","8:32")

if __name__ == "__main__":
    unittest.main()
