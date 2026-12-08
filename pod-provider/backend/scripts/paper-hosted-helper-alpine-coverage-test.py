import importlib.util
import unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("coverage",Path(__file__).with_name("paper-hosted-helper-alpine-coverage.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class CoverageTest(unittest.TestCase):
    def test_origin_and_native_comparator(self):
        packages={"libcrypto3":("3.5.0-r1","openssl","3.5.0-r1"),"libssl3":("3.5.0-r1","openssl","3.5.0-r1")}
        feeds={"main":{"openssl":{"3.5.0-r2":["CVE-2026-1234"],"3.5.0-r1":["CVE-2026-1235"]}}}
        def compare(pairs):
            self.assertEqual(pairs,[("3.5.0-r1","3.5.0-r1"),("3.5.0-r1","3.5.0-r2")])
            return ["=","<"]
        result=m.check(packages,feeds,compare)
        self.assertEqual(result["installedOrigins"],1)
        self.assertEqual(len(result["knownFixCandidates"]),1)
        self.assertFalse(result["vendorKnownFixGatePassed"])

    def test_refuse_wrong_feed_scope_and_empty(self):
        value={"distroversion":"v3.25","reponame":"main","archs":["x86_64"],"packages":[{"pkg":{"name":"openssl","secfixes":{"3.5.0-r1":["CVE-2026-1234"]}}}]}
        self.assertIn("openssl",m.feed(value,"v3.25","main"))
        fixes=value["packages"][0]["pkg"]["secfixes"]
        fixes["3.5.0-r2"]=["CVE-2026-1234 / GHSA-aaaa-bbbb-cccc"]
        self.assertEqual(m.feed(value,"v3.25","main")["openssl"]["3.5.0-r2"],fixes["3.5.0-r2"])
        fixes["3.5.0-r3"]=["CVE-2026-1234\nnot valid"]
        with self.assertRaises(ValueError): m.feed(value,"v3.25","main")
        del fixes["3.5.0-r3"]
        for branch,repo in [("v3.24","main"),("v3.25","community")]:
            with self.assertRaises(ValueError): m.feed(value,branch,repo)
        with self.assertRaises(ValueError): m.feed({**value,"packages":[]},"v3.25","main")

    def test_refuse_unmatched_and_ambiguous_comparator(self):
        packages={"libssl3":("3.5.0-r1","openssl","3.5.0-r1")}
        with self.assertRaises(ValueError): m.check(packages,{"main":{}},lambda _:[])
        with self.assertRaises(ValueError): m.check(packages,{"main":{"openssl":{"3.5.0-r1":["CVE-2026-1234"]}}},lambda _:["invalid"])

    def test_inventory_rejects_wrong_arch_and_eol(self):
        package={"Name":"libssl3","Version":"3.5.0-r1","SrcName":"openssl","SrcVersion":"3.5.0-r1","Arch":"x86_64"}
        value={"Metadata":{"OS":{"Family":"alpine","Name":"3.25.0"}},"Results":[{"Class":"os-pkgs","Type":"alpine","Packages":[package]}]}
        self.assertEqual(m.inventory(value)[0],"v3.25")
        package["Arch"]="aarch64"
        with self.assertRaises(ValueError): m.inventory(value)
        package["Arch"]="x86_64"
        value["Metadata"]["OS"]["EOSL"]=True
        with self.assertRaises(ValueError): m.inventory(value)

if __name__=="__main__":
    unittest.main()
