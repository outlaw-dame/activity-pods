import datetime as dt
import importlib.util
import unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("coverage",Path(__file__).with_name("paper-hosted-helper-node-coverage.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def fixture():
    runtime={"version":"22.23.5","components":{"node":"22.23.5","openssl":"3.5.0","v8":"12.4","uv":"1.51","nghttp2":"1.65","zlib":"1.3"},"binarySha256":"sha256:"+"1"*64,"platform":"linux","arch":"x64","uid":1000}
    index=[{"version":"v22.23.5","date":"2026-11-11","security":True,"lts":"Jod"},{"version":"v22.23.4","date":"2026-10-21","security":True,"lts":"Jod"}]
    policy={"schema":"paper.hosted-helper-node-review.v1","major":22,"reviewedVersion":"22.23.5","minimumVersion":"22.23.5","reviewedOn":"2026-12-07","reviewUntil":"2026-12-09","releaseUrl":"https://nodejs.org/en/blog/release/v22.23.5","pendingNotice":None,"releaseAuthorized":False}
    return runtime,index,policy

class RuntimeTests(unittest.TestCase):
    def test_fresh_review(self):
        self.assertTrue(m.assess(*fixture(),dt.date(2026,12,8))["nodeRuntimeSecurityGatePassed"])

    def test_pending_notice_never_clears_on_date(self):
        runtime,index,policy=fixture()
        policy["pendingNotice"]={"url":"https://nodejs.org/en/blog/vulnerability/december-2026-security-releases","scheduledDate":"2026-12-09","severity":"HIGH"}
        for date in (dt.date(2026,12,8),dt.date(2026,12,9),dt.date(2026,12,10)):
            self.assertFalse(m.assess(runtime,index,policy,date)["nodeRuntimeSecurityGatePassed"])

    def test_new_release_requires_review(self):
        runtime,index,policy=fixture()
        index.append({"version":"v22.23.6","date":"2026-12-08","security":True,"lts":"Jod"})
        self.assertFalse(m.assess(runtime,index,policy,dt.date(2026,12,8))["nodeRuntimeSecurityGatePassed"])

    def test_expired_and_future_review(self):
        for date in (dt.date(2026,12,6),dt.date(2026,12,9)):
            self.assertFalse(m.assess(*fixture(),date)["nodeRuntimeSecurityGatePassed"])

    def test_wrong_runtime_or_duplicate_index(self):
        runtime,index,policy=fixture()
        with self.assertRaises(ValueError): m.assess(runtime,index+[index[0]],policy,dt.date(2026,12,8))
        runtime["binarySha256"]="not-a-hash"
        with self.assertRaises(ValueError): m.assess(runtime,index,policy,dt.date(2026,12,8))

if __name__=="__main__": unittest.main()
