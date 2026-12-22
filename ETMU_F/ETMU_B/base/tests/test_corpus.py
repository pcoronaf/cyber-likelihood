"""Unit tests with artificial records. No external datasets required."""
import csv
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from corpus_audit import (PUBLIC, PROFILES, decisions, compare, audit_sample,
                          shingles, jaccard, profile)
from run_corpus import inputs, load


def examples():
    return [dict(id=str(i), source="VCDB", summary=t) for i, t in enumerate(
        ["one small test", "One    small Test", "Something completely different"])]


class Audit(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = Path(d.name)
        self.w = csv.writer(io.StringIO())

    def test_profiles(self):
        self.assertEqual([len(i) for i in PROFILES.values()], [4,4,3,8])
        with self.assertRaises(ValueError):
            list(inputs({"profile":"august-public","sources":{}}))

    def test_versions(self):
        with self.assertRaisesRegex(ValueError, "Missing source version"):
            list(inputs({"profile":"august-public","sources":dict.fromkeys(PUBLIC,{})}))

    def test_lsh_candidates(self):
        self.assertEqual(decisions(examples(), lambda i: [2,1,0], False, self.w), {1,2})
        self.assertEqual(decisions(examples(), lambda i: [2,1,0], True, self.w), {1})

    def test_inclusive(self):
        self.assertEqual(jaccard(set(range(23)),set(range(25))), .92)
        self.assertEqual(shingles(" A  B "), {"a b"})

    def test_missed(self):
        result = audit_sample(examples(), lambda i: [], self.w)
        self.assertEqual((result["missed"],result["qualified"]), (1,1))
        self.assertIsNone(audit_sample(examples()[:1], lambda i: [], self.w)["recall"])

    def test_duplicate_ids(self):
        a, b = self.path/"a", self.path/"b"
        a.write_text("source,id,summary\nVCDB,a,first\nVCDB,a,second\nVCDB,a,first\n")
        b.write_text("source,id,summary\nVCDB,a,second\nVCDB,a,third\nSIEM_STH_CSV,b,item\n")
        self.assertEqual(compare(a,b,self.path/"out"),
            dict(left_only=2,right_only=1,shared=1,net_right_minus_left=-1))

    def test_loader(self):
        a = self.path / "source.csv"
        a.write_text("record_id,narrative\n1,short\n2,\n3,"+"x"*40+"\n")
        fake = SimpleNamespace(clean=lambda x:x or "", uid=lambda t,x:t+x)
        r, s = load(fake,"SIEM_STH_CSV",a,[a])
        self.assertEqual((len(r),s["received"],s["empty"],s["short"]),(1,3,1,1))

    def test_metadata(self):
        a = self.path/"source.csv"
        a.write_text("record_id,org_id,sector,observation_month,source_class,attack_family,narrative\n"
                     "a,ORG001,A,2024-01,x,m,alpha\nb,ORG001,B,2024-01,x,m,beta\n")
        self.assertEqual(profile(a)["sectors_per_code"], {2:1})
