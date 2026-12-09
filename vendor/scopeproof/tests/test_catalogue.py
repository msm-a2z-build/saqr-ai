"""The weakness catalogue: CWE and CAPEC kept apart from the vulnerability index."""
import os
import tempfile
import unittest
import zipfile
from io import BytesIO

from scopeproof import catalogue

CWE_XML = """<Weaknesses xmlns="http://cwe.mitre.org/cwe-7">
<Weakness ID="74" Name="Improper Neutralization" Abstraction="Class" Status="Stable">
  <Description>the parent of the injection family</Description>
</Weakness>
<Weakness ID="89" Name="SQL Command Injection" Abstraction="Base" Status="Stable">
  <Description>user input reaches a sql command</Description>
  <Related_Weaknesses>
    <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1000"/>
  </Related_Weaknesses>
  <Common_Consequences>
    <Consequence><Scope>Confidentiality</Scope><Impact>Read Application Data</Impact></Consequence>
  </Common_Consequences>
  <Potential_Mitigations>
    <Mitigation><Phase>Implementation</Phase><Description>use bound parameters</Description></Mitigation>
  </Potential_Mitigations>
</Weakness>
<Weakness ID="79" Name="Cross-site Scripting" Abstraction="Base" Status="Stable">
  <Description>input reaches the page</Description>
  <Related_Weaknesses>
    <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1000"/>
  </Related_Weaknesses>
</Weakness>
</Weaknesses>"""

CAPEC_XML = """<Attack_Patterns xmlns="http://capec.mitre.org/capec-3">
<Attack_Pattern ID="66" Name="SQL Injection" Abstraction="Standard" Status="Draft"
                Likelihood_Of_Attack="High" Typical_Severity="High">
  <Description>inject sql through a parameter</Description>
  <Related_Weaknesses>
    <Related_Weakness CWE_ID="89"/>
  </Related_Weaknesses>
  <Taxonomy_Mappings>
    <Taxonomy_Mapping Taxonomy="ATTACK"><Entry_ID>T1190</Entry_ID></Taxonomy_Mapping>
  </Taxonomy_Mappings>
</Attack_Pattern>
<Attack_Pattern ID="7" Name="Blind SQL Injection" Abstraction="Detailed" Status="Draft">
  <Description>infer the data one bit at a time</Description>
  <Related_Weaknesses>
    <Related_Weakness CWE_ID="89"/>
  </Related_Weaknesses>
</Attack_Pattern>
</Attack_Patterns>"""


class CatalogueTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "cve.db")
        self.cwe = catalogue.load_cwe(self.db, CWE_XML.encode("utf-8"))
        self.capec = catalogue.load_capec(self.db, CAPEC_XML.encode("utf-8"))

    def test_the_catalogue_keeps_every_entry_it_was_given(self):
        self.assertEqual(self.cwe["weaknesses"], 3)
        self.assertEqual(self.capec["patterns"], 2)
        self.assertEqual(self.capec["targets"], 2)
        self.assertEqual(self.capec["techniques"], 1)

    def test_every_row_carries_its_own_source_and_fetch_date(self):
        found = catalogue.weakness(self.db, 89)
        self.assertEqual(found["source"], "cwe")
        self.assertTrue(found["fetched_at"])
        rows = catalogue.stats(self.db)
        self.assertEqual(rows["patterns"], 2)
        self.assertEqual(rows["weaknesses"], 3)

    def test_the_hierarchy_survives_loading(self):
        found = catalogue.weakness(self.db, 89)
        self.assertEqual(found["parents"], [74])
        self.assertEqual(found["children"], [])
        parent = catalogue.weakness(self.db, 74)
        self.assertEqual(parent["children"], [79, 89])

    def test_a_weakness_names_the_patterns_worth_trying_and_back(self):
        self.assertEqual([p["capec_id"] for p in catalogue.patterns_for(self.db, 89)], [7, 66])
        self.assertEqual([w["cwe_id"] for w in catalogue.weaknesses_for(self.db, 66)], [89])

    def test_a_finding_is_labelled_with_its_weakness(self):
        weak = catalogue.for_finding(self.db, {"title": "SQL injection in the search box"})
        self.assertEqual(weak["cwe"]["id"], 89)
        self.assertEqual([p["id"] for p in weak["capec"]], [7, 66])
        self.assertIn("not evidence about the target", weak["note"])

    def test_a_findings_own_cwe_field_wins_over_the_wording(self):
        weak = catalogue.for_finding(self.db, {"title": "cross-site scripting", "cwe": "CWE-89"})
        self.assertEqual(weak["cwe"]["id"], 89)

    def test_a_finding_the_catalogue_cannot_place_gets_no_label(self):
        self.assertEqual(catalogue.for_finding(self.db, {"title": "open s3 bucket listing"}), {})
        self.assertEqual(catalogue.for_finding(self.db, {}), {})

    def test_a_missing_index_yields_nothing_instead_of_an_error(self):
        self.assertEqual(catalogue.for_finding(os.path.join(self.dir, "nope.db"), {"cwe": 89}), {})
        self.assertEqual(catalogue.weakness(os.path.join(self.dir, "nope.db"), 89), {})

    def test_the_zip_mitre_ships_is_accepted(self):
        buffer = BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("cwec.xml", CWE_XML)
        other = os.path.join(self.dir, "zip.db")
        row = catalogue.load_cwe(other, buffer.getvalue())
        self.assertEqual(row["weaknesses"], 3)

    def test_a_weakness_is_not_stored_as_an_advisory(self):
        # a weakness is a class of mistake, not a defect in a named product
        import sqlite3
        db = sqlite3.connect(self.db)
        names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        db.close()
        self.assertIn("weaknesses", names)
        self.assertNotIn("advisories", names)


if __name__ == "__main__":
    unittest.main()
