"""S2-2: 스킬의 vuln_classes 태그 — 분류를 주면 그 태그 스킬 + 태그 없는 스킬만, 안 주면 전부(기존 동작)."""
import unittest

from diagnostic_workbench import config, db, prompts
from audit.models import ConfigError


class SkillVulnClassTest(unittest.TestCase):
    def setUp(self):
        try:
            cfg = config.load(None)
            self.conn = db.connect(cfg.dsn)
            db.require_migrated(self.conn, cfg.migrations_dir)
        except ConfigError as e:
            raise unittest.SkipTest(f"DB 불가: {e}") from None
        self.addCleanup(self.conn.close)
        self.addCleanup(self.conn.rollback)  # 테스트 스킬은 커밋하지 않는다
        self.conn.execute("DELETE FROM agent_skills WHERE name LIKE 'zz_s22_%'")
        for name, vc in (("zz_s22_any", []), ("zz_s22_sqli", ["SQLI"]), ("zz_s22_xss", ["XSS"])):
            self.conn.execute("INSERT INTO agent_skills (name, instructions, roles, vuln_classes, updated_by) "
                              "VALUES (%s,'x',ARRAY['worker'],%s,'test')", (name, vc))

    def _names(self, vc):
        text = prompts.skills_for(self.conn, "worker", None, vc)
        return {n for n in ("zz_s22_any", "zz_s22_sqli", "zz_s22_xss") if f"### {n}\n" in text}

    def test_filter(self):
        self.assertEqual(self._names("SQLI"), {"zz_s22_any", "zz_s22_sqli"})
        self.assertEqual(self._names(None), {"zz_s22_any", "zz_s22_sqli", "zz_s22_xss"})
        self.assertEqual(self._names("OTHER"), {"zz_s22_any"})


if __name__ == "__main__":
    unittest.main()
