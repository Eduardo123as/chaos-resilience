import json
import pathlib
import unittest

from rca import agrupar, crear_prompt

EJEMPLO = pathlib.Path(__file__).parent.parent / "ejemplos" / "reporte.json"


class RcaTest(unittest.TestCase):
    def setUp(self):
        self.grupos = agrupar(json.loads(EJEMPLO.read_text(encoding="utf-8")))

    def test_agrupa_y_prioriza(self):
        self.assertEqual([g["paquete"] for g in self.grupos], ["libdemo", "webdemo"])
        self.assertEqual(self.grupos[0]["severidad"], "CRITICAL")
        self.assertEqual(len(self.grupos[0]["cves"]), 2)

    def test_prompt_incluye_datos(self):
        self.assertIn("CVE-0000-0001", crear_prompt(self.grupos[0]))

    def test_reporte_vacio(self):
        self.assertEqual(agrupar({}), [])


if __name__ == "__main__":
    unittest.main()
