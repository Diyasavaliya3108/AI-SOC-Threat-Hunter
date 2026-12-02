import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from threat_hunter import analyze
class TestHunter(unittest.TestCase):
    def test_detects_bruteforce_and_log_clear(self):
        rows=[{"event_id":"4625","source_ip":"1.2.3.4","account":"a","timestamp":"t"} for _ in range(3)]
        rows += [{"event_id":"1102","timestamp":"t"}]
        kinds={x["type"] for x in analyze(rows)}
        self.assertIn("possible_brute_force",kinds); self.assertIn("security_log_cleared",kinds)
if __name__=="__main__": unittest.main()
