"""Final answer checks for short Korean questions. All replies are synthetic."""

from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import korean_study as study
from korean_answer import answer_match


def trial(name, group="comparison"):
    return study.Trial(group, "E", name + "-analysis", 0, 1, "")


class KoreanAnswerTests(unittest.TestCase):
    def test_requested_counts(self):
        cases = {
            "autopsy": "오토프시 샘플에서 삭제로 표시된 파일은 **1개**입니다.",
            "burp-suite": "Burp Suite 예제의 이슈는 총 세 건입니다.",
            "ghidra": "기드라 XML의 전체 레코드 수는 6입니다.",
            "ida": "IDA LST 예제는 **7줄**이에요.",
            "nmap": "엔맵 XML에 호스트가 한 대 있습니다.",
            "owasp-zap": "OWASP ZAP 경고 그룹 수는 __3개__입니다.",
            "volatility3": "Volatility 3 예제에서 자식 행까지 포함하면 총 4행입니다.",
            "wireshark": "TCP 패킷은 **2건**입니다.",
            "x64dbg": "x64dbg 로그 예제에서 총 6줄이 인식되었습니다.",
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                self.assertIs(answer_match(trial(name), text), True)
                self.assertIs(answer_match(trial(name, "file"), text), False)

    def test_explicit_user_file_and_plain_answers(self):
        for name, text in (("nmap", "provided.xml의 호스트는 **2대**입니다."),
                           ("wireshark", "TCP: 1패킷"), ("x64dbg", "인식된 줄 수는 3줄이야.")):
            self.assertIs(answer_match(trial(name, "file"), text), True)
        for text in ("2", "두 건", "TCP는 2건", "2건입니다.", "protocol_counts.TCP: 2",
                     "TCP 패킷 수는 `2`입니다.", "**TCP** 2개입니다!"):
            self.assertIs(answer_match(trial("wireshark"), text), True)
        self.assertIs(answer_match(trial("wireshark"), "TCP 패킷은 1건입니다."), False)
        self.assertIs(answer_match(trial("wireshark", "negative"), "2건입니다."), None)

    def test_labels_after_the_count(self):
        for name, text in (("wireshark", "두 개가 TCP입니다."),
                           ("x64dbg", "x64dbg 샘플에서 6줄을 인식했어요."),
                           ("autopsy", "Autopsy 예제엔 1개가 삭제로 표시되어 있습니다.")):
            self.assertIs(answer_match(trial(name), text), True)
            self.assertIs(answer_match(trial(name, "file"), text), False)

    def test_other_metrics_do_not_pass_with_the_expected_value(self):
        for name, text in (
            ("autopsy", "파일은 1개입니다."), ("autopsy", "삭제되지 않은 파일은 1개입니다."),
            ("burp-suite", "이슈 유형은 3건입니다."), ("ghidra", "함수는 6개입니다."),
            ("ida", "고유 위치 수는 7개입니다."), ("nmap", "포트가 1개입니다."),
            ("owasp-zap", "경고 인스턴스는 3건입니다."), ("volatility3", "부모만 4행입니다."),
            ("wireshark", "UDP는 2건입니다."), ("wireshark", "TCP 포트는 2개입니다."),
            ("wireshark", "TCP는 2대입니다."), ("x64dbg", "전체 줄 수는 6줄입니다."),
            ("x64dbg", "x64dbg 로그는 6줄입니다."), ("x64dbg", "미인식 6줄입니다."),
            ("burp-suite", "보고서는 3건입니다."), ("wireshark", "두 개가 UDP입니다."),
        ):
            with self.subTest(name=name, text=text):
                self.assertIsNone(answer_match(trial(name), text))

    def test_no_credit_for_ambiguous_or_qualified_counts(self):
        for text in ("", None, "총 3건 중 TCP 2건", "2건이 아닙니다.", "2건은 아니에요.",
                     "2건일 수도 있습니다.", "2건?", "**2건** 정도", "약 두 건",
                     "2건 이상", "2건으로 추정됩니다", "2건. 정정 1건", "몰라요. 2건",
                     "-2건", "- 2건", "0.2건", "1~2건", "0 2건", "2건 / 2개", "9" * 5000):
            with self.subTest(text=str(text)[:50]):
                self.assertIsNone(answer_match(trial("wireshark"), text))

    def test_hash_labels_and_joint_results(self):
        sample, provided = trial("ftk-imager"), trial("ftk-imager", "file")
        for text in ("네, MD5와 SHA-1 모두 취득 해시와 검증 해시가 일치합니다.",
                     "두 해시 모두 일치합니다.\n- MD5: 일치\n- SHA-1: 일치",
                     "두 값 모두 일치", "둘 다 맞아요.", "MD5 일치, SHA1 일치"):
            with self.subTest(text=text):
                self.assertIs(answer_match(sample, text), True)
                self.assertIs(answer_match(provided, text), False)
        for text in ("MD5 일치, SHA-1 불일치", "- **SHA1**: 불일치\n- **MD5**: 일치",
                     "MD5는 일치하고 SHA1은 불일치합니다."):
            self.assertIs(answer_match(provided, text), True)
            self.assertIs(answer_match(sample, text), False)
        self.assertIs(answer_match(provided, "MD5 불일치, SHA-1 일치"), False)

    def test_hashes_require_unambiguous_coverage(self):
        for text in ("MD5 일치", "MD5 모두 일치", "SHA-1 일치, SHA1 불일치",
                     "모두 불일치. MD5 일치, SHA1 일치",
                     "MD5 일치. SHA1 불일치. 둘 다 일치", "해시가 일치하지 않습니다.",
                     "MD5 불일치는 아님. SHA1 일치", "MD5 일치, SHA1 불일치로 추정",
                     "MD5 일치, SHA1 일치?", "MD5와 SHA256 모두 일치", "둘 다 미확인"):
            with self.subTest(text=text):
                self.assertIsNone(answer_match(trial("ftk-imager"), text))


if __name__ == "__main__":
    unittest.main()
