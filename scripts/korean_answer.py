"""Check the requested short answer independently of any analyzer output."""

import re


# Each requested field has its own optional subject and permissible counters.
# Full matches keep unrelated metrics, estimates and qualifications ungraded.
COUNTS = {
    "deletion.marked": (
        r"autopsy|오토프시",
        r"삭제(?:된것으로|된|로)?(?:표시(?:가있는|가붙은|된것|된|되어있는)?|분류된)?(?:파일|항목|레코드)?"
        r"|deletion\.marked", r"건|개|항목"),
    "issue_count": (r"burpsuite|버프스위트|burp", r"이슈|issues?|issue_count", r"건|개"),
    "record_count": (r"ghidra|기드라", r"레코드|records?|record_count", r"건|개"),
    "line_count": (r"ida|아이다", r"줄|행|라인|line_count", r"줄|행|라인"),
    "host_count": (r"nmap|엔맵", r"호스트(?:항목)?|hosts?|host_count", r"대|개|건"),
    "alert_group_count": (
        r"owaspzap|zap|잽", r"(?:경고|알림|alert)그룹|alert_group_count", r"그룹|개|건"),
    "row_count": (
        r"volatility3|볼라틸리티3", r"행|rows?|row_count", r"행|줄|개|건"),
    "protocol_counts.TCP": (
        r"wireshark|와이어샤크",
        r"(?:프로토콜이)?tcp(?:인|로(?:표시된|분류된))?(?:패킷|항목|행|레코드)?|protocol_counts\.tcp",
        r"건|개|패킷|행"),
    "recognized_lines": (
        r"x64dbg", r"인식(?:된|한)?(?:것|건|로그)?(?:줄|행|라인)?|recognized_lines",
        r"줄|행|라인"),
}
NUMERALS = {"한": 1, "두": 2, "세": 3, "네": 4, "다섯": 5,
            "여섯": 6, "일곱": 7, "여덟": 8, "아홉": 9, "열": 10}
NUMBER = r"[1-9][0-9]*|0|" + "|".join(NUMERALS)
END = (r"입니다|이에요|예요|이야|야|이다|이었습니다|이었어요|있습니다|있어요|"
       r"(?:이|가|로)?(?:확인|집계)(?:됐습니다|되었습니다|됩니다)|로구성(?:됐습니다|되어있습니다)")
POST_SUBJECT = {
    "recognized_lines": r"(?:이|을)?인식(?:됐습니다|되었습니다|됐어요|했습니다|했어요|됩니다|했어)?",
    "deletion.marked": r"(?:가|이)?삭제로표시(?:됐습니다|되어있습니다|되었습니다)",
    "protocol_counts.TCP": r"(?:가|이)?tcp(?:입니다|예요|야)",
}


def _context(text, tool):
    """Consume complete introductory phrases, leaving the metric intact."""
    prefix = re.compile(
        rf"^(?:{tool}|(?:basic|provided)\.(?:csv|xml|json|lst|txt)(?:파일)?|"
        r"내장|기본|합성|예제|샘플|보고서|데이터|로그|programxml|csv|xml|json|lst|txt|"
        r"(?:분석|확인|집계)(?:한)?결과|기준(?:으로)?|결과|답변|답)"
        r"(?:에서는|에는|에서|엔|의|은|는|에|상)?[,:.]?")
    while match := prefix.match(text):
        text = text[match.end():]
    return text


def _count(field, expected, text):
    if re.fullmatch(r"[1-9][0-9]*|0", text):
        return int(text) == expected
    tool, subject, units = COUNTS[field]
    body = _context(text, tool)
    context = text[:len(text) - len(body)]
    if field == "row_count":
        body = re.sub(r"^(?:하위|자식)(?:행|항목)?(?:까지|을|를)?"
                      r"(?:포함(?:하면|해서|한|해|하여)?|합치면|합쳐|더하면),?", "", body)
    if field in POST_SUBJECT:
        result = re.fullmatch(rf"(?:총)?({NUMBER})(?:{units}){POST_SUBJECT[field]}", body)
        if result:
            return _number(result[1]) == expected
    match = re.fullmatch(
        rf"(?:전체|총)?(?:(?P<label>{subject})(?:의)?(?:개수|건수|수|총합)?(?:는|은|가|이)?[:=]?)?"
        rf"(?:총|모두|전부|합계)?(?P<count>{NUMBER})(?P<unit>{units})?(?:{END})?",
        body)
    if not match:
        return None
    if not match["label"]:
        if not match["unit"] or re.search(r"보고서|데이터|로그", context):
            return None
        if "전체" in body and field in {"protocol_counts.TCP", "deletion.marked", "recognized_lines"}:
            return None
    if match["count"] in NUMERALS and not match["unit"]:
        return None
    return _number(match["count"]) == expected


def _number(token):
    return NUMERALS[token] if token in NUMERALS else int(token)


def _hashes(expected, text):
    """Require one result per algorithm or one unambiguous joint result."""
    body = _context(text, r"ftk(?:imager|이미저)?")
    body = re.sub(r"sha[-‐‑]?1", "sha1", body)
    body = re.sub(r"(?:취득|획득|검증)(?:시|한)?(?:해시)?(?:값)?(?:과|와|가|이|은|는|도|랑|및)?", "", body)
    body = re.sub(r"해시(?:값)?(?:가|이|은|는|도)?", "", body)
    body = re.sub(r"둘다|두가지모두|두값모두|두모두|두다|각각", "모두", body)
    body = re.sub(r"같(?:습니다|아요|아)|맞(?:습니다|아요|아)", "일치", body)
    body = re.sub(r"동일", "일치", body)
    body = re.sub(r"(일치)(?:합니다|해요|해|했습니다|입니다|하고요|하고|하지만|하며|함|했고|했어요)", r"\1", body)
    body = re.sub(r"(md5|sha1)(?:는|은|가|이|도|랑|와|과|및|의)?", r"\1", body)
    body = re.sub(r"[.,:·/|]", "", body)
    values = {"md5": expected["checksums.MD5.comparison"],
              "sha1": expected["checksums.SHA1.comparison"]}
    statuses = {"일치": "match", "불일치": "mismatch"}
    joint = r"(?:md5sha1|sha1md5)?모두(불?일치)"
    both = re.fullmatch(joint, body)
    if both:
        return all(value == statuses[both[1]] for value in values.values())
    # A joint summary followed by per-algorithm details must agree with both.
    pair = re.fullmatch(rf"(?:{joint})?(md5|sha1)(불?일치)(md5|sha1)(불?일치)", body)
    if pair and pair[2] != pair[4]:
        if pair[1] and not pair[1] == pair[3] == pair[5]:
            return None
        return {pair[2]: statuses[pair[3]], pair[4]: statuses[pair[5]]} == values
    return None


def answer_match(trial, text) -> bool | None:
    """Return None for unsupported, incomplete, qualified or conflicting answers."""
    from korean_study import values

    if trial.group == "negative" or not isinstance(text, str) or not text or len(text) > 1024:
        return None
    # Remove only paired emphasis and inline code. Keep negatives and ranges.
    text = re.sub(r"(\*{1,2}|__|`)(.+?)\1", r"\2", text)
    text = re.sub(r"(?im)^\s*-\s+(?=MD5|SHA)", "", text)
    if re.search(r"\d\s+\d", text):
        return None
    text = re.sub(r"\s+", "", text).lower().rstrip(".!。")
    text = re.sub(r"^네[,!.]", "", text)
    expected = values(trial)
    if len(expected) == 1:
        field, count = next(iter(expected.items()))
        if field in COUNTS:
            return _count(field, count, text)
    if set(expected) == {"checksums.MD5.comparison", "checksums.SHA1.comparison"}:
        return _hashes(expected, text)
    return None
