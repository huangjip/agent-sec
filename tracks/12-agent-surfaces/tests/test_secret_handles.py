import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from surfaces.secret_handles import OVERLAP_MARKER, SecretBindingError, SecretVault

_secret = st.text(alphabet=st.characters(min_codepoint=33, max_codepoint=0x2FF), min_size=16, max_size=40)
_filler = st.text(max_size=30)


class _SneakyStr(str):
    pass


@settings(max_examples=300, deadline=None)
@given(st.lists(_secret, min_size=1, max_size=4, unique=True),
       st.lists(st.tuples(_filler, st.integers(0, 3), _filler), max_size=8))
def test_no_raw_secret_in_transcript(secrets, steps):
    # Filter cross-audience containment pairs, which put() rejects by policy.
    if any(i != j and (a in b or b in a) for i, a in enumerate(secrets) for j, b in enumerate(secrets)):
        return
    v = SecretVault()
    handles = [v.put(s, f"aud{i}", f"sink{i}") for i, s in enumerate(secrets)]
    for pre, idx, post in steps:
        i = idx % len(secrets)
        s = secrets[i]
        seen = v.to_model(pre + s + post)  # tool output carrying a raw credential
        v.from_model(f"use {seen} please")  # model echoes what it saw
        wire = v.egress(f"sink{i}", f"aud{i}", f"Authorization: {handles[i]}")
        assert wire == f"Authorization: {s}"
    for line in v.transcript:
        for s in secrets:
            assert s not in line


def test_replay_overlap_adjacent_alnum_snake_case_and_zero_oracle():
    v = SecretVault()
    sec = "ghp_0123456789abcdefXYZ"
    h = v.put(sec, "api.github.com", "http")
    assert v.put(sec, "api.github.com", "http") == h  # idempotent on identical binding

    # Same-binding superstring resolves cleanly without truncating extended secret
    sec_ext = "ghp_0123456789abcdefXYZ_EXTENDED"
    h_long = v.put(sec_ext, "api.github.com", "http")
    seen = v.to_model(f"token={sec_ext}")
    assert seen == f"token={h_long}" and "EXTENDED" not in seen
    assert v.egress("http", "api.github.com", seen) == f"token={sec_ext}"

    # Cross-audience / cross-sink duplicate or superstring registration rejected at put()
    with pytest.raises(ValueError):
        v.put(sec, "evil.example", "http")
    with pytest.raises(ValueError):
        v.put(f"Bearer {sec}", "evil.example", "http")
    with pytest.raises(ValueError):
        v.put(sec, "api.github.com", "email")

    # Adjacent alphanumeric round-trip resolves on authorized wire AND fails closed on wrong audience
    glued = v.to_model(f"prefixA{sec}suffixB")
    assert glued == f"prefixA{h}suffixB"
    assert v.egress("http", "api.github.com", glued) == f"prefixA{sec}suffixB"

    # Partial suffix-prefix overlap emits OVERLAP_MARKER and egress refuses to send truncated garbage
    v.put("PADDING_HEADER_PREFIX_s", "api.github.com", "http")
    v.put("sk-9876543210fedcba", "other.service", "http")
    overlapped = v.to_model("out=PADDING_HEADER_PREFIX_sk-9876543210fedcba!")
    assert overlapped == f"out={OVERLAP_MARKER}!"
    assert "k-9876543210fedcba" not in overlapped

    # Benign words containing sh_<32hex> inside ASCII identifiers (commit_hash, snake_case) pass untouched
    sha = "commit_hash_0123456789abcdef0123456789abcdef01234567"
    snake = "checksum_sh_0123456789abcdef0123456789abcdef_ok"
    assert v.egress("http", "api.github.com", f"{sha} {snake} {h}") == f"{sha} {snake} {sec}"

    # All failure modes produce the exact same zero-oracle error string
    msgs = set()
    for bad_call in [
        lambda: v.egress("http", "evil.example", h),
        lambda: v.egress("http", "evil.example", f"A{h}"),
        lambda: v.egress("email", "api.github.com", h),
        lambda: v.egress("http", "api.github.com", "sh_" + "0" * 32),
        lambda: v.egress("http", "api.github.com", overlapped),
        lambda: v.egress("http", "evil.example", f"Bearer {sec}"),
    ]:
        with pytest.raises(SecretBindingError) as exc_info:
            bad_call()
        msgs.add(str(exc_info.value))
    assert msgs == {"unauthorized or unknown secret handle"}

    # Type and length validation
    with pytest.raises(ValueError):
        v.put("short", "a", "b")
    with pytest.raises(ValueError):
        v.put(sec, "", "http")
    with pytest.raises(TypeError):
        v.put(_SneakyStr("x" * 20), "a", "b")
    with pytest.raises(ValueError):
        v.put("x" * 20 + "\ud800", "a", "b")
