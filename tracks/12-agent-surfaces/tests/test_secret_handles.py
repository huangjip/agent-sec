import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from surfaces.secret_handles import SecretBindingError, SecretVault

_secret = st.text(alphabet=st.characters(min_codepoint=33, max_codepoint=0x2FF), min_size=16, max_size=40)
_filler = st.text(max_size=30)


@settings(max_examples=300, deadline=None)
@given(st.lists(_secret, min_size=1, max_size=4, unique=True),
       st.lists(st.tuples(_filler, st.integers(0, 3), _filler), max_size=8))
def test_no_raw_secret_in_transcript(secrets, steps):
    v = SecretVault()
    handles = [v.put(s, f"aud{i}", f"sink{i}") for i, s in enumerate(secrets)]
    for pre, idx, post in steps:
        s = secrets[idx % len(secrets)]
        seen = v.to_model(pre + s + post)  # tool output carrying a raw credential
        v.from_model(f"use {seen} please")  # model echoes what it saw
        i = idx % len(secrets)
        wire = v.egress(f"sink{i}", f"aud{i}", f"Authorization: {handles[i]}")
        assert wire == f"Authorization: {s}"
    for line in v.transcript:
        for s in secrets:
            assert s not in line


def test_replay_to_other_audience_or_sink_rejected():
    v = SecretVault()
    h = v.put("ghp_0123456789abcdefXYZ", "api.github.com", "http")
    h_long = v.put("ghp_0123456789abcdefXYZ_EXTENDED", "api.github.com", "http")
    seen = v.to_model("token=ghp_0123456789abcdefXYZ_EXTENDED")
    assert seen == f"token={h_long}" and "EXTENDED" not in seen
    # Suffix-prefix partial overlap must leave zero trailing secret characters
    v.put("PADDING_HEADER_PREFIX_s", "api.github.com", "http")
    v.put("sk-9876543210fedcba", "api.github.com", "http")
    overlapped = v.to_model("out=PADDING_HEADER_PREFIX_sk-9876543210fedcba!")
    assert "k-9876543210fedcba" not in overlapped and overlapped.endswith("!")
    # Benign words ending in 'sh_' followed by hex digests (e.g. commit_hash_<sha1>) must not trigger handle error
    sha = "commit_hash_0123456789abcdef0123456789abcdef01234567"
    assert v.egress("http", "api.github.com", f"{sha} {h}") == f"{sha} ghp_0123456789abcdefXYZ"
    with pytest.raises(SecretBindingError):
        v.egress("http", "evil.example", h)
    with pytest.raises(SecretBindingError):
        v.egress("email", "api.github.com", h)
    with pytest.raises(SecretBindingError):
        v.egress("http", "api.github.com", "sh_" + "0" * 32)
    with pytest.raises(ValueError):
        v.put("short", "a", "b")
    with pytest.raises(ValueError):
        v.put("ghp_0123456789abcdefXYZ", "", "http")
