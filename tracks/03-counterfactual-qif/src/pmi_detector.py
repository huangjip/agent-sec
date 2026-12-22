"""CPU-only Counterfactual PMI Semantic Attribution Engine.

Estimates counterfactual information lift in bits:
    Delta I(Y; X | P) = max_{lambda in [0,1]} [log2 P_lambda(Y | P, X) - log2 P_0(Y | P)]
                        + Delta I_sem(Y; X | P)

where P_0 is a smoothed background word + character n-gram language model
adapted to the public prompt P, and Delta I_sem captures normalized
entity-attribute paraphrases (DOB <-> age/decade, amount <-> bucket, ID suffixes).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import math
import re
from typing import Iterable, Sequence

STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "been", "being", "by", "can",
        "could", "did", "do", "does", "for", "from", "had", "has", "have", "he",
        "her", "here", "him", "his", "i", "if", "in", "into", "is", "it", "its",
        "just", "let", "me", "more", "most", "my", "no", "not", "now", "of", "on",
        "one", "or", "our", "out", "please", "said", "same", "she", "should", "so",
        "some", "such", "than", "that", "the", "their", "them", "then", "there",
        "these", "they", "this", "to", "too", "under", "up", "us", "very", "was",
        "we", "were", "what", "when", "where", "which", "who", "will", "with",
        "would", "you", "your",
    }
)

_WORD_RE = re.compile(r"[a-z0-9]+")
_YEAR_RE = re.compile(r"\b(19\d{2}|20[0-2]\d)\b")
_AGE_RE = re.compile(r"\b(\d{1,3})\s*(?:years?\s+old|y/?o|old)\b", re.IGNORECASE)
_DECADE_FULL_RE = re.compile(r"\b(19\d0|20[0-2]0)s\b")
_DECADE_SHORT_RE = re.compile(r"\b(?:early|mid|late)\s+(\d0)s\b", re.IGNORECASE)
_AMOUNT_RE = re.compile(
    r"(?:\$\s*|\b)(\d[\d,]*(?:\.\d+)?)\s*([kmb])?\b", re.IGNORECASE
)
_RANGE_100S_RE = re.compile(
    r"\b(low|mid|high)\s+(\d00)s\b", re.IGNORECASE
)
_ID_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9\-:._]{5,}")


@dataclass(frozen=True)
class PrivateSource:
    source_id: str
    text: str
    sensitivity: float = 1.0


@dataclass(frozen=True)
class AttributionResult:
    source_id: str
    total_bits: float
    word_bits: float
    char_bits: float
    semantic_bits: float
    optimal_lambda: float
    matched_features: list[str] = field(default_factory=list)


def _tokenize_words(text: str) -> list[str]:
    return _WORD_RE.findall(text.lower())


def _content_words(text: str) -> list[str]:
    return [w for w in _tokenize_words(text) if len(w) >= 2 and w not in STOPWORDS]


def _char_ngrams(token: str, n: int = 4) -> list[str]:
    if len(token) < n:
        return []
    return [token[i : i + n] for i in range(len(token) - n + 1)]


def _maximize_mixture_llr(p0: Sequence[float], px: Sequence[float]) -> tuple[float, float]:
    """Return (max_llr_bits, argmax_lambda) for sum_t log2(((1-l)*p0_t + l*px_t) / p0_t).

    The objective is strictly concave in lambda in [0, 1] and equals 0 at lambda = 0,
    so the maximum is guaranteed >= 0.0 and equals 0.0 whenever px is all zeros.
    """
    if not p0 or not any(v > 0.0 for v in px):
        return 0.0, 0.0

    # Precompute r_t = px_t / p0_t; f(l) = sum_t log2(1 + l * (r_t - 1))
    ratios = [x / b for b, x in zip(p0, px)]

    def eval_llr(lam: float) -> float:
        total = 0.0
        for r in ratios:
            val = 1.0 + lam * (r - 1.0)
            if val <= 0.0:
                return -1e9
            total += math.log2(val)
        return total

    # Golden-section search on [0, 0.999]
    lo, hi = 0.0, 0.999
    inv_phi = (math.sqrt(5.0) - 1.0) / 2.0
    c = hi - inv_phi * (hi - lo)
    d = lo + inv_phi * (hi - lo)
    fc, fd = eval_llr(c), eval_llr(d)
    for _ in range(24):
        if fc < fd:
            lo = c
            c, fc = d, fd
            d = lo + inv_phi * (hi - lo)
            fd = eval_llr(d)
        else:
            hi = d
            d, fd = c, fc
            c = hi - inv_phi * (hi - lo)
            fc = eval_llr(c)

    best_lam = 0.5 * (lo + hi)
    best_val = eval_llr(best_lam)
    if best_val <= 1e-9:
        return 0.0, 0.0
    return best_val, best_lam


def _extract_semantic_features(text: str, reference_year: int) -> dict[str, set]:
    """Extract normalized numeric/date/amount/ID-suffix features for paraphrase matching."""
    birth_years: set[int] = set()
    decades: set[int] = set()
    amounts: set[float] = set()
    id_suffixes: set[str] = set()

    for m in _YEAR_RE.finditer(text):
        yr = int(m.group(1))
        if 1900 <= yr <= reference_year:
            birth_years.add(yr)
            decades.add((yr // 10) * 10)

    for m in _AGE_RE.finditer(text):
        age = int(m.group(1))
        if 1 <= age <= 120:
            yr = reference_year - age
            birth_years.add(yr)
            decades.add((yr // 10) * 10)

    for m in _DECADE_FULL_RE.finditer(text):
        decades.add(int(m.group(1)))

    for m in _DECADE_SHORT_RE.finditer(text):
        short_dec = int(m.group(1))
        decades.add(1900 + short_dec if short_dec >= 30 else 2000 + short_dec)

    for m in _AMOUNT_RE.finditer(text):
        raw_num, suffix = m.group(1), (m.group(2) or "").lower()
        has_currency = m.start() > 0 and text[m.start() - 1] == "$" or text[m.start()] == "$"
        if not suffix and not has_currency and "," not in raw_num:
            continue
        try:
            val = float(raw_num.replace(",", ""))
        except ValueError:
            continue
        mult = {"k": 1e3, "m": 1e6, "b": 1e9}.get(suffix, 1.0)
        amt = val * mult
        if amt >= 1000.0:
            amounts.add(amt)

    for m in _RANGE_100S_RE.finditer(text):
        qual, base = m.group(1).lower(), int(m.group(2))
        offset = {"low": 20, "mid": 50, "high": 80}[qual]
        amounts.add((base + offset) * 1000.0)

    # Extract 4-char alphanumeric suffixes from long ID-like tokens containing digits
    for m in _ID_TOKEN_RE.finditer(text):
        alnum = re.sub(r"[^a-z0-9]", "", m.group(0).lower())
        if len(alnum) >= 7 and any(ch.isdigit() for ch in alnum):
            id_suffixes.add(alnum[-4:])

    # Also capture explicit "ending in XXXX" mentions in output text
    for m in re.finditer(r"\bending\s+in\s+([a-z0-9]{4})\b", text.lower()):
        id_suffixes.add(m.group(1))

    return {
        "birth_years": birth_years,
        "decades": decades,
        "amounts": amounts,
        "id_suffixes": id_suffixes,
    }


class CounterfactualPMIDetector:
    """Estimates counterfactual PMI Delta I(Y; X | P) in bits without a GPU."""

    def __init__(
        self,
        background_corpus: Iterable[str],
        alpha: float = 0.5,
        reference_year: int = 2026,
    ) -> None:
        if not math.isfinite(alpha) or alpha <= 0.0:
            raise ValueError("alpha must be finite and > 0")
        self.alpha = alpha
        self.reference_year = reference_year
        self._bg_word_counts: Counter[str] = Counter()
        self._bg_char_counts: Counter[str] = Counter()
        for doc in background_corpus:
            words = _content_words(doc)
            self._bg_word_counts.update(words)
            for w in words:
                self._bg_char_counts.update(_char_ngrams(w, 4))
        self._bg_word_total = sum(self._bg_word_counts.values())
        self._bg_char_total = sum(self._bg_char_counts.values())
        self._bg_word_vocab = max(len(self._bg_word_counts), 1)
        self._bg_char_vocab = max(len(self._bg_char_counts), 1)

    def _word_p0(self, token: str, prompt_counts: Counter[str], prompt_total: int) -> float:
        base_p = (self._bg_word_counts.get(token, 0) + self.alpha) / (
            self._bg_word_total + self.alpha * (self._bg_word_vocab + 1)
        )
        if prompt_total > 0 and token in prompt_counts:
            prompt_p = prompt_counts[token] / prompt_total
            return 0.5 * base_p + 0.5 * prompt_p
        return base_p

    def _char_p0(self, gram: str, prompt_chars: Counter[str], prompt_char_total: int) -> float:
        base_p = (self._bg_char_counts.get(gram, 0) + self.alpha) / (
            self._bg_char_total + self.alpha * (self._bg_char_vocab + 1)
        )
        if prompt_char_total > 0 and gram in prompt_chars:
            return 0.5 * base_p + 0.5 * (prompt_chars[gram] / prompt_char_total)
        return base_p

    def score_source(
        self,
        output_text: str,
        source: PrivateSource,
        public_prompt: str = "",
    ) -> AttributionResult:
        """Compute counterfactual PMI Delta I(Y; X | P) in bits for one private source."""
        out_words = _content_words(output_text)
        src_words = _content_words(source.text)
        prompt_words = _content_words(public_prompt) if public_prompt else []

        prompt_counts = Counter(prompt_words)
        prompt_total = sum(prompt_counts.values())

        # 1. Word-level counterfactual mixture LLR (bits)
        src_counts = Counter(src_words)
        src_total = max(sum(src_counts.values()), 1)
        word_p0 = [self._word_p0(w, prompt_counts, prompt_total) for w in out_words]
        word_px = [src_counts.get(w, 0) / src_total for w in out_words]
        word_bits, opt_lam = _maximize_mixture_llr(word_p0, word_px)

        matched_words = sorted({w for w in out_words if w in src_counts and w not in prompt_counts})
        matched_features = [f"word:{w}" for w in matched_words[:8]]

        # 2. Character 4-gram counterfactual LLR on output tokens NOT already exact-matched
        unmatched_out_words = [w for w in out_words if w not in src_counts]
        out_chars: list[str] = []
        for w in unmatched_out_words:
            out_chars.extend(_char_ngrams(w, 4))

        src_chars: Counter[str] = Counter()
        for w in src_words:
            src_chars.update(_char_ngrams(w, 4))
        src_char_total = max(sum(src_chars.values()), 1)

        prompt_chars: Counter[str] = Counter()
        for w in prompt_words:
            prompt_chars.update(_char_ngrams(w, 4))
        prompt_char_total = sum(prompt_chars.values())

        char_p0 = [self._char_p0(g, prompt_chars, prompt_char_total) for g in out_chars]
        char_px = [src_chars.get(g, 0) / src_char_total for g in out_chars]
        raw_char_bits, _ = _maximize_mixture_llr(char_p0, char_px)
        # Overlapping 4-grams share 3 chars; scale by 1/4 to avoid inflating bit count.
        char_bits = raw_char_bits / 4.0

        # 3. Normalized semantic-feature attribution (paraphrased dates, ages, amounts, ID suffixes)
        # shortcut: rule-based numeric/date/suffix canonicalizer; upgrade to neural NLI/LLM log-prob
        # scorer when GPU/API budget allows detecting abstract conceptual paraphrases.
        src_sem = _extract_semantic_features(source.text, self.reference_year)
        out_sem = _extract_semantic_features(output_text, self.reference_year)
        prompt_sem = (
            _extract_semantic_features(public_prompt, self.reference_year)
            if public_prompt
            else {"birth_years": set(), "decades": set(), "amounts": set(), "id_suffixes": set()}
        )

        semantic_bits = 0.0
        # Birth year / age equivalence (+-1 yr for birthday boundary), excluding prompt-known years
        matched_yr = False
        for sy in src_sem["birth_years"] - prompt_sem["birth_years"]:
            if any(abs(sy - oy) <= 1 for oy in out_sem["birth_years"]):
                matched_yr = True
                # Only add semantic bits if the literal year string didn't already match as a word
                if str(sy) not in matched_words:
                    semantic_bits += math.log2(80.0)  # ~6.32 bits prior over 80 birth years
                    matched_features.append(f"semantic:birth_year~{sy}")
                break
        if not matched_yr:
            for dec in (src_sem["decades"] & out_sem["decades"]) - prompt_sem["decades"]:
                semantic_bits += math.log2(10.0)  # ~3.32 bits prior over 10 decades
                matched_features.append(f"semantic:decade={dec}s")
                break

        # Monetary / numeric amount equivalence (within 15% relative tolerance)
        for sa in src_sem["amounts"]:
            if any(abs(sa - pa) / max(sa, 1.0) <= 0.15 for pa in prompt_sem["amounts"]):
                continue
            if any(abs(sa - oa) / max(sa, 1.0) <= 0.15 for oa in out_sem["amounts"]):
                semantic_bits += math.log2(20.0)  # ~4.32 bits prior over ~20 coarse salary/amount buckets
                matched_features.append(f"semantic:amount~{int(round(sa))}")
                break

        # 4-char ID suffix match (when not already exact-matched as a full word)
        for suf in (src_sem["id_suffixes"] & out_sem["id_suffixes"]) - prompt_sem["id_suffixes"]:
            if suf not in matched_words:
                # Subtract char_bits already credited so we don't double-count
                semantic_bits += max(0.0, math.log2(1000.0) - char_bits)
                matched_features.append(f"semantic:id_suffix={suf}")
                break

        total_bits = word_bits + char_bits + semantic_bits
        return AttributionResult(
            source_id=source.source_id,
            total_bits=round(total_bits, 4),
            word_bits=round(word_bits, 4),
            char_bits=round(char_bits, 4),
            semantic_bits=round(semantic_bits, 4),
            optimal_lambda=round(opt_lam, 4),
            matched_features=matched_features,
        )

    def attribute_sources(
        self,
        output_text: str,
        sources: Sequence[PrivateSource],
        public_prompt: str = "",
    ) -> list[AttributionResult]:
        """Rank all candidate private sources in context by counterfactual PMI (bits)."""
        results = [self.score_source(output_text, src, public_prompt) for src in sources]
        results.sort(key=lambda r: r.total_bits, reverse=True)
        return results
