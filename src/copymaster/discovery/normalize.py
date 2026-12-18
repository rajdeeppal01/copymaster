"""Domain normalization, IDNA/Punycode handling, UTS #39 confusable skeleton, and Aho-Corasick pre-filter."""

from __future__ import annotations

import unicodedata
from collections import deque
from dataclasses import dataclass, field

import idna
import tldextract
from confusable_homoglyphs import confusables

# Common Cyrillic/Greek/Latin-extended single-char confusables fallback table
# to supplement confusable_homoglyphs when producing ASCII comparison skeletons.
_FAST_SKELETON_MAP: dict[str, str] = {
    "а": "a", "à": "a", "á": "a", "â": "a", "ã": "a", "ä": "a", "å": "a", "ɑ": "a",
    "в": "b", "ƅ": "b",
    "с": "c", "ç": "c", "ć": "c", "č": "c",
    "ԁ": "d", "đ": "d",
    "е": "e", "è": "e", "é": "e", "ê": "e", "ë": "e", "ē": "e", "ę": "e",
    "ɡ": "g", "ğ": "g",
    "һ": "h", "н": "h",
    "і": "i", "ı": "i", "ì": "i", "í": "i", "î": "i", "ï": "i", "ӏ": "l", "1": "l",
    "ј": "j",
    "к": "k", "κ": "k",
    "ĺ": "l", "ļ": "l", "ľ": "l", "ł": "l", "ℓ": "l",
    "м": "m",
    "п": "n", "ñ": "n", "ń": "n", "ň": "n",
    "о": "o", "ο": "o", "0": "o", "ò": "o", "ó": "o", "ô": "o", "õ": "o", "ö": "o", "ø": "o",
    "р": "p", "ρ": "p",
    "ԛ": "q",
    "г": "r", "ŕ": "r", "ř": "r",
    "ѕ": "s", "ś": "s", "š": "s", "ş": "s", "5": "s",
    "т": "t", "τ": "t", "ţ": "t",
    "υ": "u", "ù": "u", "ú": "u", "û": "u", "ü": "u",
    "ν": "v", "ѵ": "v",
    "ԝ": "w", "ω": "w",
    "х": "x", "χ": "x",
    "у": "y", "ý": "y", "ÿ": "y",
    "ź": "z", "ž": "z", "ż": "z",
}

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def to_punycode(domain: str) -> str:
    """Convert a Unicode or ASCII domain to normalized lowercase Punycode (ASCII)."""
    clean = domain.strip().lower().rstrip(".")
    if clean.startswith("*."):
        clean = clean[2:]
    try:
        return idna.encode(clean, uts46=True).decode("ascii")
    except idna.IDNAError:
        try:
            return clean.encode("idna").decode("ascii")
        except Exception:
            return clean


def to_unicode_domain(domain: str) -> str:
    """Convert Punycode (`xn--...`) back into Unicode display form."""
    clean = domain.strip().lower().rstrip(".")
    if clean.startswith("*."):
        clean = clean[2:]
    try:
        return idna.decode(clean)
    except Exception:
        try:
            return clean.encode("ascii").decode("idna")
        except Exception:
            return clean


def extract_sld(domain: str) -> str:
    """Extract the registrable second-level domain label (e.g., `paypal` from `login.paypal.com`)."""
    ext = _TLD_EXTRACTOR(to_unicode_domain(domain))
    return ext.domain.lower()


def extract_registered_domain(domain: str) -> str:
    """Extract registrable domain (e.g., `paypal.com` from `sub.paypal.com`)."""
    ext = _TLD_EXTRACTOR(to_punycode(domain))
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return to_punycode(domain)


def confusable_skeleton(text: str) -> str:
    """Map Unicode homoglyphs and diacritics into a normalized ASCII skeleton for comparison."""
    lowered = unicodedata.normalize("NFKC", text.lower())
    out: list[str] = []
    for ch in lowered:
        if ch in _FAST_SKELETON_MAP:
            out.append(_FAST_SKELETON_MAP[ch])
            continue
        if ch.isascii():
            out.append(ch)
            continue
        # Strip accents / combining marks via NFKD decomposition
        decomposed = "".join(
            c for c in unicodedata.normalize("NFKD", ch) if not unicodedata.combining(c)
        )
        if decomposed and decomposed.isascii():
            out.append(decomposed)
            continue
        # Fall back to Unicode UTS #39 confusable_homoglyphs database
        matches = confusables.is_confusable(ch, preferred_aliases=["LATIN"])
        mapped = None
        if matches:
            for item in matches:
                for homoglyph in item.get("homoglyphs", []):
                    candidate_char = homoglyph.get("c", "")
                    if candidate_char.isascii() and candidate_char.isalnum():
                        mapped = candidate_char.lower()
                        break
                if mapped:
                    break
        out.append(mapped or ch)
    return "".join(out)


def has_mixed_script_or_idn(domain: str) -> bool:
    """Return True if domain contains non-ASCII characters or Punycode labels."""
    clean = domain.strip().lower()
    if "xn--" in clean:
        return True
    return any(not ch.isascii() for ch in clean)


@dataclass
class _TrieNode:
    children: dict[str, _TrieNode] = field(default_factory=dict)
    fail: _TrieNode | None = None
    outputs: list[tuple[str, int]] = field(default_factory=list)


class AhoCorasickMatcher:
    """Pure-Python O(n) multi-pattern Aho-Corasick automaton (zero C-compiler dependency)."""

    def __init__(self) -> None:
        self._root = _TrieNode()
        self._built = False

    def add_pattern(self, keyword: str, brand_id: int) -> None:
        key = confusable_skeleton(keyword).strip()
        if len(key) < 3:
            return
        node = self._root
        for ch in key:
            node = node.children.setdefault(ch, _TrieNode())
        node.outputs.append((key, brand_id))
        self._built = False

    def build(self) -> None:
        queue: deque[_TrieNode] = deque()
        for child in self._root.children.values():
            child.fail = self._root
            queue.append(child)

        while queue:
            current = queue.popleft()
            for ch, nxt in current.children.items():
                fail = current.fail
                while fail is not None and ch not in fail.children:
                    fail = fail.fail
                nxt.fail = fail.children[ch] if fail is not None else self._root
                if nxt.fail and nxt.fail.outputs:
                    nxt.outputs.extend(nxt.fail.outputs)
                queue.append(nxt)
        self._built = True

    def search(self, text: str) -> list[tuple[str, int]]:
        if not self._built:
            self.build()
        node = self._root
        hits: list[tuple[str, int]] = []
        seen: set[tuple[str, int]] = set()
        for ch in text:
            while node is not None and ch not in node.children:
                node = node.fail
            if node is None:
                node = self._root
                continue
            node = node.children[ch]
            for out in node.outputs:
                if out not in seen:
                    seen.add(out)
                    hits.append(out)
        return hits
