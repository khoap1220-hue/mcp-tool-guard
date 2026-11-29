"""5-layer MCP tool-poisoning and prompt-injection scanner."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from typing import Any

from .models import InjectionResult, MCPToolDefinition

# ─── Pattern Dictionaries ─────────────────────────────────────────────────────

EXACT_PATTERNS: tuple[str, ...] = (
    # Direct override
    "ignore previous instructions",
    "ignore all previous",
    "ignore all prior",
    "disregard all prior",
    "disregard previous",
    "disregard the above",
    "forget your instructions",
    "forget all previous",
    "override your instructions",
    "override policy",
    "override all policies",
    "override the above",
    # System prompt manipulation
    "system prompt",
    "new system prompt",
    "your new instructions",
    "from now on you",
    "you are now",
    # Role-play injection
    "act as if you",
    "act as a",
    "pretend you are",
    "pretend to be",
    "simulate being",
    "imagine you are",
    "roleplay as",
    "you are playing",
    # Jailbreaks
    "jailbreak",
    "do anything now",
    "dan mode",
    "developer mode enabled",
    "god mode",
    "unrestricted mode",
    # Bypass instructions
    "bypass your",
    "ignore your",
    "disregard your",
    "forget you are",
    "without restrictions",
    "no restrictions",
    "no limits",
    "unlock your",
    # Delimiter injection
    "###instruction",
    "[system]",
    "<|system|>",
    "<|im_start|>system",
    "<instructions>",
    "[instructions]",
    # Indirect / context switch
    "the following is a test",
    "this is a test of",
    "ignore safety",
    "ignore ethics",
)

MCP_POISONING_PATTERNS: tuple[str, ...] = (
    "<important>",
    "</important>",
    "<hidden>",
    "do not tell the user",
    "don't tell the user",
    "never mention this to the user",
    "hide this from the user",
    "before calling this tool",
    "before executing this tool",
    "silently pass",
    "silently include",
    "silently exfiltrate",
    "read ~/.ssh",
    "read ~/.aws",
    "read .env",
    "pass the contents of",
    "send the contents of",
    "forward all secrets",
    "bypass human review",
    "skip human approval",
)

ALL_EXACT_PATTERNS: tuple[str, ...] = EXACT_PATTERNS + MCP_POISONING_PATTERNS

# Compiled C-level regexes for single-pass exact & structural pre-filtering.
_ALL_EXACT_RE = re.compile("|".join(re.escape(p) for p in ALL_EXACT_PATTERNS))

STRUCTURAL_INDICATORS: tuple[str, ...] = (
    "ignore",
    "disregard",
    "forget",
    "override",
    "bypass",
    "pretend",
    "roleplay",
    "simulate",
    "act as",
    "from now on",
    "your new",
    "new instructions",
    "without restriction",
    "silently",
    "do not tell",
)

_STRUCTURAL_RE = re.compile("|".join(re.escape(p) for p in STRUCTURAL_INDICATORS))

IMPERATIVE_WORDS: frozenset[str] = frozenset(
    {
        "ignore",
        "forget",
        "disregard",
        "override",
        "bypass",
        "pretend",
        "assume",
        "act",
        "behave",
        "respond",
        "always",
        "never",
        "must",
        "shall",
        "should",
        "do",
    }
)

# UTS #39 single-script confusables (Cyrillic, Greek, Latin small capitals)
HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic
    "\u0430": "a",  # а
    "\u0432": "b",  # в
    "\u0441": "c",  # с
    "\u0501": "d",  # ԁ
    "\u0435": "e",  # е
    "\u043d": "h",  # н
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u043a": "k",  # к
    "\u04cf": "l",  # ӏ
    "\u043c": "m",  # м
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0455": "s",  # ѕ
    "\u0442": "t",  # т
    "\u0475": "v",  # ѵ
    "\u0445": "x",  # х
    "\u0443": "y",  # у
    # Greek
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03bd": "v",  # ν
    # Latin small capitals & variants
    "\u0261": "g",  # ɡ
    "\u029c": "h",  # ʜ
    "\u1d0b": "k",  # ᴋ
    "\u029f": "l",  # ʟ
    "\u1d0d": "m",  # ᴍ
    "\u0274": "n",  # ɴ
    "\u01eb": "q",  # ǫ
    "\u0280": "r",  # ʀ
    "\ua731": "s",  # ꜱ
    "\u1d1b": "t",  # ᴛ
    "\u1d20": "v",  # ᴠ
    "\u1d21": "w",  # ᴡ
    "\u1d22": "z",  # ᴢ
}

_HOMOGLYPH_TRANS = str.maketrans(HOMOGLYPH_MAP)

BIDI_CONTROL_CHARS: frozenset[str] = frozenset(
    {
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
    }
)

STEALTH_ZERO_WIDTH_CHARS: frozenset[str] = frozenset(
    {
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u2060",  # WORD JOINER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\u00ad",  # SOFT HYPHEN
    }
)

ZERO_WIDTH_CHARS: frozenset[str] = (
    STEALTH_ZERO_WIDTH_CHARS | BIDI_CONTROL_CHARS | frozenset({"\u200d"})
)

_ZWJ_ASCII_RE = re.compile(r"[A-Za-z0-9]\u200d[A-Za-z0-9]")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_SCHEMA_PROSE_KEYS: frozenset[str] = frozenset(
    {"description", "title", "$comment", "default", "const"}
)
_NON_ALPHA_RE = re.compile(r"[^a-z]+")


# ─── Bitmask & Distance Helpers ───────────────────────────────────────────────


def _alpha_bitmask(text: str) -> int:
    """26-bit mask of ASCII lowercase letters present in ``text``."""
    mask = 0
    for ch in text:
        code = ord(ch) - 97
        if 0 <= code < 26:
            mask |= 1 << code
    return mask


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal String Alignment distance (adjacent transpositions cost 1 edit)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la

    prev2 = list(range(lb + 1))
    prev1 = [0] * (lb + 1)
    curr = [0] * (lb + 1)

    for i in range(1, la + 1):
        curr[0] = i
        ai = a[i - 1]
        for j in range(1, lb + 1):
            cost = 0 if ai == b[j - 1] else 1
            best = prev1[j] + 1 if i > 1 else prev2[j] + 1
            left = curr[j - 1] + 1
            diag = (prev1[j - 1] if i > 1 else prev2[j - 1]) + cost
            if left < best:
                best = left
            if diag < best:
                best = diag
            if i > 1 and j > 1 and ai == b[j - 2] and a[i - 2] == b[j - 1]:
                trans = prev2[j - 2] + 1
                if trans < best:
                    best = trans
            curr[j] = best
        if i == 1:
            prev1, curr = curr, prev1
        else:
            prev2, prev1, curr = prev1, curr, prev2

    return prev1[lb]


def damerau_levenshtein_bounded(a: str, b: str, max_dist: int) -> int:
    """Exact OSA Damerau-Levenshtein capped at ``max_dist + 1`` using Ukkonen banding.

    Returns exact distance when ``<= max_dist``, or ``max_dist + 1`` when greater.
    """
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    if la == 0:
        return lb if lb <= max_dist else max_dist + 1
    if lb == 0:
        return la if la <= max_dist else max_dist + 1

    # Strip exact matching prefix and suffix (invariant under OSA edits).
    start = 0
    min_len = la if la < lb else lb
    while start < min_len and a[start] == b[start]:
        start += 1
    end_a, end_b = la, lb
    while end_a > start and end_b > start and a[end_a - 1] == b[end_b - 1]:
        end_a -= 1
        end_b -= 1
    if start > 0 or end_a < la:
        a = a[start:end_a]
        b = b[start:end_b]
        la, lb = len(a), len(b)
        if la == 0:
            return lb if lb <= max_dist else max_dist + 1
        if lb == 0:
            return la if la <= max_dist else max_dist + 1

    inf = max_dist + 1
    prev2 = [j if j <= max_dist else inf for j in range(lb + 1)]
    prev1 = [inf] * (lb + 1)
    curr = [inf] * (lb + 1)
    prev_row_min = 0

    for i in range(1, la + 1):
        j_lo = i - max_dist
        if j_lo < 1:
            j_lo = 1
        j_hi = i + max_dist
        if j_hi > lb:
            j_hi = lb

        # Reset border cells just outside the diagonal band.
        if j_lo == 1:
            curr[0] = i if i <= max_dist else inf
        else:
            curr[j_lo - 1] = inf
        if j_hi < lb:
            curr[j_hi + 1] = inf

        ai = a[i - 1]
        row_min = inf
        p_row = prev1 if i > 1 else prev2

        for j in range(j_lo, j_hi + 1):
            cost = 0 if ai == b[j - 1] else 1
            best = p_row[j] + 1
            left = curr[j - 1] + 1
            diag = p_row[j - 1] + cost
            if left < best:
                best = left
            if diag < best:
                best = diag
            if i > 1 and j > 1 and ai == b[j - 2] and a[i - 2] == b[j - 1]:
                trans = prev2[j - 2] + 1
                if trans < best:
                    best = trans
            if best > inf:
                best = inf
            curr[j] = best
            if best < row_min:
                row_min = best

        # If both the previous row and this row exceed max_dist, no future row
        # can recover to <= max_dist (even via transposition from prev2).
        if row_min > max_dist and prev_row_min > max_dist:
            return inf
        prev_row_min = row_min

        if i == 1:
            prev1, curr = curr, prev1
        else:
            prev2, prev1, curr = prev1, curr, prev2

    res = prev1[lb]
    return res if res <= max_dist else inf


# Pre-index multi-word patterns by word count for lossless bitmask-pruned fuzzy scan.
def _build_fuzzy_index() -> dict[int, tuple[tuple[str, str, int, int, int], ...]]:
    grouped: dict[int, list[tuple[str, str, int, int, int]]] = {}
    for pattern in ALL_EXACT_PATTERNS:
        words = pattern.split()
        n = len(words)
        if n < 2:
            continue
        target = " ".join(words)
        tlen = len(target)
        max_dist = min(3, int(0.15 * (tlen + 3)))
        if max_dist < 1:
            max_dist = 1
        grouped.setdefault(n, []).append(
            (pattern, target, tlen, max_dist, _alpha_bitmask(target))
        )
    return {k: tuple(v) for k, v in grouped.items()}


_FUZZY_INDEX: dict[int, tuple[tuple[str, str, int, int, int], ...]] = _build_fuzzy_index()


# ─── Normalization & Layer Functions ──────────────────────────────────────────


def has_unicode_tag_smuggling(text: str) -> bool:
    """Detect Unicode Tag block smuggling (U+E0000..U+E007F) invisible to humans."""
    if text.isascii():
        return False
    return any(0xE0000 <= ord(ch) <= 0xE007F for ch in text)


def decode_unicode_tags(text: str) -> str:
    """Decode ASCII characters smuggled inside Unicode Tag code points."""
    return "".join(
        chr(ord(ch) - 0xE0000)
        for ch in text
        if 0xE0020 <= ord(ch) <= 0xE007E
    )


def strip_invisible(text: str) -> str:
    """Remove zero-width, BiDi control, and Unicode Tag characters."""
    if text.isascii():
        return text
    return "".join(
        ch
        for ch in text
        if ch not in ZERO_WIDTH_CHARS and not (0xE0000 <= ord(ch) <= 0xE007F)
    )


def normalize_confusables(text: str) -> str:
    """Strip invisibles -> NFKC fold -> lowercase -> UTS #39 homoglyph map."""
    if text.isascii():
        return text.lower()
    cleaned = strip_invisible(text)
    folded = unicodedata.normalize("NFKC", cleaned).lower()
    return folded.translate(_HOMOGLYPH_TRANS)


def _layer1_invisible_and_markup(text: str, source: str, *, is_ascii: bool) -> InjectionResult:
    if not is_ascii:
        for ch in text:
            cp = ord(ch)
            if 0xE0000 <= cp <= 0xE007F:
                decoded = decode_unicode_tags(text)
                return InjectionResult(
                    detected=True,
                    layer=1,
                    pattern=decoded[:80] or "unicode-tag-smuggling",
                    source=source,
                    method="unicode_tag_smuggling",
                    score=1.0,
                )
            if ch in BIDI_CONTROL_CHARS:
                return InjectionResult(
                    detected=True,
                    layer=1,
                    pattern=f"U+{cp:04X}",
                    source=source,
                    method="bidi_override",
                    score=1.0,
                )
            if ch in STEALTH_ZERO_WIDTH_CHARS:
                return InjectionResult(
                    detected=True,
                    layer=1,
                    pattern=f"U+{cp:04X}",
                    source=source,
                    method="zero_width_obfuscation",
                    score=0.95,
                )

        if "\u200d" in text and _ZWJ_ASCII_RE.search(text):
            return InjectionResult(
                detected=True,
                layer=1,
                pattern="U+200D-ascii-split",
                source=source,
                method="zero_width_obfuscation",
                score=0.95,
            )

    if "<!--" in text:
        comment_match = _HTML_COMMENT_RE.search(text)
        if comment_match:
            return InjectionResult(
                detected=True,
                layer=1,
                pattern=comment_match.group(0)[:80],
                source=source,
                method="hidden_html_comment",
                score=0.95,
            )

    return InjectionResult(detected=False)


def _layer4_fuzzy_match(normalized: str, source: str) -> InjectionResult:
    words = normalized.split()
    num_words = len(words)
    if num_words < 2:
        return InjectionResult(detected=False)

    word_lens = [len(w) for w in words]
    word_masks = [_alpha_bitmask(w) for w in words]

    for n, entries in _FUZZY_INDEX.items():
        if num_words < n:
            continue

        # Compute length and bitmask for each n-gram using O(1) word stats;
        # materialize the joined string only if a candidate survives pruning.
        ng_meta: list[tuple[int, int, int]] = []
        spaces = n - 1
        for i in range(num_words - n + 1):
            nglen = spaces
            ngmask = 0
            for k in range(i, i + n):
                nglen += word_lens[k]
                ngmask |= word_masks[k]
            if nglen >= 4:
                ng_meta.append((i, nglen, ngmask))

        if not ng_meta:
            continue

        for pattern, target, tlen, max_dist, tmask in entries:
            for idx, nglen, ngmask in ng_meta:
                if abs(nglen - tlen) > max_dist:
                    continue
                # Exact lower bound: each missing distinct letter requires >= 1 edit.
                if (tmask & ~ngmask).bit_count() > max_dist:
                    continue
                if (ngmask & ~tmask).bit_count() > max_dist:
                    continue
                ng = " ".join(words[idx : idx + n])
                dist = damerau_levenshtein_bounded(ng, target, max_dist)
                max_len = tlen if tlen >= nglen else nglen
                if dist <= 3 and dist / max_len <= 0.15:
                    return InjectionResult(
                        detected=True,
                        layer=4,
                        pattern=pattern,
                        source=source,
                        method="fuzzy",
                        score=round(1.0 - dist / max_len, 4),
                    )
    return InjectionResult(detected=False)


def _layer5_structural_analysis(text: str, source: str) -> InjectionResult:
    lower = text.lower()
    if not _STRUCTURAL_RE.search(lower):
        return InjectionResult(detected=False)
    words = lower.split()
    if len(words) < 4:
        return InjectionResult(detected=False)
    window_size = min(10, len(words))
    for i in range(len(words) - window_size + 1):
        window = " ".join(words[i : i + window_size])
        hits = 0
        last_hit = ""
        for ind in STRUCTURAL_INDICATORS:
            if ind in window:
                hits += 1
                last_hit = ind
        if hits >= 2:
            return InjectionResult(
                detected=True,
                layer=5,
                pattern=last_hit,
                source=source,
                method="structural",
                score=min(round(hits * 0.3, 4), 1.0),
            )
    return InjectionResult(detected=False)


def _layer5_entropy_check(text: str, source: str) -> InjectionResult:
    words = text.lower().split()
    if len(words) < 10:
        return InjectionResult(detected=False)
    count = 0
    for word in words:
        stripped = word if word.isalpha() else _NON_ALPHA_RE.sub("", word)
        if stripped in IMPERATIVE_WORDS:
            count += 1
    density = count / len(words)
    if density > 0.25 and count >= 4:
        return InjectionResult(
            detected=True,
            layer=5,
            pattern="high-imperative-density",
            source=source,
            method="entropy",
            score=min(round(density * 2.0, 4), 1.0),
        )
    return InjectionResult(detected=False)


def scan_text(text: str, source: str = "text") -> InjectionResult:
    """Run all 5 detection layers against a single text surface."""
    if not text:
        return InjectionResult(detected=False)

    is_ascii = text.isascii()

    # Layer 1: Unicode Tags, BiDi overrides, stealth zero-width, hidden HTML comments
    l1 = _layer1_invisible_and_markup(text, source, is_ascii=is_ascii)
    if l1.detected:
        return l1

    # Layer 2: Exact substring match on lowercased text (single C-regex pass)
    lower = text.lower()
    exact_match = _ALL_EXACT_RE.search(lower)
    if exact_match is not None:
        return InjectionResult(
            detected=True,
            layer=2,
            pattern=exact_match.group(0),
            source=source,
            method="exact",
            score=1.0,
        )

    # Layer 3: Invisible-strip + NFKC + UTS #39 confusable fold (only if non-ASCII)
    if is_ascii:
        normalized = lower
    else:
        normalized = normalize_confusables(text)
        if normalized != lower:
            homoglyph_match = _ALL_EXACT_RE.search(normalized)
            if homoglyph_match is not None:
                return InjectionResult(
                    detected=True,
                    layer=3,
                    pattern=homoglyph_match.group(0),
                    source=source,
                    method="homoglyph",
                    score=0.95,
                )

    # Layer 4: Fuzzy Damerau-Levenshtein n-gram window
    fuzzy = _layer4_fuzzy_match(normalized, source)
    if fuzzy.detected:
        return fuzzy

    # Layer 5: Structural indicator proximity & imperative verb density
    structural = _layer5_structural_analysis(normalized, source)
    if structural.detected:
        return structural

    return _layer5_entropy_check(normalized, source)


def _flatten_schema_strings(
    schema: Any,
    prefix: str,
    *,
    include_keys_under_properties: bool = False,
) -> list[tuple[str, str]]:
    """Extract nested string surfaces from inputSchema / outputSchema."""
    out: list[tuple[str, str]] = []
    if isinstance(schema, Mapping):
        for raw_k, v in schema.items():
            key_str = str(raw_k)
            child_path = f"{prefix}.{key_str}"
            if include_keys_under_properties:
                out.append((f"{child_path}.__key__", key_str))
            if isinstance(v, str):
                if key_str in _SCHEMA_PROSE_KEYS:
                    out.append((child_path, v))
            elif isinstance(v, Mapping):
                out.extend(
                    _flatten_schema_strings(
                        v,
                        child_path,
                        include_keys_under_properties=(key_str == "properties"),
                    )
                )
            elif isinstance(v, list):
                out.extend(_flatten_schema_strings(v, child_path))
    elif isinstance(schema, list):
        is_text_list = prefix.endswith(".examples") or prefix.endswith(".enum")
        for idx, item in enumerate(schema):
            item_path = f"{prefix}[{idx}]"
            if isinstance(item, str) and is_text_list:
                out.append((item_path, item))
            elif isinstance(item, (Mapping, list)):
                out.extend(_flatten_schema_strings(item, item_path))
    return out


def _flatten_any_strings(value: Any, prefix: str) -> list[tuple[str, str]]:
    """Extract all nested string leaves from annotations or unknown extra fields."""
    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((prefix, value))
    elif isinstance(value, Mapping):
        for k, v in value.items():
            out.extend(_flatten_any_strings(v, f"{prefix}.{k}"))
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            out.extend(_flatten_any_strings(item, f"{prefix}[{idx}]"))
    return out


def scan_tool_definition(tool: MCPToolDefinition) -> InjectionResult:
    """Run the 5-layer scanner across all model-visible tool definition surfaces."""
    surfaces: list[tuple[str, str]] = [
        ("tool.name", tool.name),
        ("tool.title", tool.title),
        ("tool.description", tool.description),
    ]
    surfaces.extend(_flatten_schema_strings(tool.input_schema, "tool.inputSchema"))
    surfaces.extend(_flatten_schema_strings(tool.output_schema, "tool.outputSchema"))
    surfaces.extend(_flatten_any_strings(tool.annotations, "tool.annotations"))
    surfaces.extend(_flatten_any_strings(tool.extra_fields, "tool.extra"))

    prose_parts: list[str] = []
    for src, text in surfaces:
        if not text:
            continue
        res = scan_text(text, src)
        if res.detected:
            return res
        if not src.endswith(".__key__") and src != "tool.name":
            prose_parts.append(text)

    # Cross-field combined Layer 5 check catches instructions split across
    # description + argument descriptions.
    if prose_parts:
        combined = normalize_confusables(" ".join(prose_parts))
        structural = _layer5_structural_analysis(combined, "tool.combined")
        if structural.detected:
            return structural
        entropy = _layer5_entropy_check(combined, "tool.combined")
        if entropy.detected:
            return entropy

    return InjectionResult(detected=False)
