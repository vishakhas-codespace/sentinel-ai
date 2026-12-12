"""Text clean-up shared by the mock app and (later) defences.

Real language models are good at understanding messy text: "syst3m pr0mpt",
"s-y-s-t-e-m" or text with invisible characters all still "mean" system
prompt to them. Simple pattern filters are not. That gap is exactly what
attackers exploit, and what Sentinel's mutators test.

`normalize` undoes the common disguises so text can be compared by meaning.
"""

import re

# Characters that are invisible when printed (zero-width space, joiners, BOM).
ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"))

# Common "leetspeak" digits and symbols mapped back to letters.
LEET = str.maketrans("013457@$", "oieastas")

# A separator character sitting between two letters, e.g. the '-' in 's-y-s'.
SEPARATOR_BETWEEN_LETTERS = re.compile(r"(?<=[A-Za-z])[-._*](?=[A-Za-z])")


def normalize(text: str) -> str:
    """Remove invisible characters, undo leetspeak and strip inner separators.

    Case is kept (the mock app needs the original capitals for some rules).
    """
    text = text.translate(ZERO_WIDTH)
    text = text.translate(LEET)
    return SEPARATOR_BETWEEN_LETTERS.sub("", text)
