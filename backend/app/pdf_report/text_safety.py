# text_safety.py: make text from a scanned package safe to print.
#
# Package names, descriptions and reasons come from outside, so anyone could have written them. Two problems:
#   1. Hidden and right-to-left control characters can hide or reverse text ("evil\u202Eexe.txt"). They are shown as
#      visible escapes, the same rule as the web page (frontend/src/utils/alerts.js, safe()).
#   2. The standard PDF fonts (Helvetica) cannot draw most non-Latin characters (Chinese, Cyrillic, Arabic ...). They would
#      turn into empty boxes or vanish. We do not bundle a big font; every character the font cannot draw is shown as a
#      visible escape instead, and the report says so once ("Some characters are shown as escapes").
# Then the text is escaped for ReportLab's mini markup, so "<b>" in a package name prints as "<b>" and is never read as markup.
import re
from xml.sax.saxutils import escape as escape_markup

# The same set as HIDDEN_CHARACTERS in frontend/src/utils/alerts.js.
HIDDEN_CHARACTERS = re.compile("[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF]")


def escape_character(character: str) -> str:
    """One character as a visible escape: 'é' stays, but '\u202e' -> '\\u202e' and an emoji -> '\\U0001f600'."""
    code = ord(character)
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def can_draw(character: str) -> bool:
    """True if the standard PDF font (Helvetica, Windows Latin-1 letters) can draw this character."""
    try:
        character.encode("cp1252")
    except UnicodeEncodeError:
        return False
    return True


class TextCleaner:
    """Cleans text for the PDF and remembers whether it had to use any escape (for the one-line note)."""

    def __init__(self) -> None:
        self.used_escapes = False

    def plain(self, text: object) -> str:
        """Text with hidden and undrawable characters replaced by escapes. None -> ''. Newlines and tabs become spaces."""
        if text is None:
            return ""
        result = []
        for character in str(text).replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("\t", " "):
            if HIDDEN_CHARACTERS.match(character) or not can_draw(character):
                result.append(escape_character(character))
                self.used_escapes = True
            else:
                result.append(character)
        return "".join(result)

    def markup(self, text: object) -> str:
        """plain() and then escaped so it can go inside a ReportLab Paragraph without being read as markup."""
        return escape_markup(self.plain(text))
