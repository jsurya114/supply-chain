# cvss.py: turn a CVSS v3 vector (a code like "CVSS:3.1/AV:N/AC:L/...") into the
# 0-10 severity number. OSV gives the code, not the number, so we do the maths.
# The formula is the public CVSS v3.1 specification from first.org.
import math

ATTACK_VECTOR = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
ATTACK_COMPLEXITY = {"L": 0.77, "H": 0.44}
PRIVILEGES_REQUIRED_SCOPE_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PRIVILEGES_REQUIRED_SCOPE_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
USER_INTERACTION = {"N": 0.85, "R": 0.62}
IMPACT_LEVEL = {"H": 0.56, "L": 0.22, "N": 0.0}


def calculate_cvss3_score(vector: str) -> float | None:
    """Compute the base score (0.0 to 10.0) from a CVSS v3.0 / v3.1 vector.

    Returns None if the text is not a readable v3 vector (for example a v4 vector).
    Example: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" -> 7.2
             "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" -> 10.0 (Log4Shell)
    """
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None

    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        scope_changed = metrics["S"] == "C"
        privileges_table = PRIVILEGES_REQUIRED_SCOPE_CHANGED if scope_changed else PRIVILEGES_REQUIRED_SCOPE_UNCHANGED

        impact_sub_score = 1 - (
            (1 - IMPACT_LEVEL[metrics["C"]]) * (1 - IMPACT_LEVEL[metrics["I"]]) * (1 - IMPACT_LEVEL[metrics["A"]])
        )
        exploitability = (
            8.22
            * ATTACK_VECTOR[metrics["AV"]]
            * ATTACK_COMPLEXITY[metrics["AC"]]
            * privileges_table[metrics["PR"]]
            * USER_INTERACTION[metrics["UI"]]
        )
    except KeyError:
        return None  # a metric is missing or has an unknown value

    if scope_changed:
        impact = 7.52 * (impact_sub_score - 0.029) - 3.25 * (impact_sub_score - 0.02) ** 15
    else:
        impact = 6.42 * impact_sub_score

    if impact <= 0:
        return 0.0
    if scope_changed:
        return round_up_one_decimal(min(1.08 * (impact + exploitability), 10))
    return round_up_one_decimal(min(impact + exploitability, 10))


def round_up_one_decimal(number: float) -> float:
    """Round UP to one decimal, the way the CVSS spec requires (7.01 -> 7.1).

    The integer step avoids floating point surprises such as 7.2000000001.
    """
    as_integer = round(number * 100000)
    if as_integer % 10000 == 0:
        return as_integer / 100000.0
    return (math.floor(as_integer / 10000) + 1) / 10.0
