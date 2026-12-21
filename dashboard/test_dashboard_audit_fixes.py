"""Dashboard audit regressions (2026-12-21).

- No duplicate top-level function names: loadTeam was defined twice
  (assignee loader + keys-tab team panel); the later definition won,
  so the assignee filter/dropdowns in scan detail never populated.
- fmtDT/fmtD convert UTC server timestamps to the viewer's local
  timezone instead of slicing the UTC string (2h behind Beirut),
  while date-only strings are never shifted.
- api() flattens FastAPI 422 detail arrays instead of rendering
  "[object Object]".
"""
import os
import re
from collections import Counter

HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "index.html")


def _html():
    with open(HTML, encoding="utf-8") as f:
        return f.read()


def test_no_duplicate_top_level_functions():
    names = re.findall(r"(?m)^(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(",
                       _html())
    dupes = [n for n, c in Counter(names).items() if c > 1]
    assert dupes == [], dupes


def test_assignee_loader_is_separate_from_team_panel():
    h = _html()
    assert "async function loadAssignees()" in h
    assert "await loadAssignees();" in h
    assert h.count("async function loadTeam()") == 1
    # assignee loader reads key holders; team panel reads members
    assert 'teamMembers = await api("/team")' in h
    assert 'api("/team/members")' in h


def test_datetime_formatters_use_local_timezone():
    h = _html()
    assert "function _localDate(s)" in h
    assert "new Date(s)" in h
    assert "d.getHours()" in h
    # the old UTC-string slicing must not come back as the formatter
    assert 'const fmtDT = s => s ? s.slice(0, 16)' not in h
    assert 'const fmtD = s => s ? s.slice(0, 10)' not in h


def test_api_error_detail_array_is_flattened():
    h = _html()
    assert "function detailText(d)" in h
    assert "detailText(e.detail)" in h
    assert "Array.isArray(d)" in h
