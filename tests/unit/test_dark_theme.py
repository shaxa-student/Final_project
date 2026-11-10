import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_dark_theme", ROOT / "scripts/build_dark_theme.py")
theme = importlib.util.module_from_spec(spec)
spec.loader.exec_module(theme)


def lightness(value):
    r, g, b, _ = theme.parse_hex(value)
    return (max(r, g, b) + min(r, g, b)) / 2


def test_roles_produce_readable_dark_colours():
    assert lightness(theme.convert("#fff", "surface")) < 0.2  # white panels become dark
    assert lightness(theme.convert("#17243c", "text")) > 0.8  # dark text becomes light
    assert theme.convert("#fff", "text") == "#fff"  # white text on accent buttons is kept
    assert theme.convert("#3865ef", "surface") == "#3865ef"  # accent button fill kept
    assert lightness(theme.convert("#e8edf4", "line")) < 0.35  # borders stay subtle
    assert theme.convert("#ffffffed", "surface").endswith("ed")  # alpha preserved


def test_generated_stylesheet_is_up_to_date(tmp_path, monkeypatch):
    monkeypatch.setattr(theme, "TARGET", tmp_path / "theme-dark.css")
    theme.main()
    committed = (ROOT / "apps/web/app/theme-dark.css").read_text()
    assert (tmp_path / "theme-dark.css").read_text() == committed, "run scripts/build_dark_theme.py"
