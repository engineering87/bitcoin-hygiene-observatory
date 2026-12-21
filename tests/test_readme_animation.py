"""The README animation builds, loops, and stays small."""

import sys
from pathlib import Path

import pytest

pytest.importorskip("cairocffi")
Image = pytest.importorskip("PIL.Image")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import readme_animation  # noqa: E402


def test_animation_builds_a_looping_gif_and_a_still(tmp_path):
    out = tmp_path / "how-it-works.gif"
    size = readme_animation.build(out)
    assert size < 2_000_000
    with Image.open(out) as gif:
        assert gif.size == (readme_animation.W, readme_animation.H)
        assert gif.n_frames == readme_animation.FRAMES
        assert gif.info["loop"] == 0
        # GIF delays are hundredths of a second: the frame rate must divide evenly.
        assert gif.info["duration"] * readme_animation.FPS == 1000


def test_layout_stays_on_the_canvas():
    right = readme_animation.CARD_X + readme_animation.CARD_W
    assert right <= readme_animation.W - 30
    assert readme_animation.ROW_X + readme_animation.ROW_W < readme_animation.CARD_X
    assert readme_animation.STILL_AT < readme_animation.FADE_START
