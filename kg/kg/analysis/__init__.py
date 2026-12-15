"""Analysis pages of the final: dataset and EDA, graph ML on the KG, RAG vs GraphRAG.

    uv run kg analysis eda         docs/dataset.md + docs/figures/eda*.png (offline)
    uv run kg analysis graph-ml    docs/data/graph-ml.json (reads the graph) +
                                   docs/graph-ml.md + docs/figures/graph-ml.png
    uv run kg analysis compare     docs/rag-vs-graphrag.md from the bench rows

No LLM calls and no graph writes. The pages are generated, so every number in them
and in the figures comes from the code. Figures follow `kg report --slides`:
WIDTH x HEIGHT PNG, the light reference palette of kg.report, no software tag in
the file, so the same inputs give the same bytes.
"""

from pathlib import Path

from kg.report import GRID, INK, INK_2, SERIES, SURFACE
from kg.results import DPI, HEIGHT, MUTED, WIDTH

ROOT = Path(__file__).resolve().parents[3]
DOCS = ROOT / "docs"
FIGURES = DOCS / "figures"
DATA = DOCS / "data"

# second categorical slot of the palette; the runtime nodes of the ontology figures
ORANGE = "#eb6834"
ORANGE_FILL = "#fbe3d9"
BLUE_FILL = "#cde2fb"
LIGHT = "#c9c8c3"  # a recessive grey for marks behind the data
# smallest text on a slide: 11 pt at DPI 150 is 23 px
MIN_PT = 11

__all__ = [
    "BLUE_FILL",
    "DATA",
    "DOCS",
    "DPI",
    "FIGURES",
    "GRID",
    "HEIGHT",
    "INK",
    "INK_2",
    "LIGHT",
    "MIN_PT",
    "MUTED",
    "ORANGE",
    "ORANGE_FILL",
    "ROOT",
    "SERIES",
    "SURFACE",
    "WIDTH",
    "figure",
    "pyplot",
    "save",
]


def pyplot():
    """matplotlib.pyplot on the Agg backend with the slide rcParams."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update(
        {
            "font.size": 18,
            "axes.edgecolor": GRID,
            "axes.labelcolor": INK_2,
            "xtick.color": INK_2,
            "ytick.color": INK,
            "text.color": INK,
            "figure.facecolor": SURFACE,
            "axes.facecolor": SURFACE,
        }
    )
    return plt


def figure(plt):
    return plt.figure(figsize=(WIDTH / DPI, HEIGHT / DPI), dpi=DPI)


def save(plt, fig, path: Path) -> Path:
    fig.savefig(path, dpi=DPI, metadata={"Software": None})
    plt.close(fig)
    return path
