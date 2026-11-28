"""Builds ADAPT_Grand_Finale_Pitch.pptx from the finished slide modules."""
import os

from pptx import Presentation
from pptx.util import Inches

from deck_helpers import H, W
from slides_a import slide_architecture, slide_problem, slide_swarm, slide_title
from slides_c import slide_evidence, slide_impact
from slides_d import slide_console, slide_roadmap, slide_sources, slide_summary

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(W), Inches(H)
for build in (slide_title, slide_summary, slide_problem, slide_architecture, slide_swarm, slide_sources,
              slide_console, slide_evidence, slide_roadmap, slide_impact):
    build(prs)
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ADAPT_Grand_Finale_Pitch.pptx")
prs.save(out)
print("wrote", out, "with", len(prs.slides), "slides")
