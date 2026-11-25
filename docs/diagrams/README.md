# MonitorCloud design-doc diagrams & generator

This folder regenerates `docs/MonitorCloud_System_Design_and_Architecture.docx` and its five figures.

## Files

| File | What it is |
|------|-----------|
| `gen_diagrams.py` | Renders the five architecture PNGs (pure Pillow, 3× supersampled) into this folder. |
| `gen_overwatch_doc.py` | Builds the Word document (pure python-docx) and embeds the PNGs from this folder. It writes `../MonitorCloud_System_Design_and_Architecture.docx`. |
| `fig1_architecture.png` | Figure 1 — logical architecture (three tiers). |
| `fig2_topology.png` | Figure 2 — runtime topology (hub in the security VPC). |
| `fig3_pipeline.png` | Figure 3 — scan pipeline & engine fan-out. |
| `fig4_attackpath.png` | Figure 4 — the attack-path graph (the differentiator). |
| `fig5_egress.png` | Figure 5 — egress containment (zero-telemetry). |

## Regenerate

```bash
pip install python-docx pillow          # one-time
cd docs/diagrams
python gen_diagrams.py                   # -> the 5 PNGs (this folder)
python gen_overwatch_doc.py             # -> ../MonitorCloud_System_Design_and_Architecture.docx
```

Then open the `.docx` in Word and use **References → Update Table** to build the table of
contents with page numbers. python-docx writes the TOC as a field, and Word fills it when the
file opens.

## Notes

- The generators are pure and offline. They use no network, which is consistent with the
  MonitorCloud charter.
- `gen_diagrams.py` prefers Windows system fonts (Segoe UI / Consolas). If they are missing, it
  uses the Pillow default. On Linux, install a sans TTF or adjust the font lists at the top of
  the file.
- Content is written in `gen_overwatch_doc.py`. Edit prose/tables there and run it again. Keep
  figure captions consistent with the diagram code in `gen_diagrams.py`.
