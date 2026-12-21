# QAT brand — user-supplied marks, derivatives and usage notes

**Received:** 2026-12-20 ~17:34 +03 from Yousof in the Desktop chat (two PNGs). Saved here and copied into the repo at `assets/brand/`.
**Provenance:** user-supplied brand artwork; no third-party stock mark identified. Treat as QAT's own brand asset; do not claim a licence for the artwork in the Apache-2.0 code licence (state "brand assets © QAT / Yousof Al-Ali Al-Malkawi, not covered by the code licence" in NOTICE if shipped).

## Files

| File | Pixels | Use |
|---|---|---|
| `qat-logo-1024.png` | 1024×1024 | Original user asset — emblem + QAT \| قَطّ + tagline |
| `qat-logo-512.png`, `qat-logo-256.png` | 512 / 256 | README / docs / avatars |
| `qat-banner-1344x756.png` | 1344×756 | Original landscape banner (brand/press) |
| `qat-og-1280x640.png` | 1280×640 | GitHub social preview / OG (2:1, centre-cropped from the banner) |
| `qat-mark-512.png` | 512×512 | Emblem-only square (cropped from the banner) — favicon / app icon / watermark |

Derivatives generated with Pillow from the originals (no repainting): centre-crop for OG, LANCZOS resize, star crop.

## Design read (honest)

**What works**
- **Arabic-first and ownable.** `QAT | قَطّ` with the red Arabic wordmark reads as a real identity, not a template. "قَطّ" (to cut) maps to the wedge: *cut the scope*.
- **Geometry with regional resonance.** The eight-pointed star echoes the *rub el hizb* ۞ / Islamic geometric language; brushed steel + deep red inlay + the diagonal cyan blade give it a distinct silhouette.
- **Reads at small size.** The star's radial structure survives as a favicon/mark better than a pure wordmark.

**Friction to resolve before launch**
1. **The printed tagline says `SOVEREIGN CYBERNETICS OS`**. That is the old framing and conflicts with the adopted public wedge: **Agent Flight Recorder — "Agents act. QATT proves."** Do **not** use the tagline block in public launch copy unless the user overrules the wedge. Use the emblem + wordmark only.
2. **Material language is "esports / game clan" 3D metal.** For trust infrastructure and lab/enterprise buyers, ship a **flat 1-colour (black/white) vector** alongside this hero art. Blender-render gold is good for the banner, not for docs body text.
3. **Dark-on-dark contrast.** For GitHub light mode/README light theme, produce a light-background variant (or put the mark on a dark card).
4. No SVG master yet; current PNGs are raster. A vector logo is a production need.
5. The 8-point star is a generic geometric form — own the *wordmark* as the distinctive asset; don't rely on the star alone.

## Rules of use
- Tagline for launch: **"Agents act. QATT proves."** / category line **"The open Agent Flight Recorder."** (English), "العقل المدبّر يتحرّك. QAT يثبت." only if reviewed by Yousof — Arabic tagline not yet approved.
- One-liner: **QAT — the open Agent Flight Recorder. Bound the agent. Record the evidence. Prove what it did.**
- Do not add the "SOVEREIGN CYBERNETICS OS" line to the README hero; the phrase stays internal (campaign name) until/unless the user decides otherwise.
- Do not put the logo on any page that claims endorsements, customers, or certification.
- Do not render the mark on a background that breaks the emblem's contrast.
- Brand art is separate from the code licence; if shipped, note it in `NOTICE` (e.g. "QAT brand assets © 2026 Yousof Al-Ali Al-Malkawi; not licensed under Apache-2.0").

## To produce (design backlog)
- [ ] SVG wordmark + SVG star (vector master)
- [ ] Flat monochrome mark (black on light, white on dark)
- [ ] 512×512 app icon with safe margin; `.ico` favicon
- [ ] Banner variants with approved taglines (`Agent Flight Recorder`, `Agents act. QATT proves.`, `Proof or it didn't happen.`)
- [ ] Light-background OG variant + 1200×630 and 1280×640
- [ ] Arabic-only social card (RTL typography)
- [ ] 16:9 and 1:1 "Catch the Escape" video title cards
