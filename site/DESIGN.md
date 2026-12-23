---
name: spar landing page
description: A boxing night, printed in black and red ink on newsprint. Covers site/ only, not the app.
colors:
  glove-red: "#c0142f"
  action-lime: "#d7ff3c"
  newsprint: "#e2e5de"
  canvas: "#f0f1eb"
  ink: "#14170f"
  ink-aside: "#aeb3a6"
typography:
  display:
    fontFamily: "Archivo, 'Arial Narrow', Arial, sans-serif"
    fontSize: "calc(var(--k) * 1cqw)"
    fontWeight: 900
    lineHeight: 0.76
    letterSpacing: "-0.012em"
  headline:
    fontFamily: "Archivo, 'Arial Narrow', Arial, sans-serif"
    fontSize: "clamp(38px, 6vw, 96px)"
    fontWeight: 900
    lineHeight: 0.92
    letterSpacing: "-0.012em"
    fontVariation: "'wdth' 76"
  title:
    fontFamily: "Archivo, 'Arial Narrow', Arial, sans-serif"
    fontSize: "clamp(20px, 2vw, 31px)"
    fontWeight: 700
    lineHeight: 1.22
    letterSpacing: "-0.012em"
  body:
    fontFamily: "Archivo, 'Arial Narrow', Arial, sans-serif"
    fontSize: "clamp(18px, 1.35vw, 22px)"
    fontWeight: 500
    lineHeight: 1.45
  label:
    fontFamily: "Archivo, 'Arial Narrow', Arial, sans-serif"
    fontSize: "clamp(18px, 1.6vw, 25px)"
    fontWeight: 900
    lineHeight: 1
    fontVariation: "'wdth' 112"
  code:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "clamp(13px, 1.12vw, 17px)"
    fontWeight: 500
    lineHeight: 1.75
rounded:
  none: "0px"
spacing:
  page: "clamp(16px, 2.6vw, 44px)"
  section: "clamp(48px, 6vw, 96px)"
  column: "5vw"
components:
  button-action:
    backgroundColor: "{colors.action-lime}"
    textColor: "{colors.ink}"
    typography: "{typography.label}"
    rounded: "{rounded.none}"
    padding: "20px 28px 19px"
  button-action-hover:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.action-lime}"
  code-block:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.newsprint}"
    typography: "{typography.code}"
    rounded: "{rounded.none}"
    padding: "22px 24px"
  alert-panel:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.newsprint}"
---

# Design System: spar landing page

**Scope: the marketing page in `site/`, and nothing else.** The app in `apps/web` has its own look (Geist, a calm console, `apps/web/src/styles.css`). It must not take on this type, palette or imagery, and this page must not take on the app's. The two share the name, the mark and the lime.

Edit `site/src/index.html`, then run `python3 site/build.py`. `site/index.html` is generated.

## Overview

**Creative North Star: "A Boxing Night, Printed"**

The page is a fight poster: black and red ink on grey newsprint, block letters as wide as the sheet, and real boxing equipment printed as coarse halftone. The type is loud and the paragraphs are calm and readable.

Every object has a job in the story. The glove hits the price, the ring holds the tools, the stopwatch times your visit, the bell is the alert, and the gloves are hung up beside the price and the install steps. An object with no job doesn't go on the page.

**Key Characteristics:**
- Newsprint ground, ink type, red as the large colour, lime on the action.
- One typeface, Archivo, used across its width axis.
- Objects modelled in 3D and printed in two inks.
- Square corners, thick ink rules, no shadows.

## Colors

Two inks on paper, plus one signal colour.

### Primary
- **Glove Red** (`glove-red`, `--red`): the printed objects, spar's own name in the tools list, link hover, text selection, the stopwatch's second hand and the focus ring.

### Secondary
- **Action Lime** (`action-lime`, `--lime`): the action button. It also appears as the button's text on hover, the focus ring on ink, and one stroke of the favicon.

### Neutral
- **Newsprint** (`newsprint`, `--paper`): the page ground, and text on ink.
- **Canvas** (`canvas`, `--canvas`): the ring floor under the tools list, the stopwatch dial, and bare paper inside the prints.
- **Ink** (`ink`, `--ink`): text, rules, the code block and the bell section.
- **Ink Aside** (`ink-aside`): the small note in the bell section. Use it on ink only.

### Named Rules
**The Lime Is A Button Rule.** Lime goes on the thing to click, inside an ink border. It is never a ground: a lime page was rejected because it hurt to look at. It is never text or a line on newsprint, where its contrast is 1.1:1.

**The Red On Paper Rule.** Red text sits on newsprint (4.9:1) or canvas (5.5:1). On ink it drops to 2.9:1, so red there belongs to objects, not words. A link in an ink section needs its own hover colour.

## Typography

**Display and body font:** Archivo, variable (weight 100 to 900, width 62% to 125%), embedded from `site/src/archivo.woff2`
**Code font:** the system monospace stack

**Character:** one family doing everything. Contrast comes from width and weight, not from a second typeface.

### Hierarchy
- **Display** (900, fitted, 0.76): the headline only. Uppercase.
- **Tool name** (900, 6.9vw to 10.4vw, 0.76): the tools list. Each name has its own size (`--s`) and width (`--w`, 68% to 96%). Below 800px the sizes are multiplied by 1.7.
- **Headline** (900, width 76%, 0.92): section headings. Uppercase, balanced.
- **Title** (700, 1.22): the sentence under the headline, up to 31em wide.
- **Body** (500, 1.45): up to 34em wide, sentence case.
- **Label** (900, width 112%): the button. Uppercase.
- **Wordmark** (900, width 118%): `spar`, always lowercase beside the mark.

### Fitting the headline
Each headline line fills a set share of the measure. The width axis sets the line's character (116%, 70%, 62%) and the build works out the size.

1. Write the line as `<span aria-hidden="true" style="--w: 70%; --k: 10" data-fit="100">`. `--w` is the Archivo width and `data-fit` is the share of the measure in per cent. The last line is 61 because the glove takes the rest.
2. Leave `--k: 10" data-fit="…"` exactly like that. `build.py` finds the text by pattern, measures each line in Chrome and writes the final `--k` (a size in `cqw`) into `site/index.html`.
3. Keep the readable sentence in the `h1`'s `aria-label`.

Refit after any change to the words, a width or the font. Never tune `--k` by hand. The knocked letters are `<i>` elements with `--x`, `--y` and `--r`; the build ignores those offsets when it measures.

### Named Rules
**The Width Axis Rule.** To make a line fit or stand out, change its Archivo width before its tracking, and never stretch the letters with a transform.

## Layout

- **Measure:** there is no maximum page width. Text sits inside the page padding (`spacing.page`); the ring, the ropes, the canvas floor and the bell section run to both edges.
- **Sections:** `spacing.section` above and below, and a `5vw` gap between columns. Splits are uneven where an object shares the row (5:6, 6:4, 7:4) and even for two columns of text.
- **Dividers:** 6px ink rules frame the header, the headline and the footer. 4px rules separate the tools. A printed rope, 24px to 40px high, separates larger chapters.
- **First viewport:** the headline, the glove, one sentence and the button all fit in 1440 by 900.
- **Below 800px:** everything becomes one column. The ring is enlarged to 170% and cropped so its post stays readable, the watch and bell shrink to 78%, and the hung gloves (66%) move above their text.

## Elevation & Depth

The page is flat: no shadows, blurs or gradients on the interface. Depth comes from the printed objects, which carry their own shading as black dots, and from overlap: the glove covers the headline, and the ring's floor runs into the canvas ground below it.

## Shapes

Corners are square. Borders are solid ink: 4px on the button, 6px around the screenshot. Curves belong to the objects.

## Components

### Buttons
- **Action:** lime fill, 4px ink border, ink label, one short verb phrase ("Install spar").
- **Hover:** inverts at once to an ink fill with a lime label.
- **Focus:** the page-wide 4px red outline, offset 4px. Lime inside the bell section.
- There is no secondary button. A lesser action is a text link.

### Links
Ink, with a 2px underline offset by 4px. Red on hover.

### Tool rows
The name at poster size on the left, one plain description on the right, a 4px rule above. Only spar's row is red.

### Code block
Newsprint monospace on ink, square, wrapping instead of scrolling.

### Screenshot
The real app showing demo data, in a 6px ink frame. It keeps the app's own colours and is never halftoned.

### Printed objects
All six (glove, watch, bell, ring, hung gloves, rope) come from `site/src/objects.html`. No photographs, no stock.

**The recipe:** a shape modelled as a signed distance field, lit by one light from the upper left with shadows, then printed. Each material gets a flat colour, and a round black dot screen at 45 degrees prints the shadows. Leather is Glove Red and its highlights are bare paper. Cloth is Canvas, metal is a cool grey, wood is a warm grey, and dark parts are almost all black dots. The background is transparent.

**To add an object:**
1. In `objects.html`, write `vec2 name(vec3 p)`, returning distance and material: 1 red leather, 2 cloth, 3 dark, 4 metal, 5 wood.
2. Give it the next free number: 6. Add its `if(OBJ==6)` line in `map()` before the final `return hung(p)`, and its camera (`ta`, `eye`, `fov`) in `main()`.
3. In `site/build.py`, add it to `OBJECTS` as `(number, width, height, dot, trim)`. Render at about twice the displayed width, with a dot of 11 or 12, so the screen matches its neighbours. The name must be lowercase letters only.
4. Put `<img src="name.webp">` in `src/index.html` and run `python3 site/build.py --objects`. It re-renders every object, and needs Chrome, ImageMagick and cwebp. It prints each final size; copy that into the `width` and `height` attributes.
5. Write alt text saying what the object is, or `alt=""` if the text or button beside it already does.

The inks are repeated as RGB values in `print()`. If a colour token changes, change it there too and re-render.

### Motion
Things move the way the object would.
- **The punch:** once, on load. The glove travels for 0.62s; at 0.34s the letters are knocked loose, the crack appears and the headline jolts.
- **The stopwatch:** times the visit in fifth-of-a-second ticks. A click stops or starts it.
- **The bell:** swings for 0.7s and sounds only when clicked. Sound never plays by itself.
- **The hung gloves:** a slow sway of 1.3 degrees each way, 5.5s per swing.

Nothing animates on scroll. The page is complete when still: with reduced motion the punch is already landed, the gloves hang still and the watch ticks once a second. Put new animations inside `prefers-reduced-motion: no-preference`.

### Copy
The voice is set in [PRODUCT.md](../PRODUCT.md) under Brand Commitments. On this page:
- The objects carry the boxing. Headings may borrow from it ("In your corner", "When it rings"), but paragraphs explain the software in plain words.
- Every number has a source: a link, or the demo data named as such.
- Say so when a feature isn't built yet.
- Uppercase is applied in CSS. Write the source text in normal case, with `spar` in lowercase.

## Do's and Don'ts

### Do:
- **Do** give each object a job that the text beside it needs.
- **Do** print new objects through `objects.html`, with the same light, inks and dot size.
- **Do** let red be big and let lime be rare.
- **Do** let the build fit headline lines.
- **Do** check the first viewport at 1440 by 900 and the page at 390 wide after a change.

### Don't:
- **Don't** use lime as a ground, or as text on paper.
- **Don't** draw objects as flat vector clip art. The small impact mark and the watch's dial and hands are the only vector drawing around them.
- **Don't** put a halftone over the app screenshot, or the page's look into `apps/web`.
- **Don't** add shadows, rounded cards or gradients to the interface.
- **Don't** add a second typeface.
