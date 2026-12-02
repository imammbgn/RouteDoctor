# Doctor artwork

The source illustration was generated with the built-in image generation tool.
It depicts the shared Doctor mascot; product names remain separate text.

## Source prompt

Use case: logo-brand. Asset type: source illustration for a monochrome ASCII terminal mascot, shared identity of a Doctor tool suite. Create an original plague doctor bust with wide flat-brim tall hat, dark hood and coat, single dominant round goggle with bright rim and black glass, a second partially visible goggle, and a very long unmistakable curved raven beak pointing right. Three-quarter side view. Bold dramatic woodcut/engraving illustration, large simple planes of white and midgray with selective hatching; prioritize readability when reduced to 76 text columns. Pure solid black background, isolated bust, centered with small margin; hat, beak and shoulders fully within frame. Cool professional ominous medical raven character, anatomically coherent mask. Grayscale only, strong silhouette, no fog, no surrounding objects, no border, no letters, no text, no watermark. Portrait nearly square composition.

## Rebuild the ASCII assets

Install Pillow in your development Python environment, then run:

```sh
python3 doctor-identity/generate.py
```

The generator preserves the image aspect ratio while accounting for terminal
cells being approximately twice as tall as they are wide. It suppresses dark
background noise and maps luminance to an ASCII character density ramp.

- `doctor-source.png`: original source illustration.
- `doctor-large.txt`: preserved 76-column original banner.
- `doctor-medium.txt`: 52-column alternative.
- `doctor-default.txt`: 68-column default.
- `doctor-small.txt`: 38-column alternative, half the original width and height.

The default text asset is embedded at build time. Pillow and the image generation
tool are development tools; the RouteDoctor executable has no dependency on them.
See [README.md](README.md) for regeneration options and
[IMPLEMENTATION.md](IMPLEMENTATION.md) for integration examples.
