# Mute Agent artwork

These are the approved Mute Agent logo resources for `secret`.

- `logo.svg`: 512 px tile icon, copied to `packaging/mcpb/icon.svg` as the packaging vector reference.
- `logo-mark.svg`: transparent violet mark (`#5B3DF5`) for light backgrounds; the
  README header shows it, without the tile.
- `logo-mark-dark.svg`: transparent cream mark (`#F4EFE6`) for dark backgrounds; the
  README header switches to it under `prefers-color-scheme: dark`.
- `logo-256.png`: reviewed 256 x 256 render of `logo.svg`, copied to
  `packaging/mcpb/icon.png` for the Desktop MCPB manifest and bundle.
- `logo-512.png`: reviewed 512 x 512 render of `logo.svg` for larger raster use.

`#5B3DF5` is the one brand violet: the README badges and the site use it for
the mark, the redaction bar and links. The bar on the site home page has the
proportions of the mark's cutout (200 by 84, corner radius 18).

The tile uses a `#6A4BFF` to `#2B1690` gradient with a white mark. PNGs are
reviewed, committed bytes rendered from the SVG, not regenerated in builds.

When updating the artwork, replace the SVG and PNGs together, including the
transparent mark variants as needed. Run `python3 -I scripts/sync-branding.py`
from the checkout root, then `python3 -I scripts/sync-branding.py --check` and
`python3 -I tests/test-mcpb.py`. Visually review at 16, 32, 88 and 256 px in both
light and dark contexts before accepting the update.
