#!/usr/bin/python3
"""Writes the app icon at each elementary size. Each size has its own geometry: outlines and highlights are one device
pixel wide, and detail that would turn to mud is dropped or thickened at small sizes."""

def key_path(size):
    hole = {16: 10, 24: 9, 32: 8}.get(size, 7)
    head = ("M 0,-11 C 11.6,-11 21,-1.6 21,10 C 21,18.6 15.8,26 8.5,29.2")
    left = "C -15.8,26 -21,18.6 -21,10 C -21,-1.6 -11.6,-11 0,-11 Z"
    if size <= 24:  # a broad shaft with one big tooth
        blade = " L 9,32 L 9,44 L 18,48 L 18,60 L 9,63 L 0,72 L -9,63 L -9,32 L -8.5,29.2 "
    elif size == 32:
        blade = " L 7.5,32 L 7.5,38 L 15,43 L 15,48 L 7.5,50 L 16,55 L 16,60 L 7.5,63 L 0,71 L -7.5,63 L -7.5,32 L -8.5,29.2 "
    else:
        blade = (" L 6.5,32 L 6.5,36 L 13,40 L 13,45 L 6.5,48 L 15,52 L 15,59 L 6.5,63 L 0,70 L -6.5,63 L -6.5,32"
                 " L -8.5,29.2 ")
    return f"{head}{blade}{left} M 0,{1 - hole} A {hole},{hole} 0 1 0 0,{1 + hole} A {hole},{hole} 0 1 0 0,{1 - hole} Z"

def icon(size):
    px = 128 / size
    path = key_path(size)
    ring_width = max(8, px * 2)
    edge_width = ring_width + 2 * px

    def key(name, angle, top, bottom, edge, mirror=False):
        t = f"translate(64,56) rotate({angle}) scale({-1.14 if mirror else 1.14},1.06)"
        shadow = f'''<g transform="translate(0,{max(1.5, px)})"><path d="{path}" transform="{t}" fill="#000" fill-opacity=".18" fill-rule="evenodd"/></g>'''
        highlight = f'<path d="{path}" stroke="url(#shine)" stroke-width="{4 * px}"/>' if size >= 32 else ""
        groove = '''<path d="M 0,33 L 0,61" stroke="%s" stroke-opacity=".28" stroke-width="3" stroke-linecap="round"/>
    <path d="M 1.8,33.5 L 1.8,60.5" stroke="#fff" stroke-opacity=".45" stroke-width="1" stroke-linecap="round"/>''' % edge if size >= 48 else ""
        return f'''
  <linearGradient id="{name}" x1="0" y1="-11" x2="0" y2="70" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="{top}"/><stop offset="1" stop-color="{bottom}"/></linearGradient>
  <clipPath id="{name}-clip"><path d="{path}" clip-rule="evenodd"/></clipPath>
  {shadow}
  <g transform="{t}">
    <path d="{path}" fill="url(#{name})" fill-rule="evenodd"/>
    <g clip-path="url(#{name}-clip)" fill="none">{highlight}
      <path d="{path}" stroke="{edge}" stroke-opacity=".75" stroke-width="{2 * px}"/>
    </g>
    {groove}
  </g>'''

    shine = f'<circle cx="64" cy="34" r="{23 + ring_width / 2 - 1.5 * px}" fill="none" stroke="url(#shine)" stroke-width="{px}"/>' if size >= 32 else ""
    ring = f'''<circle cx="64" cy="34" r="23" fill="none" stroke="#555761" stroke-opacity=".8" stroke-width="{edge_width}"/>
  <circle cx="64" cy="34" r="23" fill="none" stroke="url(#steel)" stroke-width="{ring_width}"/>
  {shine}'''
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 128 128">
  <linearGradient id="steel" x1="0" y1="8" x2="0" y2="60" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#fafafa"/><stop offset=".55" stop-color="#d4d4d4"/><stop offset="1" stop-color="#abacae"/></linearGradient>
  <linearGradient id="shine" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#fff" stop-opacity=".95"/><stop offset=".5" stop-color="#fff" stop-opacity=".3"/><stop offset="1" stop-color="#fff" stop-opacity=".6"/></linearGradient>
  <radialGradient id="ground"><stop offset="0" stop-color="#000" stop-opacity=".45"/><stop offset="1" stop-color="#000" stop-opacity="0"/></radialGradient>
  <ellipse cx="64" cy="118" rx="56" ry="6" fill="url(#ground)" opacity=".6"/>
  {ring}
  {key("silver", 36, "#fafafa", "#abacae", "#555761", mirror=True)}
  {key("gold", -30, "#ffe16b", "#f9c440", "#ad5f00")}
  <clipPath id="threaded"><rect x="28" y="38" width="36" height="28"/></clipPath>
  <g clip-path="url(#threaded)">{ring}</g>
</svg>
'''

if __name__ == "__main__":
    import pathlib
    for size in (16, 24, 32, 48, 64, 128):
        (pathlib.Path(__file__).parent / f"{size}.svg").write_text(icon(size))
