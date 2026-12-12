#!/usr/bin/env python3
"""Convert Natural Earth admin-0 countries GeoJSON into ithildin's compact
outline file (assets/world_110m.bin).

Source (public domain):
  https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson

Usage:
  python3 scripts/natural_earth_to_bin.py ne_110m_admin_0_countries.geojson assets/world_110m.bin

Format, little-endian:
  b"ITHW"  u16 version (=1)  u32 ring_count
  per ring: u32 point_count, then point_count x (i16 lon, i16 lat)
  in hundredths of a degree. Only outlines are kept; properties are dropped.
"""

import json
import struct
import sys


def rings(geometry):
    if geometry["type"] == "Polygon":
        polygons = [geometry["coordinates"]]
    elif geometry["type"] == "MultiPolygon":
        polygons = geometry["coordinates"]
    else:
        return
    for polygon in polygons:
        yield from polygon


def main(src, dst):
    with open(src, encoding="utf-8") as f:
        data = json.load(f)
    out = []
    for feature in data["features"]:
        for ring in rings(feature["geometry"]):
            points = [(round(lon * 100), round(lat * 100)) for lon, lat, *_ in ring]
            # Drop consecutive duplicates introduced by rounding.
            dedup = [p for i, p in enumerate(points) if i == 0 or p != points[i - 1]]
            if len(dedup) >= 2:
                out.append(dedup)

    with open(dst, "wb") as f:
        f.write(b"ITHW")
        f.write(struct.pack("<HI", 1, len(out)))
        for ring in out:
            f.write(struct.pack("<I", len(ring)))
            for lon, lat in ring:
                f.write(struct.pack("<hh", lon, lat))
    print(f"{len(out)} rings, {sum(map(len, out))} points -> {dst}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
