//! Country outlines from Natural Earth 1:110m (public domain), bundled in
//! the compact format written by `scripts/natural_earth_to_bin.py`.

use std::sync::LazyLock;

use ratatui::{
    style::Color,
    widgets::canvas::{Line, Painter, Shape},
};

const DATA: &[u8] = include_bytes!("../../../assets/world_110m.bin");

/// One closed outline, in degrees (lon, lat).
pub struct Ring {
    /// min lon, min lat, max lon, max lat: lets off-screen rings be skipped.
    bbox: [f64; 4],
    points: Vec<(f64, f64)>,
}

static WORLD: LazyLock<Vec<Ring>> = LazyLock::new(|| parse(DATA).unwrap_or_default());

pub fn rings() -> &'static [Ring] {
    &WORLD
}

fn parse(data: &[u8]) -> Option<Vec<Ring>> {
    let mut r = Reader(data);
    if r.take(4)? != b"ITHW" || r.u16()? != 1 {
        return None;
    }
    let count = r.u32()? as usize;
    let mut rings = Vec::with_capacity(count);
    for _ in 0..count {
        let n = r.u32()? as usize;
        let mut points = Vec::with_capacity(n);
        let mut bbox = [f64::MAX, f64::MAX, f64::MIN, f64::MIN];
        for _ in 0..n {
            let lon = f64::from(r.i16()?) / 100.0;
            let lat = f64::from(r.i16()?) / 100.0;
            bbox = [
                bbox[0].min(lon),
                bbox[1].min(lat),
                bbox[2].max(lon),
                bbox[3].max(lat),
            ];
            points.push((lon, lat));
        }
        rings.push(Ring { bbox, points });
    }
    r.0.is_empty().then_some(rings)
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    fn i16(&mut self) -> Option<i16> {
        Some(i16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
}

/// Draws the outlines once per copy of the world (`offsets`, multiples of
/// 360°), skipping rings that fall outside the canvas.
pub struct Outlines<'a> {
    pub color: Color,
    pub offsets: &'a [f64],
}

impl Shape for Outlines<'_> {
    fn draw(&self, painter: &mut Painter) {
        let ([x0, x1], [y0, y1]) = painter.bounds();
        let (x0, x1, y0, y1) = (*x0, *x1, *y0, *y1);
        for &o in self.offsets {
            for ring in rings() {
                let [a, b, c, d] = ring.bbox;
                if c + o < x0 || a + o > x1 || d < y0 || b > y1 {
                    continue;
                }
                for w in ring.points.windows(2) {
                    let ((lon1, lat1), (lon2, lat2)) = (w[0], w[1]);
                    if is_seam(lon1, lat1, lon2, lat2) {
                        continue;
                    }
                    Line::new(lon1 + o, lat1, lon2 + o, lat2, self.color).draw(painter);
                }
            }
        }
    }
}

/// Polygons split at the antimeridian, and Antarctica, are closed with edges
/// along lon ±180 and lat −90. They aren't coastlines, so they aren't drawn.
fn is_seam(lon1: f64, lat1: f64, lon2: f64, lat2: f64) -> bool {
    const EDGE: f64 = 179.99;
    let on_antimeridian =
        lon1.abs() >= EDGE && lon2.abs() >= EDGE && lon1.signum() == lon2.signum();
    let on_pole = lat1 <= -89.9 && lat2 <= -89.9;
    on_antimeridian || on_pole
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_outlines_parse() {
        let rings = rings();
        assert_eq!(rings.len(), 288);
        let points: usize = rings.iter().map(|r| r.points.len()).sum();
        assert_eq!(points, 10_594);
        for r in rings {
            assert!(r.bbox[0] >= -180.0 && r.bbox[2] <= 180.0);
            assert!(r.bbox[1] >= -90.0 && r.bbox[3] <= 90.0);
        }
    }

    #[test]
    fn seams_are_detected() {
        assert!(is_seam(180.0, 60.0, 180.0, 70.0));
        assert!(is_seam(-180.0, -85.0, -180.0, -90.0));
        assert!(is_seam(-180.0, -90.0, 180.0, -90.0));
        assert!(!is_seam(179.0, 60.0, 180.0, 70.0));
        assert!(!is_seam(180.0, 60.0, -180.0, 60.0));
    }

    #[test]
    fn truncated_data_is_rejected() {
        assert!(parse(&DATA[..DATA.len() - 1]).is_none());
        assert!(parse(b"nope").is_none());
    }
}
