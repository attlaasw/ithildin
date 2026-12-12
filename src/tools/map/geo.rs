//! Equirectangular viewport maths and great-circle arcs.
//!
//! Braille gives 2×4 dots per cell, and a cell is about twice as tall as it
//! is wide, so dots are close to square: using the same degrees-per-dot on
//! both axes keeps the projection's proportions.
//!
//! Like a web map, the world repeats east–west without end, while north–south
//! the view stays between [`SOUTH`] and [`NORTH`]: at zoom 1 they touch the
//! bottom and top edges and the map can only move sideways.

/// A point in degrees. Longitudes in view space may lie outside ±180 (a
/// repeated copy of the world); [`LonLat::normalized`] folds them back.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LonLat {
    pub lon: f64,
    pub lat: f64,
}

impl LonLat {
    pub fn new(lon: f64, lat: f64) -> Self {
        Self { lon, lat }
    }

    /// The same place with longitude in `[-180, 180)`.
    pub fn normalized(self) -> Self {
        Self::new(wrap_lon(self.lon), self.lat)
    }
}

/// Folds a longitude into `[-180, 180)`.
pub fn wrap_lon(lon: f64) -> f64 {
    (lon + 180.0).rem_euclid(360.0) - 180.0
}

/// Vertical limits, just past the outline data (Greenland reaches 83.7°N,
/// Antarctica's coast 85.6°S), so neither edge shows an empty band.
pub const NORTH: f64 = 85.0;
pub const SOUTH: f64 = -86.0;

pub const MIN_ZOOM: f64 = 1.0;
pub const MAX_ZOOM: f64 = 256.0;

/// What part of the world is on screen. At `zoom` 1 the map spans exactly
/// [`SOUTH`] to [`NORTH`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct View {
    pub center: LonLat,
    pub zoom: f64,
}

impl Default for View {
    fn default() -> Self {
        Self {
            center: LonLat::new(0.0, (NORTH + SOUTH) / 2.0),
            zoom: 1.0,
        }
    }
}

impl View {
    /// Degrees per braille dot for a canvas `h` cells tall (the width only
    /// decides how many copies of the world are visible).
    pub fn deg_per_dot(&self, h: u16) -> f64 {
        (NORTH - SOUTH) / (f64::from(h.max(1)) * 4.0) / self.zoom
    }

    /// Half the visible span in degrees: (longitude, latitude).
    fn half_spans(&self, w: u16, h: u16) -> (f64, f64) {
        let d = self.deg_per_dot(h);
        // w cells × 2 dots ÷ 2, and h cells × 4 dots ÷ 2.
        (f64::from(w.max(1)) * d, f64::from(h.max(1)) * 2.0 * d)
    }

    /// Canvas bounds: (`[lon_min, lon_max]`, `[lat_min, lat_max]`).
    pub fn bounds(&self, w: u16, h: u16) -> ([f64; 2], [f64; 2]) {
        let (hw, hh) = self.half_spans(w, h);
        let c = self.center;
        ([c.lon - hw, c.lon + hw], [c.lat - hh, c.lat + hh])
    }

    /// The point under cell (`col`, `row`) from the canvas' top-left, in
    /// view space (longitude not normalized).
    pub fn geo_at(&self, w: u16, h: u16, col: u16, row: u16) -> LonLat {
        let ([x0, x1], [y0, y1]) = self.bounds(w, h);
        let fx = (f64::from(col) + 0.5) / f64::from(w.max(1));
        let fy = (f64::from(row) + 0.5) / f64::from(h.max(1));
        LonLat::new(x0 + fx * (x1 - x0), y1 - fy * (y1 - y0))
    }

    /// Moves the view by whole cells (drag or arrow keys).
    pub fn pan_cells(&mut self, w: u16, h: u16, dx: f64, dy: f64) {
        let d = self.deg_per_dot(h);
        self.center.lon += dx * 2.0 * d;
        self.center.lat += dy * 4.0 * d;
        self.constrain(w, h);
    }

    /// Zooms by `factor`, keeping `anchor` (view space) at the same spot on
    /// screen, as far as the vertical limits allow.
    pub fn zoom_at(&mut self, w: u16, h: u16, factor: f64, anchor: LonLat) {
        let new_zoom = (self.zoom * factor).clamp(MIN_ZOOM, MAX_ZOOM);
        let k = self.zoom / new_zoom;
        self.center.lon = anchor.lon + (self.center.lon - anchor.lon) * k;
        self.center.lat = anchor.lat + (self.center.lat - anchor.lat) * k;
        self.zoom = new_zoom;
        self.constrain(w, h);
    }

    /// Frames all `points` with a margin, going the short way round the
    /// globe (New York and Sydney are framed across the Pacific).
    pub fn fit(&mut self, w: u16, h: u16, points: &[LonLat]) {
        if points.is_empty() {
            return;
        }
        let (lon_min, lon_span) = lon_extent(points);
        let lat_min = points.iter().map(|p| p.lat).fold(f64::MAX, f64::min);
        let lat_max = points.iter().map(|p| p.lat).fold(f64::MIN, f64::max);
        self.center = LonLat::new(lon_min + lon_span / 2.0, (lat_min + lat_max) / 2.0);

        // Spans to show, with a 30% margin and at least a few degrees.
        let want_lon = (lon_span * 1.3).max(8.0);
        let want_lat = ((lat_max - lat_min) * 1.3).max(4.0);
        let (wf, hf) = (f64::from(w.max(1)), f64::from(h.max(1)));
        let want = (want_lon / (wf * 2.0)).max(want_lat / (hf * 4.0));
        self.zoom = 1.0;
        let base = self.deg_per_dot(h);
        self.zoom = (base / want).clamp(MIN_ZOOM, MAX_ZOOM);
        self.constrain(w, h);
    }

    /// Keeps the view between the limits and the longitude small. Call after
    /// anything that moves the view, and when the canvas is resized.
    pub fn constrain(&mut self, w: u16, h: u16) {
        self.zoom = self.zoom.clamp(MIN_ZOOM, MAX_ZOOM);
        // Shifting by whole turns changes nothing on screen.
        self.center.lon = wrap_lon(self.center.lon);
        let (_, hh) = self.half_spans(w, h);
        self.center.lat = if 2.0 * hh >= NORTH - SOUTH {
            (NORTH + SOUTH) / 2.0
        } else {
            self.center.lat.clamp(SOUTH + hh, NORTH - hh)
        };
    }

    /// Offsets (multiples of 360°) of every copy of the world that overlaps
    /// the view.
    pub fn copies(&self, w: u16, h: u16) -> impl Iterator<Item = f64> {
        let ([x0, x1], _) = self.bounds(w, h);
        let first = ((x0 - 180.0) / 360.0).ceil() as i64;
        let last = ((x1 + 180.0) / 360.0).floor() as i64;
        (first..=last).map(|k| k as f64 * 360.0)
    }
}

/// Westmost longitude and east-going span of the smallest arc of longitudes
/// containing all points: the complement of the largest gap between them.
fn lon_extent(points: &[LonLat]) -> (f64, f64) {
    let mut lons: Vec<f64> = points.iter().map(|p| wrap_lon(p.lon)).collect();
    lons.sort_by(f64::total_cmp);
    let n = lons.len();
    // Gap after each longitude, wrapping from the last back to the first.
    let (mut best_gap, mut best_after) = (lons[0] + 360.0 - lons[n - 1], n - 1);
    for i in 0..n - 1 {
        let gap = lons[i + 1] - lons[i];
        if gap > best_gap {
            best_gap = gap;
            best_after = i;
        }
    }
    let start = lons[(best_after + 1) % n];
    (start, 360.0 - best_gap)
}

/// The shortest path from `a` to `b` on the sphere, as one polyline whose
/// longitudes are continuous: an arc over the date line runs on past ±180
/// into the next copy of the world instead of jumping back.
pub fn great_circle(a: LonLat, b: LonLat) -> Vec<LonLat> {
    let (va, vb) = (to_vec(a), to_vec(b));
    let dot = (va[0] * vb[0] + va[1] * vb[1] + va[2] * vb[2]).clamp(-1.0, 1.0);
    let angle = dot.acos();
    // About one point per degree of arc.
    let steps = (angle.to_degrees().ceil() as usize).clamp(1, 360);

    let mut points: Vec<LonLat> = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let t = i as f64 / steps as f64;
        let mut p = if angle < 1e-9 {
            a
        } else {
            let s = angle.sin();
            let (ka, kb) = (((1.0 - t) * angle).sin() / s, (t * angle).sin() / s);
            from_vec([
                ka * va[0] + kb * vb[0],
                ka * va[1] + kb * vb[1],
                ka * va[2] + kb * vb[2],
            ])
        };
        if let Some(prev) = points.last() {
            // Unwrap: take the copy of this longitude nearest the previous.
            p.lon = prev.lon + wrap_lon(p.lon - prev.lon);
        } else {
            p.lon = a.lon;
        }
        points.push(p);
    }
    points
}

fn to_vec(p: LonLat) -> [f64; 3] {
    let (lon, lat) = (p.lon.to_radians(), p.lat.to_radians());
    [lat.cos() * lon.cos(), lat.cos() * lon.sin(), lat.sin()]
}

fn from_vec(v: [f64; 3]) -> LonLat {
    let lat = v[2].clamp(-1.0, 1.0).asin();
    let lon = v[1].atan2(v[0]);
    LonLat::new(lon.to_degrees(), lat.to_degrees())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-6
    }

    const W: u16 = 100;
    const H: u16 = 30;

    #[test]
    fn zoom_one_spans_the_limits() {
        let v = View::default();
        let (_, [y0, y1]) = v.bounds(W, H);
        assert!(close(y0, SOUTH) && close(y1, NORTH));
    }

    #[test]
    fn fully_zoomed_out_cannot_move_vertically() {
        let mut v = View::default();
        let start = v.center.lat;
        v.pan_cells(W, H, 0.0, 10.0);
        assert_eq!(v.center.lat, start);
        v.pan_cells(W, H, 0.0, -10.0);
        assert_eq!(v.center.lat, start);
    }

    #[test]
    fn zoomed_in_stops_at_the_limits() {
        let mut v = View::default();
        v.zoom_at(W, H, 4.0, LonLat::new(0.0, 0.0));
        v.pan_cells(W, H, 0.0, 1000.0);
        let (_, [_, top]) = v.bounds(W, H);
        assert!(close(top, NORTH));
        v.pan_cells(W, H, 0.0, -1000.0);
        let (_, [bottom, _]) = v.bounds(W, H);
        assert!(close(bottom, SOUTH));
    }

    #[test]
    fn horizontal_pan_wraps_forever() {
        let mut v = View::default();
        for _ in 0..1000 {
            v.pan_cells(W, H, 37.0, 0.0);
        }
        assert!(v.center.lon >= -180.0 && v.center.lon < 180.0);
    }

    #[test]
    fn copies_cover_the_view() {
        let mut v = View::default();
        v.center.lon = 170.0;
        let offsets: Vec<f64> = v.copies(W, H).collect();
        assert!(offsets.contains(&0.0) && offsets.contains(&360.0));
        let ([x0, x1], _) = v.bounds(W, H);
        for x in [x0, x1] {
            assert!(offsets.iter().any(|o| x >= o - 180.0 && x <= o + 180.0));
        }
    }

    #[test]
    fn zoom_keeps_anchor_in_place() {
        let mut v = View::default();
        let anchor = v.geo_at(W, H, 70, 15);
        v.zoom_at(W, H, 2.0, anchor);
        let after = v.geo_at(W, H, 70, 15);
        assert!(close(anchor.lon, after.lon) && close(anchor.lat, after.lat));
    }

    #[test]
    fn zoom_is_clamped() {
        let mut v = View::default();
        v.zoom_at(W, H, 0.1, LonLat::new(0.0, 0.0));
        assert_eq!(v.zoom, MIN_ZOOM);
        v.zoom_at(W, H, 1e9, LonLat::new(0.0, 0.0));
        assert_eq!(v.zoom, MAX_ZOOM);
    }

    #[test]
    fn great_circle_midpoint() {
        let arc = great_circle(LonLat::new(0.0, 0.0), LonLat::new(90.0, 0.0));
        let mid = arc[arc.len() / 2];
        assert!(close(mid.lon, 45.0) && close(mid.lat, 0.0));
        assert!(close(arc[arc.len() - 1].lon, 90.0));
    }

    #[test]
    fn great_circle_bulges_poleward() {
        // New York to Tokyo passes far north of both.
        let arc = great_circle(LonLat::new(-74.0, 40.7), LonLat::new(139.7, 35.7));
        let max_lat = arc.iter().map(|p| p.lat).fold(f64::MIN, f64::max);
        assert!(max_lat > 60.0);
    }

    #[test]
    fn arcs_run_on_across_the_date_line() {
        let arc = great_circle(LonLat::new(170.0, 0.0), LonLat::new(-170.0, 0.0));
        for w in arc.windows(2) {
            assert!((w[1].lon - w[0].lon).abs() < 5.0);
        }
        assert!(close(arc[arc.len() - 1].lon, 190.0));
    }

    #[test]
    fn fit_goes_the_short_way_round() {
        let ny = LonLat::new(-74.0, 40.7);
        let sydney = LonLat::new(151.2, -33.9);
        let (start, span) = lon_extent(&[ny, sydney]);
        assert!(close(start, 151.2) && close(span, 134.8));

        let mut v = View::default();
        v.fit(W, H, &[ny, sydney]);
        let ([x0, x1], _) = v.bounds(W, H);
        for p in [ny, sydney] {
            let visible = v.copies(W, H).any(|o| p.lon + o > x0 && p.lon + o < x1);
            assert!(visible);
        }
    }

    #[test]
    fn fit_frames_nearby_points_tightly() {
        let mut v = View::default();
        v.fit(W, H, &[LonLat::new(2.35, 48.85), LonLat::new(13.4, 52.5)]);
        assert!(v.zoom > 4.0);
    }

    #[test]
    fn wrap_lon_range() {
        assert!(close(wrap_lon(190.0), -170.0));
        assert!(close(wrap_lon(-190.0), 170.0));
        assert!(close(wrap_lon(180.0), -180.0));
        assert!(close(wrap_lon(725.0), 5.0));
    }
}
